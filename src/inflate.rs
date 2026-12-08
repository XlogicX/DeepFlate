//! Turning a DEFLATE bit stream into a token stream, and tokens back into bytes.
//!
//! Handles all three block types: stored (BTYPE 00), fixed-Huffman (01), and
//! dynamic-Huffman (10).

use crate::bitio::BitReader;
use crate::error::DeflateError;
use crate::huffman::HuffmanDecoder;
use crate::tables;
use crate::token::Token;

/// Read `n` bits, treating a short read (end of stream) as an error.
fn next_bits(reader: &mut BitReader, n: u8) -> Result<u32, DeflateError> {
    reader.read_bits(n).ok_or(DeflateError::UnexpectedEof)
}

/// Decode one Huffman symbol, treating a short read as an error.
fn next_symbol(decoder: &HuffmanDecoder, reader: &mut BitReader) -> Result<usize, DeflateError> {
    decoder.decode(reader).ok_or(DeflateError::UnexpectedEof)
}

/// Decode a whole DEFLATE stream into its token sequence, or a [`DeflateError`]
/// describing why it could not.
pub fn inflate(data: Vec<u8>) -> Result<Vec<Token>, DeflateError> {
    inflate_measured(data).map(|(tokens, _consumed)| tokens)
}

/// Like [`inflate`], but also returns how many input **bytes** the stream occupied —
/// its bit length rounded up to the next byte boundary, where a byte-aligned zlib
/// Adler-32 (or the next back-to-back stream) begins. This is what lets us walk a run
/// of concatenated DEFLATE streams that carry no length field — such as the objects
/// packed in a git packfile — measuring each to find where the next one starts.
pub fn inflate_measured(data: Vec<u8>) -> Result<(Vec<Token>, usize), DeflateError> {
    let mut reader = BitReader::new(data);
    let mut tokens = Vec::new();
    loop {
        let bfinal = reader.read_bit().ok_or(DeflateError::UnexpectedEof)?;
        let btype = reader.read_bits(2).ok_or(DeflateError::UnexpectedEof)?;
        match btype {
            0 => decode_stored_block(&mut reader, &mut tokens)?,
            1 => decode_fixed_block(&mut reader, &mut tokens)?,
            2 => decode_dynamic_block(&mut reader, &mut tokens)?,
            other => return Err(DeflateError::UnsupportedBlockType(other as u8)),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok((tokens, reader.bytes_consumed()))
}

/// Decode one stored (uncompressed) block: a byte-aligned LEN/NLEN header
/// followed by LEN raw bytes, emitted as literal tokens. Stored blocks carry no
/// end-of-block symbol; the block simply ends after LEN bytes.
fn decode_stored_block(
    reader: &mut BitReader,
    tokens: &mut Vec<Token>,
) -> Result<(), DeflateError> {
    reader.align_to_byte();
    let len = next_bits(reader, 16)?;
    let nlen = next_bits(reader, 16)?;
    // NLEN must be the one's-complement of LEN, or the header is corrupt.
    if nlen != (!len & 0xFFFF) {
        return Err(DeflateError::InvalidStoredLength);
    }
    for _ in 0..len {
        tokens.push(Token::Literal(next_bits(reader, 8)? as u8));
    }
    Ok(())
}

/// Decode one fixed-Huffman block: the tables are predefined, so we just decode
/// the body.
fn decode_fixed_block(reader: &mut BitReader, tokens: &mut Vec<Token>) -> Result<(), DeflateError> {
    let litlen = HuffmanDecoder::from_lengths(&tables::fixed_litlen_lengths());
    let dist = HuffmanDecoder::from_lengths(&tables::FIXED_DIST_LENGTHS);
    decode_block_body(reader, &litlen, &dist, tokens)
}

/// Decode one dynamic-Huffman block: read its two tables out of the header,
/// then decode the body with them.
fn decode_dynamic_block(
    reader: &mut BitReader,
    tokens: &mut Vec<Token>,
) -> Result<(), DeflateError> {
    let (litlen_lengths, dist_lengths) = read_dynamic_tables(reader)?;
    let litlen = HuffmanDecoder::from_lengths(&litlen_lengths);
    let dist = HuffmanDecoder::from_lengths(&dist_lengths);
    decode_block_body(reader, &litlen, &dist, tokens)
}

/// Decode the body of one block (fixed or dynamic) with the given litlen/dist
/// decoders, appending tokens through the closing [`Token::EndOfBlock`].
fn decode_block_body(
    reader: &mut BitReader,
    litlen: &HuffmanDecoder,
    dist: &HuffmanDecoder,
    tokens: &mut Vec<Token>,
) -> Result<(), DeflateError> {
    loop {
        let symbol = next_symbol(litlen, reader)?;
        match symbol {
            0..=255 => tokens.push(Token::Literal(symbol as u8)),
            256 => {
                tokens.push(Token::EndOfBlock);
                return Ok(());
            }
            257..=285 => {
                // Length: the code's base plus its extra bits.
                let index = symbol - 257;
                let extra = next_bits(reader, tables::LENGTH_EXTRA_BITS[index])?;
                let length = tables::LENGTH_BASE[index] as u32 + extra;

                // Distance: its own code (guard against the invalid 30/31),
                // then base plus extra bits.
                let dist_symbol = next_symbol(dist, reader)?;
                if dist_symbol >= tables::DIST_BASE.len() {
                    return Err(DeflateError::InvalidSymbol(dist_symbol));
                }
                let dist_extra = next_bits(reader, tables::DIST_EXTRA_BITS[dist_symbol])?;
                let distance = tables::DIST_BASE[dist_symbol] as u32 + dist_extra;

                tokens.push(Token::Match {
                    length: length as u16,
                    distance: distance as u16,
                });
            }
            _ => return Err(DeflateError::InvalidSymbol(symbol)),
        }
    }
}

/// Read a dynamic block's table description (RFC 1951 §3.2.7): the HLIT/HDIST/
/// HCLEN counts, the code-length code lengths, and the RLE-encoded literal/
/// length and distance code lengths. Returns `(litlen_lengths, dist_lengths)`,
/// ready to build decoders from.
fn read_dynamic_tables(reader: &mut BitReader) -> Result<(Vec<u8>, Vec<u8>), DeflateError> {
    let hlit = next_bits(reader, 5)? as usize + 257;
    let hdist = next_bits(reader, 5)? as usize + 1;
    let hclen = next_bits(reader, 4)? as usize + 4;

    // The code-length code lengths: `hclen` of them, 3 bits each, delivered in
    // the scrambled CODE_LENGTH_ORDER. Slot each into its true symbol; symbols
    // not sent stay length 0 (unused).
    let mut cl_lengths = [0u8; 19];
    for &symbol in tables::CODE_LENGTH_ORDER.iter().take(hclen) {
        cl_lengths[symbol] = next_bits(reader, 3)? as u8;
    }
    let cl_decoder = HuffmanDecoder::from_lengths(&cl_lengths);

    // Decode the combined litlen+dist code lengths, expanding the run-length
    // codes 16/17/18 as we go.
    let total = hlit + hdist;
    let mut lengths: Vec<u8> = Vec::with_capacity(total);
    while lengths.len() < total {
        let symbol = next_symbol(&cl_decoder, reader)?;
        match symbol {
            0..=15 => lengths.push(symbol as u8),
            16 => {
                // Repeat the previous code length 3..=6 times (2 extra bits).
                let repeat = next_bits(reader, 2)? as usize + 3;
                let previous = *lengths.last().ok_or(DeflateError::InvalidCodeLengths)?;
                let new_len = lengths.len() + repeat;
                lengths.resize(new_len, previous);
            }
            17 => {
                // A run of 3..=10 zero code lengths (3 extra bits).
                let repeat = next_bits(reader, 3)? as usize + 3;
                let new_len = lengths.len() + repeat;
                lengths.resize(new_len, 0);
            }
            18 => {
                // A run of 11..=138 zero code lengths (7 extra bits).
                let repeat = next_bits(reader, 7)? as usize + 11;
                let new_len = lengths.len() + repeat;
                lengths.resize(new_len, 0);
            }
            _ => return Err(DeflateError::InvalidSymbol(symbol)),
        }
    }
    // A run must not overshoot the declared table size.
    if lengths.len() != total {
        return Err(DeflateError::InvalidCodeLengths);
    }

    let dist_lengths = lengths.split_off(hlit);
    Ok((lengths, dist_lengths))
}

/// Default ceiling on how many bytes [`tokens_to_bytes`] will produce, 256 MiB.
///
/// DEFLATE expands by up to 1032:1, so a stream of a few hundred kilobytes can
/// ask for a gigabyte and a few tens of megabytes can exhaust a machine. Every
/// entry point that decodes untrusted input funnels through `tokens_to_bytes`,
/// so bounding it here bounds all of them. The limit is far above any realistic
/// cover; callers who genuinely need more should use
/// [`tokens_to_bytes_with_limit`] and pick their own bound rather than raising
/// this one.
pub const MAX_OUTPUT: usize = 256 << 20;

/// Replay a token stream into the bytes it represents, refusing to produce more
/// than [`MAX_OUTPUT`] bytes. See [`tokens_to_bytes_with_limit`] to choose a
/// different bound.
pub fn tokens_to_bytes(tokens: &[Token]) -> Result<Vec<u8>, DeflateError> {
    tokens_to_bytes_with_limit(tokens, MAX_OUTPUT)
}

/// Replay a token stream into the bytes it represents, producing at most `limit`
/// bytes. A match copies bytes one at a time from earlier in the output, so
/// overlapping copies (length > distance, i.e. a run) expand correctly.
///
/// Returns [`DeflateError::OutputTooLarge`] rather than allocating past `limit`.
/// The check happens *before* each copy, so an oversized stream is rejected
/// without first growing the buffer to the size it asked for.
pub fn tokens_to_bytes_with_limit(tokens: &[Token], limit: usize) -> Result<Vec<u8>, DeflateError> {
    let mut out = Vec::new();
    for token in tokens {
        match token {
            Token::Literal(byte) => {
                if out.len() == limit {
                    return Err(DeflateError::OutputTooLarge(limit));
                }
                out.push(*byte);
            }
            Token::EndOfBlock => {}
            Token::Match { length, distance } => {
                let length = *length as usize;
                let distance = *distance as usize;
                // A back-reference must not point before the start of output.
                if distance > out.len() {
                    return Err(DeflateError::DistanceTooFar);
                }
                if out.len() + length > limit {
                    return Err(DeflateError::OutputTooLarge(limit));
                }
                let start = out.len() - distance;
                for i in 0..length {
                    let byte = out[start + i];
                    out.push(byte);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Read;

    // Fixed-Huffman streams (Python zlib Z_FIXED), verified with infgen.
    const HELLO: &[u8] = &[
        0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0xc8, 0x00, 0x51, 0x8a, 0x00,
    ];
    const AB: &[u8] = &[0x4b, 0x4c, 0x02, 0x00];
    const REPEAT: &[u8] = &[0x4b, 0x4c, 0x84, 0x00, 0x00];
    // Dynamic-Huffman streams (Python zlib default strategy).
    const DYNAMIC1: &[u8] = include_bytes!("../tests/fixtures/dynamic1.bin");
    const DYNAMIC2: &[u8] = include_bytes!("../tests/fixtures/dynamic2.bin");
    // Stored (uncompressed) stream (Python zlib level 0).
    const STORED1: &[u8] = include_bytes!("../tests/fixtures/stored1.bin");
    // Multi-block stream: fixed / stored-sync / fixed / stored-sync / fixed.
    const MULTIBLOCK1: &[u8] = include_bytes!("../tests/fixtures/multiblock1.bin");

    fn decompress(compressed: &[u8]) -> Vec<u8> {
        let tokens = inflate(compressed.to_vec()).expect("inflate failed");
        tokens_to_bytes(&tokens).expect("tokens_to_bytes failed")
    }

    #[test]
    fn decodes_literals_only() {
        assert_eq!(decompress(AB), b"ab");
    }

    #[test]
    fn decodes_a_back_reference() {
        assert_eq!(decompress(HELLO), b"hello, hello!");
    }

    #[test]
    fn decodes_an_overlapping_match() {
        // distance 1, length 6: the copy reads bytes it is still writing.
        assert_eq!(decompress(REPEAT), b"aaaaaaaa");
    }

    #[test]
    fn produces_the_expected_tokens() {
        let tokens = inflate(HELLO.to_vec()).unwrap();
        assert_eq!(tokens[0], Token::Literal(b'h'));
        assert_eq!(
            tokens[8],
            Token::Match {
                length: 4,
                distance: 7
            }
        );
        assert_eq!(tokens[9], Token::Literal(b'!'));
        assert_eq!(*tokens.last().unwrap(), Token::EndOfBlock);
    }

    #[test]
    fn reads_dynamic_table_description() {
        let mut reader = BitReader::new(DYNAMIC1.to_vec());
        assert_eq!(reader.read_bit(), Some(1)); // bfinal = 1
        assert_eq!(reader.read_bits(2), Some(2)); // btype = 10 (dynamic)
        let (litlen, dist) = read_dynamic_tables(&mut reader).unwrap();
        // infgen: "count 269 16 16" -> 269 litlen codes, 16 distance codes.
        assert_eq!(litlen.len(), 269);
        assert_eq!(dist.len(), 16);
        // RLE begins "zeros 32, lens 3": symbols 0..31 unused, then symbol 32
        // (the space character, most common) gets a 3-bit code.
        assert_eq!(litlen[0], 0);
        assert_eq!(litlen[31], 0);
        assert_eq!(litlen[32], 3);
    }

    #[test]
    fn decodes_a_stored_block() {
        // Hand-built stored block: BFINAL=1/BTYPE=00 (0x01) + 5 pad bits, then
        // LEN=5, NLEN=~5 (0xFFFA), then "hello".
        let block = vec![0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(decompress(&block), b"hello");
    }

    #[test]
    fn stored_block_bad_nlen_is_an_error() {
        // Same header but NLEN is wrong (0x0000 instead of 0xFFFA).
        let block = vec![0x01, 0x05, 0x00, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(block), Err(DeflateError::InvalidStoredLength));
    }

    #[test]
    fn agrees_with_flate2() {
        // The real differential: our decoder vs stock zlib on the same bytes,
        // across stored, fixed, and dynamic blocks.
        for fixture in [HELLO, AB, REPEAT, DYNAMIC1, DYNAMIC2, STORED1, MULTIBLOCK1] {
            let ours = decompress(fixture);
            let mut theirs = Vec::new();
            flate2::read::DeflateDecoder::new(fixture)
                .read_to_end(&mut theirs)
                .unwrap();
            assert_eq!(ours, theirs, "mismatch on a {}-byte fixture", fixture.len());
        }
    }

    #[test]
    fn truncated_stream_is_an_error() {
        // A fixed-block header (bfinal=0, btype=01) with no room for even one
        // complete symbol: decoding runs off the end.
        assert_eq!(inflate(vec![0x02]), Err(DeflateError::UnexpectedEof));
    }

    #[test]
    fn reserved_block_type_is_an_error() {
        // btype = 11 is the format's reserved/invalid block type.
        assert_eq!(
            inflate(vec![0x06]),
            Err(DeflateError::UnsupportedBlockType(3))
        );
    }

    #[test]
    fn decodes_a_multi_block_stream() {
        // Five blocks in one stream (fixed / stored-sync / fixed / stored-sync
        // / fixed); the differential test below also cross-checks it vs zlib.
        let out = decompress(MULTIBLOCK1);
        assert_eq!(out.len(), 179);
        assert!(out.starts_with(b"first chunk"));
        assert!(out.ends_with(b"dynamic block maybe"));
    }

    #[test]
    fn output_limit_rejects_a_decompression_bomb() {
        // The hostile shape: seed one byte, then copy it forward in max-length
        // runs. A hundred tokens become 25 KB, and the same trick scaled up
        // reaches DEFLATE's ~1032:1 ceiling — a few tens of megabytes of input
        // is enough to exhaust a machine. The limit is the only thing between
        // the two.
        let mut tokens = vec![Token::Literal(b'a')];
        for _ in 0..100 {
            tokens.push(Token::Match {
                length: 258,
                distance: 1,
            });
        }
        tokens.push(Token::EndOfBlock);

        assert_eq!(
            tokens_to_bytes_with_limit(&tokens, 1000),
            Err(DeflateError::OutputTooLarge(1000))
        );
        // Given room, that very same stream replays fine — the limit rejects
        // size, not this construction.
        assert_eq!(
            tokens_to_bytes_with_limit(&tokens, 100_000).unwrap().len(),
            1 + 100 * 258
        );
    }

    #[test]
    fn output_limit_admits_exactly_its_own_size() {
        // Off-by-one here either rejects a legitimate file one byte under the
        // bound or lets a stream tip one byte over it.
        let literals = vec![
            Token::Literal(b'a'),
            Token::Literal(b'b'),
            Token::Literal(b'c'),
        ];
        assert_eq!(tokens_to_bytes_with_limit(&literals, 3).unwrap(), b"abc");
        assert_eq!(
            tokens_to_bytes_with_limit(&literals, 2),
            Err(DeflateError::OutputTooLarge(2))
        );

        // The same boundary on the match path, which grows by a whole run at a
        // time rather than a byte.
        let run = vec![
            Token::Literal(b'a'),
            Token::Match {
                length: 3,
                distance: 1,
            },
        ];
        assert_eq!(tokens_to_bytes_with_limit(&run, 4).unwrap(), b"aaaa");
        assert_eq!(
            tokens_to_bytes_with_limit(&run, 3),
            Err(DeflateError::OutputTooLarge(3))
        );
    }

    #[test]
    fn a_distance_error_outranks_the_size_limit() {
        // An unreplayable match must still report WHY it is unreplayable, even
        // when it would also breach the limit — otherwise a corrupt stream gets
        // blamed on its size.
        let bad = vec![Token::Match {
            length: 3,
            distance: 1,
        }];
        assert_eq!(
            tokens_to_bytes_with_limit(&bad, 0),
            Err(DeflateError::DistanceTooFar)
        );
    }

    /// Raw-DEFLATE compress with stock zlib (test oracle for the roundtrip).
    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    proptest! {
        // Roundtrip: whatever stock zlib compresses, we decompress back to the
        // original — thousands of random inputs, not just the fixtures.
        #[test]
        fn roundtrips_against_flate2(data in prop::collection::vec(any::<u8>(), 0..4096)) {
            let tokens = inflate(zlib_compress(&data)).unwrap();
            prop_assert_eq!(tokens_to_bytes(&tokens).unwrap(), data);
        }

        // Robustness: arbitrary hostile bytes must yield Ok or Err over the
        // whole decode path — never a panic.
        #[test]
        fn never_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(tokens) = inflate(data) {
                let _ = tokens_to_bytes(&tokens);
            }
        }
    }
}
