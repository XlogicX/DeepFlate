//! Emitting DEFLATE blocks: the write-side mirror of [`crate::inflate`].
//!
//! Starts with the run-length encoding of a dynamic block's code-length
//! description (RFC 1951 §3.2.7) — the inverse of the expansion done while
//! decoding. Full block emission builds on this.

use crate::bitio::BitWriter;
use crate::huffman::{code_lengths_from_frequencies, codes_from_lengths};
use crate::tables;
use crate::token::Token;

/// One entry of the run-length-encoded code-length description: a code-length
/// symbol (0..=18) plus any extra bits it carries. Symbols 0..=15 are literal
/// lengths (no extra bits); 16 repeats the previous length; 17 and 18 are runs
/// of zeros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClCommand {
    /// The code-length-code symbol, 0..=18.
    pub symbol: u8,
    /// How many extra bits follow (0, 2, 3, or 7).
    pub extra_bits: u8,
    /// The value carried in those extra bits.
    pub extra_value: u8,
}

/// Run-length-encode a sequence of code lengths into code-length-code commands
/// — the inverse of the expansion in `read_dynamic_tables`. A repeated nonzero
/// length uses code 16 (repeat previous, 3..=6 times); runs of zeros use code 17
/// (3..=10) or 18 (11..=138); anything shorter is emitted literally.
pub fn rle_encode_lengths(lengths: &[u8]) -> Vec<ClCommand> {
    let mut commands = Vec::new();
    let n = lengths.len();
    let mut i = 0;
    while i < n {
        let value = lengths[i];
        // Extent of the maximal run of this value.
        let mut run_end = i + 1;
        while run_end < n && lengths[run_end] == value {
            run_end += 1;
        }
        let mut run = run_end - i;

        if value == 0 {
            while run >= 11 {
                let take = run.min(138);
                commands.push(ClCommand {
                    symbol: 18,
                    extra_bits: 7,
                    extra_value: (take - 11) as u8,
                });
                run -= take;
            }
            while run >= 3 {
                let take = run.min(10);
                commands.push(ClCommand {
                    symbol: 17,
                    extra_bits: 3,
                    extra_value: (take - 3) as u8,
                });
                run -= take;
            }
            for _ in 0..run {
                commands.push(ClCommand {
                    symbol: 0,
                    extra_bits: 0,
                    extra_value: 0,
                });
            }
        } else {
            // The first occurrence is written literally so code 16 has a
            // previous length to repeat.
            commands.push(ClCommand {
                symbol: value,
                extra_bits: 0,
                extra_value: 0,
            });
            run -= 1;
            while run >= 3 {
                let take = run.min(6);
                commands.push(ClCommand {
                    symbol: 16,
                    extra_bits: 2,
                    extra_value: (take - 3) as u8,
                });
                run -= take;
            }
            for _ in 0..run {
                commands.push(ClCommand {
                    symbol: value,
                    extra_bits: 0,
                    extra_value: 0,
                });
            }
        }
        i = run_end;
    }
    commands
}

/// Emit a single dynamic-Huffman block encoding `tokens` (which must end in
/// [`Token::EndOfBlock`] and use only symbols it contains). `is_final` sets the
/// BFINAL bit. The block is written to `writer`.
pub fn deflate_dynamic_block(tokens: &[Token], writer: &mut BitWriter, is_final: bool) {
    let (litlen_freq, dist_freq) = count_frequencies(tokens);
    deflate_dynamic_block_from_freqs(tokens, &litlen_freq, &dist_freq, writer, is_final);
}

/// Emit a dynamic block whose Huffman tables are built from the given symbol
/// frequencies — which may deliberately over-count symbols the `body` never
/// emits (the basis of the Huffman-table stego), so those symbols still get a
/// code and appear in the table. Every token in `body` must have a nonzero
/// frequency in `litlen_freq` / `dist_freq`.
pub(crate) fn deflate_dynamic_block_from_freqs(
    body: &[Token],
    litlen_freq: &[u32; 286],
    dist_freq: &[u32; 30],
    writer: &mut BitWriter,
    is_final: bool,
) {
    // Length-limited code lengths for the literal/length and distance tables.
    let litlen_lengths = code_lengths_from_frequencies(litlen_freq, 15);
    let mut dist_lengths = code_lengths_from_frequencies(dist_freq, 15);
    let hlit = last_nonzero(&litlen_lengths)
        .map_or(257, |i| i + 1)
        .max(257);
    let hdist = match last_nonzero(&dist_lengths) {
        Some(i) => i + 1,
        None => {
            // No distances used, but a dynamic block must still declare one
            // distance code. A lone 1-bit code is the standard placeholder — it
            // is never actually emitted.
            dist_lengths[0] = 1;
            1
        }
    };

    // 3. Code-length description: RLE-encode the two tables' lengths, then build
    //    a Huffman code for the code-length symbols (capped at 7 bits).
    let mut combined = litlen_lengths[..hlit].to_vec();
    combined.extend_from_slice(&dist_lengths[..hdist]);
    let cl_commands = rle_encode_lengths(&combined);

    let mut cl_freq = [0u32; 19];
    for command in &cl_commands {
        cl_freq[command.symbol as usize] += 1;
    }
    let cl_lengths = code_lengths_from_frequencies(&cl_freq, 7);
    let hclen = (0..19)
        .rev()
        .find(|&p| cl_lengths[tables::CODE_LENGTH_ORDER[p]] != 0)
        .map_or(4, |p| p + 1)
        .max(4);

    // 4. Header: BFINAL, BTYPE=10, the three counts, and the code-length code
    //    lengths in their scrambled order.
    writer.write_bits(is_final as u32, 1);
    writer.write_bits(2, 2);
    writer.write_bits((hlit - 257) as u32, 5);
    writer.write_bits((hdist - 1) as u32, 5);
    writer.write_bits((hclen - 4) as u32, 4);
    for &code in tables::CODE_LENGTH_ORDER.iter().take(hclen) {
        writer.write_bits(cl_lengths[code] as u32, 3);
    }

    // 5. The code-length description itself, via the CL Huffman code.
    let cl_codes = codes_from_lengths(&cl_lengths);
    for command in &cl_commands {
        let sym = command.symbol as usize;
        writer.write_code(cl_codes[sym].unwrap(), cl_lengths[sym]);
        if command.extra_bits > 0 {
            writer.write_bits(command.extra_value as u32, command.extra_bits);
        }
    }

    // 6. The block body, written with the litlen/distance codes just built.
    let litlen_codes = codes_from_lengths(&litlen_lengths);
    let dist_codes = codes_from_lengths(&dist_lengths);
    write_token_body(
        body,
        &litlen_codes,
        &litlen_lengths,
        &dist_codes,
        &dist_lengths,
        writer,
    );
}

/// Emit a single fixed-Huffman block encoding `body` (which must end in
/// [`Token::EndOfBlock`]). Fixed blocks use the two predefined tables from RFC
/// 1951 §3.2.6, so they carry no table description and every symbol is always
/// coded — any byte can be emitted. DeepFlate uses them for cover-only
/// stretches, where a *dynamic* table would be misread by `--rip` as a spurious
/// message chunk.
pub fn deflate_fixed_block(body: &[Token], writer: &mut BitWriter, is_final: bool) {
    writer.write_bits(is_final as u32, 1);
    writer.write_bits(1, 2); // BTYPE = 01, fixed Huffman

    let litlen_lengths = tables::fixed_litlen_lengths();
    let litlen_codes = codes_from_lengths(&litlen_lengths);
    let dist_codes = codes_from_lengths(&tables::FIXED_DIST_LENGTHS);
    write_token_body(
        body,
        &litlen_codes,
        &litlen_lengths,
        &dist_codes,
        &tables::FIXED_DIST_LENGTHS,
        writer,
    );
}

/// Emit a single stored (uncompressed) block: a byte-aligned LEN/NLEN header
/// then the raw bytes (RFC 1951 §3.2.4). `bytes.len()` must be <= 65535 — use
/// [`deflate_stored`] for longer data. A stored block carries no Huffman table,
/// so `--rip` never mistakes it for a message chunk, and it never expands
/// incompressible data the way a fixed block's 8–9-bit codes would.
pub fn deflate_stored_block(bytes: &[u8], writer: &mut BitWriter, is_final: bool) {
    debug_assert!(
        bytes.len() <= 0xFFFF,
        "a stored block holds at most 65535 bytes"
    );
    writer.write_bits(is_final as u32, 1);
    writer.write_bits(0, 2); // BTYPE = 00, stored
    writer.align_to_byte(); // LEN/NLEN and data are byte-aligned

    let len = bytes.len() as u16;
    writer.write_bits(len as u32, 16);
    writer.write_bits((!len) as u32, 16); // NLEN = one's-complement of LEN
    for &byte in bytes {
        writer.write_bits(byte as u32, 8);
    }
}

/// Emit `bytes` as one or more stored blocks, splitting on the 65535-byte
/// per-block limit; only the last block carries `is_final`.
pub fn deflate_stored(bytes: &[u8], writer: &mut BitWriter, is_final: bool) {
    if bytes.is_empty() {
        deflate_stored_block(&[], writer, is_final);
        return;
    }
    let mut chunks = bytes.chunks(0xFFFF).peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        deflate_stored_block(chunk, writer, is_final && is_last);
    }
}

/// Write a token body using already-built canonical codes and their lengths.
/// Shared by the dynamic and fixed emitters — only the source of the tables
/// differs (computed from frequencies vs. the fixed RFC tables).
fn write_token_body(
    body: &[Token],
    litlen_codes: &[Option<u16>],
    litlen_lengths: &[u8],
    dist_codes: &[Option<u16>],
    dist_lengths: &[u8],
    writer: &mut BitWriter,
) {
    for token in body {
        match token {
            Token::Literal(byte) => {
                let s = *byte as usize;
                writer.write_code(litlen_codes[s].unwrap(), litlen_lengths[s]);
            }
            Token::EndOfBlock => {
                writer.write_code(litlen_codes[256].unwrap(), litlen_lengths[256]);
            }
            Token::Match { length, distance } => {
                let (lsym, lbits, lval) = length_to_symbol(*length);
                writer.write_code(litlen_codes[lsym].unwrap(), litlen_lengths[lsym]);
                if lbits > 0 {
                    writer.write_bits(lval, lbits);
                }
                let (dsym, dbits, dval) = distance_to_symbol(*distance);
                writer.write_code(dist_codes[dsym].unwrap(), dist_lengths[dsym]);
                if dbits > 0 {
                    writer.write_bits(dval, dbits);
                }
            }
        }
    }
}

/// Re-encode a token stream as a complete raw-DEFLATE stream: one final dynamic
/// block. Any intermediate [`Token::EndOfBlock`] markers (from a multi-block
/// decode) are dropped and a single one is appended, so the whole content
/// becomes one block that decompresses to the same bytes.
pub fn deflate(tokens: &[Token]) -> Vec<u8> {
    let mut body: Vec<Token> = tokens
        .iter()
        .filter(|t| !matches!(t, Token::EndOfBlock))
        .cloned()
        .collect();
    body.push(Token::EndOfBlock);

    let mut writer = BitWriter::new();
    deflate_dynamic_block(&body, &mut writer, true);
    writer.finish()
}

/// Tally literal/length and distance symbol frequencies over a token stream.
/// Exposed to `stego`, which starts a stego block's tables from a body's real
/// symbols (so the body's matches get coded) before over-allocating.
pub(crate) fn count_frequencies(tokens: &[Token]) -> ([u32; 286], [u32; 30]) {
    let mut litlen = [0u32; 286];
    let mut dist = [0u32; 30];
    for token in tokens {
        match token {
            Token::Literal(byte) => litlen[*byte as usize] += 1,
            Token::EndOfBlock => litlen[256] += 1,
            Token::Match { length, distance } => {
                litlen[length_to_symbol(*length).0] += 1;
                dist[distance_to_symbol(*distance).0] += 1;
            }
        }
    }
    (litlen, dist)
}

/// Index of the last nonzero entry, or `None` if every entry is zero.
fn last_nonzero(slice: &[u8]) -> Option<usize> {
    slice.iter().rposition(|&x| x != 0)
}

/// Map a match length (3..=258) to its litlen symbol (257..=285), its extra-bit
/// count, and their value.
fn length_to_symbol(length: u16) -> (usize, u8, u32) {
    let idx = tables::LENGTH_BASE
        .iter()
        .rposition(|&base| base <= length)
        .expect("match length below the minimum of 3");
    (
        257 + idx,
        tables::LENGTH_EXTRA_BITS[idx],
        (length - tables::LENGTH_BASE[idx]) as u32,
    )
}

/// Map a match distance (1..=32768) to its distance symbol (0..=29), its
/// extra-bit count, and their value.
fn distance_to_symbol(distance: u16) -> (usize, u8, u32) {
    let idx = tables::DIST_BASE
        .iter()
        .rposition(|&base| base <= distance)
        .expect("match distance below the minimum of 1");
    (
        idx,
        tables::DIST_EXTRA_BITS[idx],
        (distance - tables::DIST_BASE[idx]) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::{inflate, tokens_to_bytes};
    use proptest::prelude::*;
    use std::io::Read;

    // Fixed-Huffman "hello, hello!" stream (single block, includes a match).
    const HELLO: &[u8] = &[
        0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0xc8, 0x00, 0x51, 0x8a, 0x00,
    ];

    /// Raw-DEFLATE compress with stock zlib (a re-encode oracle).
    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    /// Decode code-length commands back into code lengths — the inverse we test
    /// the encoder against (mirrors the decoder's RLE expansion).
    fn rle_decode(commands: &[ClCommand]) -> Vec<u8> {
        let mut out = Vec::new();
        for cmd in commands {
            match cmd.symbol {
                0..=15 => out.push(cmd.symbol),
                16 => {
                    let previous = *out.last().unwrap();
                    out.resize(out.len() + (cmd.extra_value + 3) as usize, previous);
                }
                17 => out.resize(out.len() + (cmd.extra_value + 3) as usize, 0),
                18 => out.resize(out.len() + (cmd.extra_value + 11) as usize, 0),
                _ => unreachable!("code-length symbols are 0..=18"),
            }
        }
        out
    }

    #[test]
    fn a_15_bit_code_forces_the_maximum_hclen() {
        // Fibonacci frequencies are the worst case for Huffman depth: with
        // enough symbols the longest code hits DEFLATE's 15-bit cap. That puts
        // the VALUE 15 into the code-length alphabet, and 15 is the LAST entry
        // of CODE_LENGTH_ORDER — so HCLEN must come out at its maximum of 19,
        // or the decoder never receives that symbol's code length and rebuilds
        // the wrong table. Every other test here stays far short of a 15-bit
        // code, leaving the top of the HCLEN range untested.
        // Each weight equal to the sum of all lighter ones makes every Huffman
        // merge tie with the next symbol, building a maximally lopsided tree.
        // Twenty symbols would need 19 bits unlimited, so the cap binds and the
        // longest code lands exactly on 15. Driving the frequencies directly
        // (the same door `stego` uses) keeps this cheap — the body itself never
        // has to contain the hundreds of thousands of tokens those weights imply.
        let mut litlen_freq = [0u32; 286];
        litlen_freq[0] = 1;
        litlen_freq[1] = 1;
        let mut weight = 2u32;
        for freq in litlen_freq.iter_mut().take(20).skip(2) {
            *freq = weight;
            weight *= 2;
        }
        litlen_freq[256] = 1; // end-of-block
        let dist_freq = [0u32; 30];

        // The premise: this really does reach the cap.
        let lengths = code_lengths_from_frequencies(&litlen_freq, 15);
        assert!(
            lengths.contains(&15),
            "expected a 15-bit code, longest was {:?}",
            lengths.iter().max()
        );

        let body = vec![Token::EndOfBlock];
        let mut writer = BitWriter::new();
        deflate_dynamic_block_from_freqs(&body, &litlen_freq, &dist_freq, &mut writer, true);
        let emitted = writer.finish();

        assert_eq!(inflate(emitted.clone()).unwrap(), body);
        let mut theirs = Vec::new();
        flate2::read::DeflateDecoder::new(&emitted[..])
            .read_to_end(&mut theirs)
            .unwrap();
        assert_eq!(theirs, b"");
    }

    #[test]
    fn encodes_a_long_zero_run_as_code_18() {
        let commands = rle_encode_lengths(&[0; 20]);
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].symbol, 18);
        assert_eq!(rle_decode(&commands), vec![0; 20]);
    }

    #[test]
    fn encodes_repeats_as_code_16() {
        // Value 5 seven times: one literal 5, then code 16 repeating it 6 more.
        let commands = rle_encode_lengths(&[5; 7]);
        assert_eq!(commands[0].symbol, 5);
        assert_eq!(commands[1].symbol, 16);
        assert_eq!(rle_decode(&commands), vec![5; 7]);
    }

    #[test]
    fn short_runs_stay_literal() {
        // Two zeros then two fives: nothing long enough for a run code (need 3+).
        let lengths = vec![0, 0, 5, 5];
        let commands = rle_encode_lengths(&lengths);
        assert!(commands.iter().all(|c| c.symbol <= 15));
        assert_eq!(rle_decode(&commands), lengths);
    }

    #[test]
    fn emit_then_decode_roundtrips() {
        // Take a real single-block token stream (with a match), emit it as a
        // dynamic block, and recover both the tokens and the bytes.
        let original = inflate(HELLO.to_vec()).unwrap();
        let mut writer = BitWriter::new();
        deflate_dynamic_block(&original, &mut writer, true);
        let emitted = writer.finish();

        // Our own decoder recovers the identical token stream.
        assert_eq!(inflate(emitted.clone()).unwrap(), original);

        // Stock zlib decompresses our hand-built block to the right bytes.
        let mut theirs = Vec::new();
        flate2::read::DeflateDecoder::new(&emitted[..])
            .read_to_end(&mut theirs)
            .unwrap();
        assert_eq!(theirs, b"hello, hello!");
    }

    #[test]
    fn reencode_roundtrips_a_fixture() {
        // Decode a real stream to tokens, re-emit as one block, bytes survive.
        let tokens = inflate(HELLO.to_vec()).unwrap();
        let reemitted = deflate(&tokens);
        let redecoded = inflate(reemitted).unwrap();
        assert_eq!(tokens_to_bytes(&redecoded).unwrap(), b"hello, hello!");
    }

    #[test]
    fn fixed_block_emit_roundtrips() {
        // A literal run and a back-reference, emitted as one fixed block; both
        // our decoder and stock zlib must agree.
        let body = vec![
            Token::Literal(b'a'),
            Token::Literal(b'b'),
            Token::Literal(b'c'),
            Token::Match {
                length: 3,
                distance: 3,
            }, // copy "abc" -> "abcabc"
            Token::EndOfBlock,
        ];
        let mut writer = BitWriter::new();
        deflate_fixed_block(&body, &mut writer, true);
        let emitted = writer.finish();

        // Our decoder recovers the identical tokens (the match survives).
        assert_eq!(inflate(emitted.clone()).unwrap(), body);

        let mut theirs = Vec::new();
        flate2::read::DeflateDecoder::new(&emitted[..])
            .read_to_end(&mut theirs)
            .unwrap();
        assert_eq!(theirs, b"abcabc");
    }

    #[test]
    fn stored_block_emit_roundtrips() {
        // Raw bytes (including a NUL and high byte) survive a stored block under
        // both our decoder and stock zlib.
        let data = b"raw \x00 stored \xff bytes, not compressed";
        let mut writer = BitWriter::new();
        deflate_stored_block(data, &mut writer, true);
        let emitted = writer.finish();

        assert_eq!(
            tokens_to_bytes(&inflate(emitted.clone()).unwrap()).unwrap(),
            data
        );
        let mut theirs = Vec::new();
        flate2::read::DeflateDecoder::new(&emitted[..])
            .read_to_end(&mut theirs)
            .unwrap();
        assert_eq!(theirs, data);
    }

    #[test]
    fn stored_splits_past_the_length_limit() {
        // More than 65535 bytes must become several stored blocks and still
        // round-trip (only the last block is final).
        let data = vec![0x5A; 0xFFFF * 2 + 100];
        let mut writer = BitWriter::new();
        deflate_stored(&data, &mut writer, true);
        let emitted = writer.finish();

        assert_eq!(
            tokens_to_bytes(&inflate(emitted.clone()).unwrap()).unwrap(),
            data
        );
        let mut theirs = Vec::new();
        flate2::read::DeflateDecoder::new(&emitted[..])
            .read_to_end(&mut theirs)
            .unwrap();
        assert_eq!(theirs, data);
    }

    proptest! {
        // Encoding then decoding any code-length sequence is the identity.
        #[test]
        fn rle_roundtrips(lengths in prop::collection::vec(0u8..16, 0..400)) {
            let commands = rle_encode_lengths(&lengths);
            prop_assert_eq!(rle_decode(&commands), lengths);
        }

        // Any literal run emits to a dynamic block that both our decoder and
        // stock zlib read back to the original bytes.
        #[test]
        fn dynamic_emit_roundtrips(data in prop::collection::vec(any::<u8>(), 1..300)) {
            let mut tokens: Vec<Token> = data.iter().map(|&b| Token::Literal(b)).collect();
            tokens.push(Token::EndOfBlock);

            let mut writer = BitWriter::new();
            deflate_dynamic_block(&tokens, &mut writer, true);
            let emitted = writer.finish();

            let redecoded = inflate(emitted.clone()).unwrap();
            prop_assert_eq!(tokens_to_bytes(&redecoded).unwrap(), data.clone());

            let mut theirs = Vec::new();
            flate2::read::DeflateDecoder::new(&emitted[..])
                .read_to_end(&mut theirs)
                .unwrap();
            prop_assert_eq!(theirs, data);
        }

        // The same for a fixed block: any literal run round-trips through the
        // predefined tables under both our decoder and stock zlib.
        #[test]
        fn fixed_emit_roundtrips(data in prop::collection::vec(any::<u8>(), 1..300)) {
            let mut tokens: Vec<Token> = data.iter().map(|&b| Token::Literal(b)).collect();
            tokens.push(Token::EndOfBlock);

            let mut writer = BitWriter::new();
            deflate_fixed_block(&tokens, &mut writer, true);
            let emitted = writer.finish();

            let redecoded = inflate(emitted.clone()).unwrap();
            prop_assert_eq!(tokens_to_bytes(&redecoded).unwrap(), data.clone());

            let mut theirs = Vec::new();
            flate2::read::DeflateDecoder::new(&emitted[..])
                .read_to_end(&mut theirs)
                .unwrap();
            prop_assert_eq!(theirs, data);
        }

        // The core "take apart, put back together" invariant: decode stock-zlib
        // output to tokens, re-emit as one block, recover the same bytes — under
        // both our decoder and stock zlib.
        #[test]
        fn reencode_preserves_bytes(data in prop::collection::vec(any::<u8>(), 1..2000)) {
            let tokens = inflate(zlib_compress(&data)).unwrap();
            let reemitted = deflate(&tokens);
            prop_assert_eq!(
                tokens_to_bytes(&inflate(reemitted.clone()).unwrap()).unwrap(),
                data.clone()
            );
            let mut theirs = Vec::new();
            flate2::read::DeflateDecoder::new(&reemitted[..])
                .read_to_end(&mut theirs)
                .unwrap();
            prop_assert_eq!(theirs, data);
        }
    }
}
