//! Milestone 2 — Huffman-table steganography (embed side only).
//!
//! DeepFlate *embeds*; DeflateDefector `--rip` *extracts*. There is deliberately
//! no extractor here — keeping one source of truth for extraction guarantees the
//! two tools stay one-to-one (see the gated `tests/rip_interop.rs`).
//!
//! The stego channel is which literal/length symbols a dynamic block's table
//! codes: bit `p` of the (framed) message set ⟺ symbol `p` coded. A stego
//! block may *also* emit real cover data. A cover **literal** must be one of the
//! block's coded symbols (else `--rip` reads it as message and corrupts it), but
//! a **match** rides free — its length symbol is ≥ 256 and its distance lives in
//! a separate table, both of which `--rip` ignores. So the cover flows as a
//! DEFLATE token stream and keeps its LZ compression.
//!
//! Two entry points, both converging on [`embed_tokens`]:
//! - [`embed_with_cover`] — compress raw cover bytes with a message (workflow b);
//! - [`wedge`] — slip a message into an *already-compressed* stream (workflow a).
//!
//! [`embed`] is the degenerate no-cover shorthand. Messages are framed —
//! `"DF" + version + u32 length + message` — and split into 32-byte chunks, one
//! stego block each; cover the stego blocks cannot carry rides in a trailing
//! fixed block. The carrier decompresses to exactly the cover.

use crate::bitio::BitWriter;
use crate::container;
use crate::deflate::{
    count_frequencies, deflate_dynamic_block_from_freqs, deflate_fixed_block, deflate_stored,
};
use crate::error::DeflateError;
use crate::inflate::{MAX_OUTPUT, inflate, tokens_to_bytes_with_limit};
use crate::lz;
use crate::token::Token;

/// Frame magic: the first two framed bytes.
pub const MAGIC: [u8; 2] = *b"DF";
/// Current frame version.
pub const VERSION: u8 = 1;
/// Frame header length: magic (2) + version (1) + u32 length (4).
pub const HEADER_LEN: usize = 7;
/// Bytes carried per block (256 bits).
pub const CHUNK: usize = 32;

/// Frame a message: `"DF" + version + u32 big-endian length + message`. This is
/// the byte stream that gets spread across the block tables; `--rip` reads it
/// back verbatim.
pub fn frame(message: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(HEADER_LEN + message.len());
    framed.extend_from_slice(&MAGIC);
    framed.push(VERSION);
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    framed
}

/// Embed a message with no cover: the stream decodes to nothing, but its tables
/// carry the framed message, 32 bytes per block. Shorthand for
/// [`embed_with_cover`] with an empty cover; recover with `deflatedefector --rip`.
pub fn embed(message: &[u8]) -> Vec<u8> {
    embed_with_cover(&[], message)
}

/// Wedge a message into an existing raw-DEFLATE stream (workflow a): decode
/// `compressed` to its LZ tokens and re-emit them with message-carrying tables.
/// The result decompresses to the same cover bytes as `compressed`, but its
/// Huffman tables now carry the message. Matches in the original are preserved,
/// so the wedge stays compressed instead of expanding to literals.
///
/// Returns [`DeflateError`] if `compressed` is not a valid raw-DEFLATE stream —
/// including one that parses but cannot replay (a match whose distance points
/// before the output start). `inflate` alone does not catch that; re-emitting
/// such tokens would yield an *invalid* carrier, so we validate the cover
/// actually replays before embedding. (Regression: found by the `wedge` fuzzer.)
///
/// Also returns [`DeflateError::OutputTooLarge`] if the cover would decompress
/// past [`MAX_OUTPUT`]; see [`wedge_with_limit`] to choose a different bound.
pub fn wedge(compressed: &[u8], message: &[u8]) -> Result<Vec<u8>, DeflateError> {
    wedge_with_limit(compressed, message, MAX_OUTPUT)
}

/// [`wedge`], but with the caller's own ceiling on how far `compressed` may
/// expand. Use this when a legitimately huge cover trips the default.
pub fn wedge_with_limit(
    compressed: &[u8],
    message: &[u8],
    limit: usize,
) -> Result<Vec<u8>, DeflateError> {
    let cover = inflate(compressed.to_vec())?;
    tokens_to_bytes_with_limit(&cover, limit)?; // reject un-replayable or oversized streams
    Ok(embed_tokens(&cover, message))
}

/// [`wedge`], but transparent to a gzip/zlib wrapper around the DEFLATE stream.
///
/// A `.gz` file or a `zlib.compress` blob wraps the raw DEFLATE that [`wedge`]
/// expects; this peels the wrapper, wedges the core, and re-seals it so the
/// output is the *same kind* of file — a valid `.gz` in, a valid `.gz` out. A
/// bare DEFLATE stream passes straight through to [`wedge`]. The wrapper's
/// checksums cover the decompressed bytes, which the wedge preserves, so they
/// stay valid unchanged (see [`crate::container`]).
pub fn wedge_container(input: &[u8], message: &[u8]) -> Result<Vec<u8>, DeflateError> {
    wedge_container_with_limit(input, message, MAX_OUTPUT)
}

/// [`wedge_container`] with the caller's own expansion ceiling (see
/// [`wedge_with_limit`]).
pub fn wedge_container_with_limit(
    input: &[u8],
    message: &[u8],
    limit: usize,
) -> Result<Vec<u8>, DeflateError> {
    let (framing, core) = container::unwrap(input)?;
    let wedged = wedge_with_limit(&core, message, limit)?;
    container::rewrap(&framing, &wedged)
}

/// Embed `message` into a carrier that decompresses to exactly `cover`
/// (workflow b): LZ77-compress the cover into tokens, then hand off to
/// [`embed_tokens`]. The matches ride the stego blocks for free, so the carrier
/// stays compressed rather than expanding to one literal per byte.
pub fn embed_with_cover(cover: &[u8], message: &[u8]) -> Vec<u8> {
    embed_tokens(&lz::compress(cover), message)
}

/// The shared embedding core: weave `message` into a carrier that decompresses
/// to whatever the `cover` token stream decodes to.
///
/// The framed message is split into 32-byte chunks; each chunk becomes one
/// stego dynamic block whose litlen table codes exactly the symbols the chunk
/// selects. A block greedily emits the next run of cover tokens: a **match**
/// always (its symbols are invisible to `--rip`), a **literal** only while its
/// byte is in the chunk's coded set — since `--rip` reads a block's coded 0..255
/// symbols *as* the message chunk, emitting an out-of-set literal would need it
/// coded and corrupt the message. So we stop at the first out-of-set literal and
/// move on. Cover left once every chunk is placed rides one trailing fixed
/// block (which has no dynamic table for `--rip` to misread). Intermediate
/// end-of-block markers from a multi-block decode are dropped.
pub fn embed_tokens(cover: &[Token], message: &[u8]) -> Vec<u8> {
    let framed = frame(message);
    let chunk_count = framed.len().div_ceil(CHUNK); // >= 1: the frame has a header
    let mut writer = BitWriter::new();
    let mut pos = 0;

    for i in 0..chunk_count {
        let mut chunk = [0u8; CHUNK];
        let start = i * CHUNK;
        let end = (start + CHUNK).min(framed.len());
        chunk[..end - start].copy_from_slice(&framed[start..end]);
        let coded = chunk_coded_symbols(&chunk);

        // Greedily take cover tokens for this block. Order matters (the cover
        // must decode back verbatim), so an out-of-set literal stops the run
        // rather than being skipped.
        let mut body = Vec::new();
        while pos < cover.len() {
            match &cover[pos] {
                Token::Literal(byte) if !coded[*byte as usize] => break,
                Token::EndOfBlock => {} // block boundary from decode; drop it
                other => body.push(other.clone()),
            }
            pos += 1;
        }
        body.push(Token::EndOfBlock);

        // Exactly one block sets BFINAL: the last one emitted. That is this
        // stego block only if it is the final chunk and no cover remains to
        // need a trailing fixed block.
        let is_final = i == chunk_count - 1 && pos == cover.len();
        emit_stego_block(&coded, &body, &mut writer, is_final);
    }

    // Cover the stego blocks could not carry rides in a trailing cover-only
    // block: fixed, or stored when that is smaller (an incompressible tail).
    if pos < cover.len() {
        emit_cover_only(&cover[pos..], &mut writer);
    }

    writer.finish()
}

/// Emit the trailing cover-only run as the stream's final block(s). A run with
/// any match must be a fixed block — stored blocks hold only raw bytes, and a
/// match may point back into an earlier block. An all-literal run (the
/// incompressible case) picks whichever of stored / fixed is smaller.
fn emit_cover_only(tokens: &[Token], writer: &mut BitWriter) {
    // The run's bytes, but only if it is all literals; a single match makes this
    // `None` (and collecting into `Option` short-circuits at that first match).
    let literal_bytes: Option<Vec<u8>> = tokens
        .iter()
        .filter(|t| !matches!(t, Token::EndOfBlock))
        .map(|t| match t {
            Token::Literal(byte) => Some(*byte),
            _ => None,
        })
        .collect();

    match literal_bytes {
        Some(bytes) if stored_beats_fixed(&bytes) => deflate_stored(&bytes, writer, true),
        _ => {
            let mut body: Vec<Token> = tokens
                .iter()
                .filter(|t| !matches!(t, Token::EndOfBlock))
                .cloned()
                .collect();
            body.push(Token::EndOfBlock);
            deflate_fixed_block(&body, writer, true);
        }
    }
}

/// Would a stored block encode `bytes` in fewer bits than a fixed block? Fixed
/// literal codes are 8 bits below 144 and 9 bits at/above it (RFC 1951 §3.2.6),
/// plus a 7-bit end-of-block; a stored block is 8 bits/byte plus a 40-bit header
/// per 65535-byte chunk. The ≤ 7 bits of byte-alignment padding are ignored.
fn stored_beats_fixed(bytes: &[u8]) -> bool {
    let fixed_bits = bytes
        .iter()
        .map(|&b| if b < 144 { 8 } else { 9 })
        .sum::<usize>()
        + 7;
    let chunks = bytes.len().div_ceil(0xFFFF).max(1);
    let stored_bits = bytes.len() * 8 + chunks * 40;
    stored_bits < fixed_bits
}

/// Which litlen symbols a 32-byte chunk selects: `coded[p]` is true iff bit `p`
/// (MSB-first across the chunk) is set — exactly the set `--rip` reads back.
fn chunk_coded_symbols(chunk: &[u8; CHUNK]) -> [bool; 256] {
    let mut coded = [false; 256];
    for (byte_index, &byte) in chunk.iter().enumerate() {
        for bit in 0..8 {
            if (byte >> (7 - bit)) & 1 == 1 {
                coded[byte_index * 8 + bit] = true;
            }
        }
    }
    coded
}

/// Emit one stego dynamic block. Its litlen table codes exactly `coded` (the
/// chunk's selected symbols) plus end-of-block, one filler length code, and
/// whatever length/distance symbols `body`'s matches need. `body` is the cover
/// run to emit, ending in EOB; every *literal* in it must be one of the `coded`
/// symbols, but matches ride free.
fn emit_stego_block(coded: &[bool; 256], body: &[Token], writer: &mut BitWriter, is_final: bool) {
    // Start from the body's real frequencies — this codes any match's length and
    // distance symbols and gives frequent cover bytes shorter codes — then force
    // the message's coded set to appear even where the body never emits it (the
    // over-allocation that is the actual channel).
    let (mut litlen_freq, dist_freq) = count_frequencies(body);
    for (symbol, &is_coded) in coded.iter().enumerate() {
        if is_coded {
            litlen_freq[symbol] = litlen_freq[symbol].max(1);
        }
    }
    litlen_freq[256] = litlen_freq[256].max(1); // end-of-block
    // One length symbol coded but never used, so the litlen table stays a
    // COMPLETE prefix code even for an all-zero chunk with no cover (which would
    // otherwise code only EOB — a lone, incomplete 1-bit code zlib rejects).
    // `--rip` ignores every symbol >= 256, so this does not disturb the channel.
    litlen_freq[257] = litlen_freq[257].max(1);
    deflate_dynamic_block_from_freqs(body, &litlen_freq, &dist_freq, writer, is_final);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::{inflate, tokens_to_bytes};
    use proptest::prelude::*;
    use std::io::Read;

    /// Decompress `stream` with stock zlib — the independent fidelity/validity
    /// oracle (Invariant 3).
    fn zlib_inflate(stream: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(stream)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    /// The carrier's block structure as our decoder sees it: how many
    /// `EndOfBlock` markers it contains, and any tokens after the last one.
    ///
    /// Every dynamic and fixed block ends in an EOB; a **stored** block carries
    /// raw bytes and emits none. So the count is "number of non-stored blocks",
    /// and a non-empty tail means the stream ended in a stored block. That is
    /// enough to assert which *encoding decision* `embed_tokens` made, not just
    /// that the cover survived it.
    fn eob_count_and_tail(stream: &[u8]) -> (usize, Vec<Token>) {
        let tokens = inflate(stream.to_vec()).unwrap();
        let eobs = tokens
            .iter()
            .filter(|t| matches!(t, Token::EndOfBlock))
            .count();
        let tail = match tokens.iter().rposition(|t| matches!(t, Token::EndOfBlock)) {
            Some(last) => tokens[last + 1..].to_vec(),
            None => tokens,
        };
        (eobs, tail)
    }

    /// Raw-DEFLATE compress with stock zlib — a source of real streams (with LZ
    /// matches) to feed [`wedge`].
    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn frame_has_the_expected_header() {
        let framed = frame(b"hi");
        assert_eq!(&framed[..2], b"DF");
        assert_eq!(framed[2], VERSION);
        assert_eq!(&framed[3..7], &[0, 0, 0, 2]); // length 2, u32 big-endian
        assert_eq!(&framed[7..], b"hi");
    }

    #[test]
    fn embed_produces_a_valid_carrier_that_decodes_to_nothing() {
        // DeepFlate's job: emit a valid DEFLATE stream that decompresses to
        // empty. Message recovery is DeflateDefector's job (see rip_interop).
        let long: Vec<u8> = (0..=255).collect();
        let zeros = [0u8; 40]; // forces an all-zero chunk (completeness edge)
        for message in [&b""[..], b"short", &long[..], &zeros[..]] {
            let stream = embed(message);
            assert_eq!(
                tokens_to_bytes(&inflate(stream.clone()).unwrap()).unwrap(),
                b""
            );
            assert_eq!(
                zlib_inflate(&stream),
                b"",
                "zlib should also decode our carrier to empty"
            );
        }
    }

    #[test]
    fn embed_with_cover_reproduces_the_cover() {
        // Invariant 1 across assorted covers and messages: the carrier
        // decompresses to exactly the cover, under both our decoder and zlib.
        let all_bytes: Vec<u8> = (0..=255).collect();
        let covers: [&[u8]; 5] = [
            b"",
            b"hello world",
            b"The quick brown fox jumps over the lazy dog.",
            &all_bytes[..],
            &[0u8; 100],
        ];
        let messages: [&[u8]; 4] = [
            b"",
            b"p",
            b"a longer message that spans several chunks!!",
            &[0xFFu8; 40],
        ];
        for cover in covers {
            for message in messages {
                let stream = embed_with_cover(cover, message);
                assert_eq!(
                    tokens_to_bytes(&inflate(stream.clone()).unwrap()).unwrap(),
                    cover,
                    "our decode mismatch (cover len {}, message len {})",
                    cover.len(),
                    message.len(),
                );
                assert_eq!(
                    zlib_inflate(&stream),
                    cover,
                    "zlib decode mismatch (cover len {}, message len {})",
                    cover.len(),
                    message.len(),
                );
            }
        }
    }

    #[test]
    fn cover_fully_rides_a_chunk_that_codes_every_symbol() {
        // A chunk of all-0xFF codes every litlen symbol, so a stego block built
        // from it can carry any cover byte at all — the whole remaining cover
        // rides in one go and nothing is left for a trailing block.
        //
        // Which chunk that is matters, and is checked below rather than assumed:
        // the frame header ("DF", version, u32 length) sits at the front of
        // chunk 0, leaving most low symbols uncoded there, so the cover waits
        // until chunk 1 before it can move.
        //
        // Asserting the block COUNT is what pins the greedy take-cover loop.
        // Cover fidelity alone cannot see it: if the loop stopped early, or
        // never ran, the leftover would simply move to an extra block and still
        // decompress perfectly.
        let cover: Vec<u8> = (0..=255).cycle().take(500).collect();
        let message = [0xFFu8; 64];
        let framed = frame(&message);

        let mut first = [0u8; CHUNK];
        first.copy_from_slice(&framed[..CHUNK]);
        let mut second = [0u8; CHUNK];
        second.copy_from_slice(&framed[CHUNK..2 * CHUNK]);
        assert!(
            !chunk_coded_symbols(&first).iter().all(|&c| c),
            "the frame header should leave chunk 0 short of coding everything"
        );
        assert!(
            chunk_coded_symbols(&second).iter().all(|&c| c),
            "chunk 1 lies inside the 0xFF message and should code every symbol"
        );

        let stream = embed_with_cover(&cover, &message);
        let (eobs, tail) = eob_count_and_tail(&stream);
        assert_eq!(
            eobs,
            framed.len().div_ceil(CHUNK),
            "expected exactly one block per message chunk (no trailing cover-only block)"
        );
        assert!(tail.is_empty(), "no stored tail expected");

        assert_eq!(
            tokens_to_bytes(&inflate(stream.clone()).unwrap()).unwrap(),
            cover
        );
        assert_eq!(zlib_inflate(&stream), cover);
    }

    #[test]
    fn the_carrier_ends_at_its_final_block() {
        // Nothing may follow the BFINAL block. Bytes past it decode to nothing,
        // so no decoder complains and cover fidelity stays perfect — but for a
        // steganographic carrier, unexplained trailing padding is exactly the
        // kind of artifact that distinguishes it from an ordinary stream. zlib
        // reports how much it actually consumed, which is the only way to see
        // padding our own token-level checks look straight past.
        let covers: [&[u8]; 3] = [b"", b"hello world", &[0xFFu8; 40]];
        for cover in covers {
            for message in [&b""[..], b"hello"] {
                let stream = embed_with_cover(cover, message);
                let mut decoder = flate2::read::DeflateDecoder::new(&stream[..]);
                let mut out = Vec::new();
                decoder.read_to_end(&mut out).unwrap();
                assert_eq!(
                    decoder.total_in() as usize,
                    stream.len(),
                    "carrier has {} unconsumed trailing byte(s) (cover {}, message {})",
                    stream.len() - decoder.total_in() as usize,
                    cover.len(),
                    message.len(),
                );
            }
        }
    }

    #[test]
    fn short_uncodeable_tail_picks_a_fixed_block() {
        // 0xFF is not in the coded set of an empty message's only chunk, so
        // these ten literals cannot ride the stego block and become a trailing
        // cover-only block. Ten bytes is too few for a stored block's 40-bit
        // header to pay off, so the choice must be FIXED — which ends in an EOB.
        let mut cover = vec![Token::Literal(0xFF); 10];
        cover.push(Token::EndOfBlock);
        let stream = embed_tokens(&cover, b"");

        let (eobs, tail) = eob_count_and_tail(&stream);
        assert_eq!(eobs, 2, "one stego block + one FIXED trailing block");
        assert!(
            tail.is_empty(),
            "a fixed block ends in EOB, so nothing follows"
        );
        assert_eq!(
            tokens_to_bytes(&inflate(stream).unwrap()).unwrap(),
            vec![0xFF; 10]
        );
    }

    #[test]
    fn long_uncodeable_tail_picks_a_stored_block() {
        // The same setup past the break-even: forty 0xFF bytes cost 9 bits each
        // in a fixed block but 8 in a stored one, so STORED wins. A stored block
        // emits no EndOfBlock, so the stego block's is the only one and the
        // cover trails after it.
        let mut cover = vec![Token::Literal(0xFF); 40];
        cover.push(Token::EndOfBlock);
        let stream = embed_tokens(&cover, b"");

        let (eobs, tail) = eob_count_and_tail(&stream);
        assert_eq!(
            eobs, 1,
            "the trailing block must be STORED (which emits no EOB)"
        );
        assert_eq!(tail, vec![Token::Literal(0xFF); 40]);
        assert_eq!(
            tokens_to_bytes(&inflate(stream).unwrap()).unwrap(),
            vec![0xFF; 40]
        );
    }

    #[test]
    fn embed_with_cover_compresses_repetitive_cover() {
        // Workflow (b) now LZ-compresses: a large repetitive cover yields a
        // carrier far smaller than the cover itself (the message overhead is
        // fixed, so compression dominates), and still round-trips.
        let cover = b"the quick brown fox jumps over the lazy dog. ".repeat(100);
        let carrier = embed_with_cover(&cover, b"tiny");
        assert!(
            carrier.len() < cover.len() / 3,
            "carrier {} should be far under cover {}",
            carrier.len(),
            cover.len()
        );
        assert_eq!(
            tokens_to_bytes(&inflate(carrier.clone()).unwrap()).unwrap(),
            cover
        );
        assert_eq!(zlib_inflate(&carrier), cover);
    }

    #[test]
    fn stored_beats_fixed_only_for_long_high_byte_runs() {
        // Bytes >= 144 cost 9 bits in a fixed block but 8 in a stored one, so a
        // long run of them favors stored once it outweighs the 40-bit header.
        assert!(stored_beats_fixed(&[0xFF; 100])); // 907 fixed vs 840 stored
        assert!(!stored_beats_fixed(&[0xFF; 10])); // short: the header dominates
        assert!(!stored_beats_fixed(&[0x00; 5000])); // low bytes: fixed is 8 bits too
    }

    #[test]
    fn stored_beats_fixed_flips_at_the_exact_break_even() {
        // Stored saves exactly one bit per 9-bit byte while paying 40 header
        // bits against fixed's 7-bit end-of-block, so it pulls ahead only past
        // 33 bytes: at 33 the two tie (304 bits each) and fixed keeps it.
        // Pinning both sides of that boundary is what makes the arithmetic
        // testable — a formula that is merely "about right" passes a 100-byte
        // check but not this one.
        assert!(
            !stored_beats_fixed(&[0xFF; 33]),
            "33 bytes ties, so fixed wins"
        );
        assert!(
            stored_beats_fixed(&[0xFF; 34]),
            "34 bytes is the first stored win"
        );

        // 144 is the first value costing 9 bits in a fixed block (RFC 1951
        // §3.2.6), so it behaves exactly like 0xFF; 143 costs 8 and can never
        // favor stored no matter how long the run.
        assert!(stored_beats_fixed(&[144u8; 34]));
        assert!(!stored_beats_fixed(&[143u8; 5000]));
    }

    #[test]
    fn incompressible_cover_roundtrips_through_stored_path() {
        // A pseudo-random (incompressible) cover has almost no repeats, so its
        // tail is all literals and takes the stored-block path. It must still
        // round-trip under both decoders.
        let cover: Vec<u8> = (0..4000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let carrier = embed_with_cover(&cover, b"embed me");
        assert_eq!(
            tokens_to_bytes(&inflate(carrier.clone()).unwrap()).unwrap(),
            cover
        );
        assert_eq!(zlib_inflate(&carrier), cover);
    }

    #[test]
    fn wedge_preserves_the_cover_and_its_matches() {
        // Compress content full of repeats (so zlib emits back-references),
        // wedge a message, and confirm the cover decodes identically under both
        // our decoder and zlib — proving the matches survive re-emission.
        let cover = b"abcabcabc the same the same the same abcabcabc".repeat(5);
        let compressed = zlib_compress(&cover);
        assert!(
            compressed.len() < cover.len(),
            "cover should actually compress"
        );

        let stego = wedge(&compressed, b"tucked in a compressed wedge").unwrap();
        assert_eq!(
            tokens_to_bytes(&inflate(stego.clone()).unwrap()).unwrap(),
            cover
        );
        assert_eq!(zlib_inflate(&stego), cover);
    }

    #[test]
    fn wedge_rejects_invalid_input() {
        // Inflating garbage fails cleanly as an Err, never a panic.
        assert!(wedge(&[0xff, 0xff, 0xff, 0xff], b"x").is_err());
    }

    #[test]
    fn wedge_rejects_a_stream_that_parses_but_cannot_replay() {
        // A fixed block with a match at output position 0 (distance 1, but
        // nothing yet to copy from): it PARSES into tokens, yet its distance
        // points before the output, so it cannot replay. wedge must reject it
        // rather than re-emit an invalid carrier. Regression for a bug the
        // `wedge` fuzz target found (`DistanceTooFar`).
        use crate::bitio::BitWriter;
        use crate::deflate::deflate_fixed_block;
        let mut writer = BitWriter::new();
        deflate_fixed_block(
            &[
                Token::Match {
                    length: 3,
                    distance: 1,
                },
                Token::EndOfBlock,
            ],
            &mut writer,
            true,
        );
        let bad_stream = writer.finish();

        // It parses, but does not replay.
        let tokens = inflate(bad_stream.clone()).unwrap();
        assert!(tokens_to_bytes(&tokens).is_err());

        // So wedge surfaces the error instead of producing a carrier.
        assert_eq!(wedge(&bad_stream, b"x"), Err(DeflateError::DistanceTooFar));
    }

    #[test]
    fn embed_tokens_carries_a_match() {
        // A hand-built cover token stream containing a match rides the blocks
        // and decodes back to the expanded bytes.
        let cover = vec![
            Token::Literal(b'x'),
            Token::Literal(b'y'),
            Token::Literal(b'z'),
            Token::Match {
                length: 3,
                distance: 3,
            }, // copy "xyz" -> "xyzxyz"
            Token::EndOfBlock,
        ];
        let stego = embed_tokens(&cover, b"a short message");
        assert_eq!(
            tokens_to_bytes(&inflate(stego.clone()).unwrap()).unwrap(),
            b"xyzxyz"
        );
        assert_eq!(zlib_inflate(&stego), b"xyzxyz");
    }

    proptest! {
        // Invariant 1, exhaustively: any cover survives embedding of any message
        // — recovered identically by our decoder and by stock zlib.
        #[test]
        fn cover_survives_embedding(
            cover in prop::collection::vec(any::<u8>(), 0..400),
            message in prop::collection::vec(any::<u8>(), 0..200),
        ) {
            let stream = embed_with_cover(&cover, &message);
            prop_assert_eq!(
                tokens_to_bytes(&inflate(stream.clone()).unwrap()).unwrap(),
                cover.clone()
            );
            prop_assert_eq!(zlib_inflate(&stream), cover);
        }

        // Wedging a real compressed stream preserves the cover — matches and all
        // — under both decoders. zlib introduces the matches that exercise the
        // free-riding match path.
        #[test]
        fn wedge_preserves_cover(data in prop::collection::vec(any::<u8>(), 0..600)) {
            let stego = wedge(&zlib_compress(&data), &[1, 2, 3]).unwrap();
            prop_assert_eq!(
                tokens_to_bytes(&inflate(stego.clone()).unwrap()).unwrap(),
                data.clone()
            );
            prop_assert_eq!(zlib_inflate(&stego), data);
        }
    }
}
