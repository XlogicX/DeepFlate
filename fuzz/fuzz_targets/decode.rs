//! Parser hardening + decode differential.
//!
//! Feeds arbitrary bytes to the DEFLATE parser. Two properties:
//!   1. It must never panic / hang / read out of bounds — any panic on untrusted
//!      input is a bug (the parser returns `Err`, never `unwrap`s). libFuzzer
//!      catches these automatically just by running the code.
//!   2. When BOTH our decoder and stock zlib fully decode the input, they must
//!      agree on the bytes. We deliberately do not police the strict/lenient
//!      boundary: flate2/miniz accepts empty and truncated input, returning
//!      partial output, whereas we require a complete stream (a final block) per
//!      RFC 1951. So agreement is asserted only when both succeed — that still
//!      catches a stream both accept but decode differently (a real bug).

#![forbid(unsafe_code)]

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Read;

/// Our full decode: parse to tokens, then replay to bytes (both fallible).
fn ours(bytes: &[u8]) -> Result<Vec<u8>, deepflate::error::DeflateError> {
    let tokens = deepflate::inflate::inflate(bytes.to_vec())?;
    deepflate::inflate::tokens_to_bytes(&tokens)
}

/// Stock zlib raw-DEFLATE decode, or `None` if it reports an error.
fn zlib(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(bytes)
        .read_to_end(&mut out)
        .ok()
        .map(|_| out)
}

fuzz_target!(|data: &[u8]| {
    // Property 1 is implicit: running `ours` on arbitrary bytes must not
    // panic / hang / read out of bounds.
    if let (Ok(ours), Some(reference)) = (ours(data), zlib(data)) {
        // Property 2: when both fully decode, they must agree.
        assert_eq!(ours, reference, "our decode disagreed with zlib");
    }
});
