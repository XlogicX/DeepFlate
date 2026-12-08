//! LZ77 compressor correctness, over arbitrary bytes.
//!
//! `lz::compress` must never panic and its tokens must reproduce the input two
//! ways: replayed directly (`tokens_to_bytes`), and emitted through the real
//! encoder then decompressed by stock zlib. This hardens the newest code — the
//! match-finder and its overlapping/boundary matches — against any input.

#![forbid(unsafe_code)]

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Read;

fn zlib(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(bytes)
        .read_to_end(&mut out)
        .ok()
        .map(|_| out)
}

fuzz_target!(|data: &[u8]| {
    let tokens = deepflate::lz::compress(data);

    let replay = deepflate::inflate::tokens_to_bytes(&tokens).expect("compressed tokens must replay");
    assert_eq!(replay, data, "LZ replay lost the input");

    let emitted = deepflate::deflate::deflate(&tokens);
    let reference = zlib(&emitted).expect("compressed-and-emitted stream must be valid DEFLATE");
    assert_eq!(reference, data, "zlib decode of our compression lost the input");
});
