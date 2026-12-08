//! Watermark variant-generator hardening.
//!
//! `variants_of_compressed` on arbitrary bytes must never panic, and every
//! variant it returns must be valid DEFLATE decompressing to the SAME bytes the
//! input decodes to, with all variants byte-distinct — the two watermark
//! invariants (unchanged output, unique hashes) checked cross-tool against zlib.

#![forbid(unsafe_code)]

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::collections::HashSet;
use std::io::Read;

fn ours(bytes: &[u8]) -> Option<Vec<u8>> {
    let tokens = deepflate::inflate::inflate(bytes.to_vec()).ok()?;
    deepflate::inflate::tokens_to_bytes(&tokens).ok()
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(bytes)
        .read_to_end(&mut out)
        .expect("variant must be valid DEFLATE");
    out
}

fuzz_target!(|input: (Vec<u8>, u8)| {
    let (compressed, count) = input;
    // Keep the per-input work bounded so the fuzzer stays fast.
    let count = (count % 16) as usize;

    if let Ok(variants) = deepflate::variate::variants_of_compressed(&compressed, count) {
        // A successful call means the input decoded and replayed.
        let cover = ours(&compressed).expect("variants succeeded, so decode must too");
        let mut seen = HashSet::new();
        for v in &variants {
            assert_eq!(zlib(v), cover, "variant did not decompress to the cover");
            assert!(seen.insert(v.clone()), "duplicate variant produced");
        }
    }
});
