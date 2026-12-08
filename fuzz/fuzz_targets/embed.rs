//! The stego correctness differential — the highest-value target.
//!
//! For an arbitrary (cover, message), `embed_with_cover` must produce a carrier
//! that (Invariant 3) stays valid DEFLATE — stock zlib decompresses it without
//! error — and (Invariant 1) decompresses to *exactly* the cover. This exercises
//! the whole embed pipeline: LZ compression, the stego/fixed/stored block mix,
//! and the table over-allocation.

#![forbid(unsafe_code)]

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Read;

fn ours(bytes: &[u8]) -> Result<Vec<u8>, deepflate::error::DeflateError> {
    let tokens = deepflate::inflate::inflate(bytes.to_vec())?;
    deepflate::inflate::tokens_to_bytes(&tokens)
}

fn zlib(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(bytes)
        .read_to_end(&mut out)
        .ok()
        .map(|_| out)
}

fuzz_target!(|input: (Vec<u8>, Vec<u8>)| {
    let (cover, message) = input;
    let carrier = deepflate::stego::embed_with_cover(&cover, &message);

    let reference = zlib(&carrier).expect("carrier must stay valid DEFLATE");
    assert_eq!(reference, cover, "carrier did not decompress to the cover");

    let ours = ours(&carrier).expect("our decoder must read our own carrier");
    assert_eq!(ours, cover, "our decode of the carrier lost the cover");
});
