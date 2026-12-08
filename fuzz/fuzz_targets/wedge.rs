//! Workflow (a) hardening + differential.
//!
//! `wedge(compressed, message)` decodes an existing stream and re-emits it with
//! message-carrying tables. For arbitrary input it must never panic, and when it
//! returns `Ok` the carrier must be valid DEFLATE decompressing to the same
//! cover the input decodes to. If wedge accepts a stream our own decoder cannot
//! replay, the carrier is likely invalid — that `.expect` firing is a real bug.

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
    let (compressed, message) = input;

    if let Ok(carrier) = deepflate::stego::wedge(&compressed, &message) {
        let cover = ours(&compressed).expect("wedge accepted input our decoder cannot replay");
        let reference = zlib(&carrier).expect("wedge produced invalid DEFLATE");
        assert_eq!(reference, cover, "wedge did not preserve the cover");
    }
});
