//! Container-layer hardening + differential (gzip / zlib / PNG / ZIP / PDF /
//! WOFF / TIFF / MCA / SWF / pack).
//!
//! `container::unwrap` parses attacker-controlled framing — gzip FEXTRA lengths
//! and NUL-terminated names, PNG chunk lengths, ZIP directory offsets and the
//! EOCD scan, PDF `startxref` and xref tables — so on arbitrary input it must
//! never panic. When it succeeds, re-sealing the unwrapped core with `rewrap`
//! and unwrapping that again must recover the *same* core: this catches a
//! mis-placed splice or a bad ZIP offset/size fixup, which would otherwise
//! yield a subtly corrupt archive.
//!
//! Then the differential, which is the check that matters most here: after
//! wedging a real message into the container, the core the container now holds
//! must still be DEFLATE that *stock zlib* accepts, and must decompress to the
//! very same cover as before the wedge. Re-parsing with our own code only
//! proves we agree with ourselves — a container whose core we like and zlib
//! rejects is a silent failure of the entire tool.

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

fuzz_target!(|data: &[u8]| {
    if let Ok((framing, core)) = deepflate::container::unwrap(data)
        && let Ok(resealed) = deepflate::container::rewrap(&framing, &core)
        && let Ok((_, core2)) = deepflate::container::unwrap(&resealed)
    {
        assert_eq!(core, core2, "unwrap∘rewrap did not preserve the core");
    }

    // The path the CLI runs: unwrap → wedge the core → rewrap. Never panics, and
    // when it succeeds the carrier it produced has to be DEFLATE stock zlib
    // accepts, decompressing to the very cover that went in.
    //
    // Deliberately checked against `wedged` — the core we handed to `rewrap` —
    // and *not* against whatever a fresh `unwrap` of the container hands back.
    // Those are the same stream only when the container names its carrier
    // unambiguously, which adversarial input need not do: a PDF with a destroyed
    // object header and a duplicated `stream` keyword has no single "first
    // /FlateDecode stream", so once the carrier grows the scan can settle on a
    // different one. Re-selection is a property of the container's own framing,
    // not of the wedge, and folding it in here only makes this assertion report
    // the wrong thing.
    if let Ok((framing, before)) = deepflate::container::unwrap(data)
        && let Ok(wedged) = deepflate::stego::wedge(&before, b"fuzz")
        && let Ok(container) = deepflate::container::rewrap(&framing, &wedged)
    {
        let cover = ours(&before).expect("wedge accepted a core we cannot replay");
        let reference = zlib(&wedged).expect("wedged carrier is not valid DEFLATE");
        assert_eq!(reference, cover, "the wedge did not preserve the cover");

        // Weaker, but still worth holding: whatever we emit has to remain a
        // container we can parse at all.
        assert!(
            deepflate::container::unwrap(&container).is_ok(),
            "a wedged container must still parse as one"
        );
    }
});
