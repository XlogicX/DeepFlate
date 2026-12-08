//! Integration tests for the `deepflate` CLI binary.
//!
//! Drives the built binary end-to-end (Cargo exposes its path as
//! `CARGO_BIN_EXE_deepflate`), feeding real files and checking the carrier
//! decompresses to the expected cover under stock zlib. Message recovery is
//! DeflateDefector's job — see `rip_interop.rs`.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_deepflate"))
}

fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("deepflate_cli_{name}"))
}

fn write_file(name: &str, bytes: &[u8]) -> PathBuf {
    let path = scratch(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn deflate_compress(data: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn deflate_inflate(stream: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(stream)
        .read_to_end(&mut out)
        .unwrap();
    out
}

/// A real PNG produced by an independent encoder (Pillow), committed as a fixture.
const SAMPLE_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.png"
));

/// The image a PNG carries: concatenate its IDAT payloads and zlib-decompress —
/// walked independently of the code under test.
fn png_pixels(png: &[u8]) -> Vec<u8> {
    let mut idat = Vec::new();
    let mut pos = 8;
    while pos + 8 <= png.len() {
        let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
        if &png[pos + 4..pos + 8] == b"IDAT" {
            idat.extend_from_slice(&png[pos + 8..pos + 8 + len]);
        }
        pos += 12 + len;
    }
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(&idat[..])
        .read_to_end(&mut out)
        .expect("valid IDAT zlib stream");
    out
}

#[test]
fn cover_command_roundtrips_via_stdout() {
    let cover = b"the cover text, plain and ordinary";
    let cover_path = write_file("cover_in.bin", cover);
    let message_path = write_file("cover_message.bin", b"a message");

    let out = bin()
        .arg("cover")
        .arg(&cover_path)
        .arg(&message_path)
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(deflate_inflate(&out.stdout), cover);
}

#[test]
fn wedge_command_preserves_cover() {
    let cover = b"repeat repeat repeat the same the same the same".repeat(3);
    let compressed_path = write_file("wedge_in.bin", &deflate_compress(&cover));
    let message_path = write_file("wedge_message.bin", b"a message");

    let out = bin()
        .arg("wedge")
        .arg(&compressed_path)
        .arg(&message_path)
        .output()
        .unwrap();

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(deflate_inflate(&out.stdout), cover);
}

#[test]
fn bare_command_carrier_decompresses_to_empty() {
    let message_path = write_file("bare_message.bin", b"just a message");

    let out = bin().arg("bare").arg(&message_path).output().unwrap();

    assert!(out.status.success());
    assert_eq!(deflate_inflate(&out.stdout), b"");
}

#[test]
fn output_flag_writes_a_file() {
    let cover_path = write_file("o_cover.bin", b"content");
    let message_path = write_file("o_message.bin", b"p");
    let out_path = scratch("o_out.bin");
    let _ = std::fs::remove_file(&out_path);

    let status = bin()
        .arg("cover")
        .arg(&cover_path)
        .arg(&message_path)
        .arg("-o")
        .arg(&out_path)
        .status()
        .unwrap();

    assert!(status.success());
    assert_eq!(
        deflate_inflate(&std::fs::read(&out_path).unwrap()),
        b"content"
    );
}

#[test]
fn help_and_no_args_print_usage_and_succeed() {
    for args in [vec!["--help"], vec![]] {
        let out = bin().args(&args).output().unwrap();
        assert!(out.status.success(), "args {args:?} should succeed");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("USAGE"),
            "args {args:?} should print usage",
        );
    }
}

#[test]
fn max_decompressed_bounds_the_cover_and_can_be_raised() {
    // The escape hatch for the decompression-bomb ceiling. A tiny limit must
    // reject a cover that is plainly larger, and the SAME file must go through
    // once the limit is raised — otherwise the flag might be rejecting for some
    // unrelated reason and the test would not notice.
    let cover = b"a cover comfortably longer than four bytes";
    let cover_path = write_file("maxdec_cover.bin", &deflate_compress(cover));
    let message_path = write_file("maxdec_message.bin", b"p");

    let out = bin()
        .arg("wedge")
        .arg(&cover_path)
        .arg(&message_path)
        .args(["--max-decompressed", "4"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("exceed"), "stderr was: {stderr}");

    let out = bin()
        .arg("wedge")
        .arg(&cover_path)
        .arg(&message_path)
        .args(["--max-decompressed", "1M"]) // the K/M/G suffix is the usable form
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(deflate_inflate(&out.stdout), cover);
}

#[test]
fn max_decompressed_rejects_a_malformed_size() {
    let out = bin()
        .args(["bare", "ignored", "--max-decompressed", "banana"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--max-decompressed"),
        "stderr was: {stderr}"
    );
}

#[test]
fn unknown_command_fails() {
    let out = bin().arg("explode").output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown command"));
}

#[test]
fn unknown_option_fails() {
    // A `-`-prefixed token that is not a known flag must be rejected AS an
    // option. If it fell through to the positional arm instead, a mistyped flag
    // would be taken for a filename and surface as a confusing arity or
    // no-such-file error — so assert on the message, not just the exit status.
    let message_path = write_file("unknown_opt_message.bin", b"p");
    let out = bin()
        .arg("bare")
        .arg(&message_path)
        .arg("-x")
        .output()
        .unwrap();

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown option"), "stderr was: {stderr}");
}

#[test]
fn wrong_arity_fails() {
    let out = bin().arg("cover").arg("only-one-arg").output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("takes"));
}

#[test]
fn wedge_accepts_a_gzip_or_zlib_container_and_keeps_its_kind() {
    // The two things anyone actually has are a `.gz` file and whatever
    // `zlib.compress` emits. `wedge` peels the wrapper, wedges the DEFLATE core,
    // and re-seals it, so a `.gz` in yields a `.gz` out that still decompresses
    // to the same cover — the wrapper's checksums cover the (preserved)
    // decompressed bytes, so they stay valid untouched. Message recovery from
    // these carriers is covered cross-tool in `rip_interop.rs`.
    let message = write_file("wrap_message.bin", b"p");
    let plain = b"the cover text, long enough to compress. ".repeat(10);

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&plain).unwrap();
    let gz_path = write_file("wrap_cover.gz", &gz.finish().unwrap());

    let mut zl = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zl.write_all(&plain).unwrap();
    let zl_path = write_file("wrap_cover.zlib", &zl.finish().unwrap());

    // gzip in -> gzip out, same cover.
    let gz_out = scratch("wrap_gz_out.gz");
    let out = bin()
        .arg("wedge")
        .arg(&gz_path)
        .arg(&message)
        .arg("-o")
        .arg(&gz_out)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gzip wedge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut gz_cover = Vec::new();
    flate2::read::GzDecoder::new(&std::fs::read(&gz_out).unwrap()[..])
        .read_to_end(&mut gz_cover)
        .expect("wedged gzip must decode");
    assert_eq!(gz_cover, plain, "gzip carrier must preserve the cover");

    // zlib in -> zlib out, same cover.
    let zl_out = scratch("wrap_zl_out.zlib");
    let out = bin()
        .arg("wedge")
        .arg(&zl_path)
        .arg(&message)
        .arg("-o")
        .arg(&zl_out)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "zlib wedge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut zl_cover = Vec::new();
    flate2::read::ZlibDecoder::new(&std::fs::read(&zl_out).unwrap()[..])
        .read_to_end(&mut zl_cover)
        .expect("wedged zlib must decode");
    assert_eq!(zl_cover, plain, "zlib carrier must preserve the cover");
}

#[test]
fn wedge_accepts_a_png_and_keeps_the_image() {
    // A PNG's pixels live in a zlib stream split across IDAT chunks. `wedge`
    // peels that stream, wedges its DEFLATE core, then re-chunks and re-CRCs the
    // IDATs. The output must still be a PNG that decodes to the identical image.
    let message = write_file("png_message.bin", b"hidden");
    let png_path = write_file("png_cover.png", SAMPLE_PNG);
    let out_path = scratch("png_out.png");

    let out = bin()
        .arg("wedge")
        .arg(&png_path)
        .arg(&message)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "png wedge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let wedged = std::fs::read(&out_path).unwrap();
    assert_eq!(
        png_pixels(&wedged),
        png_pixels(SAMPLE_PNG),
        "the wedged PNG must decode to the identical image"
    );
}

#[test]
fn wedge_accepts_a_zip_and_keeps_every_entry() {
    // A ZIP's entries are raw DEFLATE streams. `wedge` grows the first DEFLATE
    // entry and patches the sizes and offsets that shift, so the archive must
    // still open and every entry — carrier and bystanders — must be intact.
    const MULTI_ZIP: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/multi.zip"
    ));
    let message = write_file("zip_message.bin", b"hidden");
    let zip_path = write_file("zip_cover.zip", MULTI_ZIP);
    let out_path = scratch("zip_out.zip");

    let out = bin()
        .arg("wedge")
        .arg(&zip_path)
        .arg(&message)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "zip wedge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Re-parse both archives with the same independent walk and compare each
    // entry's decompressed bytes. The carrier (a.txt, deflate) and b.txt inflate;
    // c.bin is stored. All must match the originals.
    let wedged = std::fs::read(&out_path).unwrap();
    let orig = zip_entries(MULTI_ZIP);
    let after = zip_entries(&wedged);
    assert_eq!(
        orig, after,
        "every zip entry must survive the wedge unchanged"
    );
    assert_eq!(orig.len(), 3, "fixture should have three entries");
}

/// Decompress every ZIP entry to `(name, bytes)`, walking the central directory
/// independently of the code under test. Handles stored and DEFLATE entries.
fn zip_entries(zip: &[u8]) -> Vec<(String, Vec<u8>)> {
    let u16le = |p: usize| u16::from_le_bytes([zip[p], zip[p + 1]]) as usize;
    let u32le = |p: usize| u32::from_le_bytes(zip[p..p + 4].try_into().unwrap()) as usize;
    let eocd = (0..zip.len() - 21)
        .rev()
        .find(|&p| &zip[p..p + 4] == b"PK\x05\x06")
        .expect("eocd");
    let mut pos = u32le(eocd + 16);
    let mut out = Vec::new();
    while pos + 4 <= zip.len() && &zip[pos..pos + 4] == b"PK\x01\x02" {
        let method = u16le(pos + 10);
        let comp = u32le(pos + 20);
        let name_len = u16le(pos + 28);
        let extra_len = u16le(pos + 30);
        let comment_len = u16le(pos + 32);
        let lo = u32le(pos + 42);
        let name = String::from_utf8_lossy(&zip[pos + 46..pos + 46 + name_len]).into_owned();
        let dstart = lo + 30 + u16le(lo + 26) + u16le(lo + 28);
        let cdata = &zip[dstart..dstart + comp];
        let bytes = if method == 8 {
            let mut b = Vec::new();
            flate2::read::DeflateDecoder::new(cdata)
                .read_to_end(&mut b)
                .expect("valid entry deflate");
            b
        } else {
            cdata.to_vec()
        };
        out.push((name, bytes));
        pos += 46 + name_len + extra_len + comment_len;
    }
    out
}

#[test]
fn wedge_accepts_a_pdf_and_keeps_it_consistent() {
    // A PDF's object data is /FlateDecode zlib streams. `wedge` grows the first
    // one and patches the /Length, the xref offsets of later objects, and
    // startxref. The output must decode to the same streams AND every xref entry
    // must still point exactly at its object — the fixup that is easy to get wrong.
    const SAMPLE_PDF: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.pdf"
    ));
    let message = write_file("pdf_message.bin", b"hidden");
    let pdf_path = write_file("pdf_cover.pdf", SAMPLE_PDF);
    let out_path = scratch("pdf_out.pdf");

    let out = bin()
        .arg("wedge")
        .arg(&pdf_path)
        .arg(&message)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "pdf wedge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let wedged = std::fs::read(&out_path).unwrap();
    assert_eq!(
        pdf_flate_streams(&wedged),
        pdf_flate_streams(SAMPLE_PDF),
        "the wedged PDF must decode to the same object streams"
    );
    assert!(
        xref_offsets_all_point_at_their_objects(&wedged),
        "every xref entry must still point at its object after the wedge"
    );
}

/// Decompress every `/FlateDecode` stream in a PDF (via its `/Length`), walked
/// independently of the code under test.
fn pdf_flate_streams(pdf: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(rel) = pdf[pos..].windows(6).position(|w| w == b"stream") {
        let kw = pos + rel;
        pos = kw + 6;
        if kw > 0 && pdf[kw - 1].is_ascii_alphabetic() {
            continue; // "endstream"
        }
        let data_start = match pdf.get(kw + 6) {
            Some(b'\n') => kw + 7,
            Some(b'\r') if pdf.get(kw + 7) == Some(&b'\n') => kw + 8,
            _ => continue,
        };
        let window = &pdf[kw.saturating_sub(800)..kw];
        if !window.windows(12).any(|w| w == b"/FlateDecode") {
            continue;
        }
        let lrel = window.windows(7).rposition(|w| w == b"/Length").unwrap();
        let mut p = kw.saturating_sub(800) + lrel + 7;
        while pdf[p].is_ascii_whitespace() {
            p += 1;
        }
        let ds = p;
        while pdf[p].is_ascii_digit() {
            p += 1;
        }
        let len: usize = std::str::from_utf8(&pdf[ds..p]).unwrap().parse().unwrap();
        let mut b = Vec::new();
        flate2::read::ZlibDecoder::new(&pdf[data_start..data_start + len])
            .read_to_end(&mut b)
            .expect("valid /FlateDecode stream");
        out.push(b);
    }
    out
}

/// Verify every in-use classic-xref entry points at `<obj> 0 obj`.
fn xref_offsets_all_point_at_their_objects(pdf: &[u8]) -> bool {
    let sx = pdf.windows(9).rposition(|w| w == b"startxref").unwrap();
    let mut p = sx + 9;
    while pdf[p].is_ascii_whitespace() {
        p += 1;
    }
    let s = p;
    while pdf[p].is_ascii_digit() {
        p += 1;
    }
    let xref: usize = std::str::from_utf8(&pdf[s..p]).unwrap().parse().unwrap();
    // "xref\n<start> <count>\n" then 20-byte entries.
    let mut q = xref + 4;
    while pdf[q].is_ascii_whitespace() {
        q += 1;
    }
    let hdr_end = q + pdf[q..].iter().position(|&b| b == b'\n').unwrap();
    let nums: Vec<usize> = std::str::from_utf8(&pdf[q..hdr_end])
        .unwrap()
        .split_whitespace()
        .map(|t| t.parse().unwrap())
        .collect();
    let (start, count) = (nums[0], nums[1]);
    let mut entry = hdr_end + 1;
    for i in 0..count {
        let line = &pdf[entry..entry + 20];
        let off: usize = std::str::from_utf8(&line[..10]).unwrap().parse().unwrap();
        if line[17] == b'n' {
            let want = format!("{} 0 obj", start + i);
            if &pdf[off..off + want.len()] != want.as_bytes() {
                return false;
            }
        }
        entry += 20;
    }
    true
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_grinds_a_checksum_and_keeps_the_data() {
    // Grind a compressible cover until its MD5 contains a short target. The winner
    // must decompress to the same bytes, and the digest the tool reports must
    // actually carry the target.
    let cover = b"the quick brown fox jumps over the lazy dog. ".repeat(30);
    let cover_path = write_file("fancy_cover.raw", &deflate_compress(&cover));
    let out_path = scratch("fancy_out.raw");

    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("ab")
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "fancy failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The carrier still decompresses to the cover.
    assert_eq!(deflate_inflate(&std::fs::read(&out_path).unwrap()), cover);

    // The reported digest carries the target.
    let stderr = String::from_utf8_lossy(&out.stderr);
    let digest = stderr
        .lines()
        .find(|l| l.starts_with("found "))
        .and_then(|l| l.rsplit(": ").next())
        .expect("a 'found `frag` after …: <digest>' line")
        .trim();
    assert!(
        digest.contains("ab"),
        "reported digest {digest} should contain the target"
    );
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_accepts_a_comma_separated_target_list() {
    // A list of fragments: the winner is found on whichever appears first, and the
    // tool names which one.
    let cover = b"lorem ipsum dolor sit amet, consectetur ".repeat(40);
    let cover_path = write_file("fancy_list_cover.raw", &deflate_compress(&cover));
    let out_path = scratch("fancy_list_out.raw");

    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("ff,00,ab")
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "fancy list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Reports which fragment won, and it is one of the three.
    let frag = stderr
        .lines()
        .find_map(|l| l.strip_prefix("found `"))
        .and_then(|l| l.split('`').next())
        .expect("a 'found `frag` …' line");
    assert!(["ff", "00", "ab"].contains(&frag), "won on {frag}");
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_grinds_a_zip_checksum_and_keeps_every_entry() {
    // Container-aware, like wedge: grinding a .zip yields a valid .zip whose file
    // checksum carries the target, with every entry intact.
    const MULTI_ZIP: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/multi.zip"
    ));
    let zip_path = write_file("fancy_zip_cover.zip", MULTI_ZIP);
    let out_path = scratch("fancy_zip_out.zip");

    let out = bin()
        .arg("fancy")
        .arg(&zip_path)
        .arg("a")
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "fancy on zip failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let wedged = std::fs::read(&out_path).unwrap();
    assert_eq!(
        zip_entries(&wedged),
        zip_entries(MULTI_ZIP),
        "every zip entry must survive the fancy grind"
    );
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_rejects_a_non_hex_target() {
    let cover_path = write_file("fancy_bad_cover.raw", &deflate_compress(b"data data data"));
    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("nothex")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("hex"));
}

#[cfg(not(feature = "fancy"))]
#[test]
fn fancy_without_the_feature_reports_the_build_cannot_serve_it() {
    // The subcommand still parses on a codec-only build so the user gets a
    // straight answer instead of "unknown command". Only this configuration
    // compiles that arm, so only a test gated the same way can reach it — under
    // default features the stub is not built at all.
    let cover_path = write_file("nofancy_cover.raw", &deflate_compress(b"data data data"));
    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("ab")
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "a build without the feature cannot grind, and must not pretend to"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("without fancy support"),
        "the message should name the missing feature; got:\n{stderr}"
    );
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_flags_take_the_argument_after_them() {
    // `--hash`, `--at`, `--max-tries` and `--threads` each consume the *next* argument. Every
    // other test here invokes `fancy` with only a cover, a target and `-o`, so
    // these three option paths are otherwise never walked: an index that fails to
    // step over the value leaves the flag itself as the value, and the run either
    // dies on an unknown hash or quietly grinds the wrong thing.
    //
    // The banner echoes all three before any grinding starts, so one invocation
    // pins all three and does not depend on the search succeeding.
    let cover = b"the quick brown fox jumps over the lazy dog. ".repeat(30);
    let cover_path = write_file("fancy_flags_cover.raw", &deflate_compress(&cover));
    let out_path = scratch("fancy_flags_out.raw");

    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("a")
        .arg("--hash")
        .arg("sha256")
        .arg("--at")
        .arg("prefix")
        .arg("--max-tries")
        .arg("50000")
        .arg("--threads")
        .arg("3")
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&out.stderr);
    for needle in [
        "grinding SHA-256",
        "(Prefix)",
        "up to 50000 tries",
        "on 3 thread(s)",
    ] {
        assert!(
            stderr.contains(needle),
            "the banner should report `{needle}`, so the flag's value was read; got:\n{stderr}"
        );
    }
    assert!(out.status.success(), "fancy failed:\n{stderr}");
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_wedge_grinds_with_a_message_and_keeps_the_data() {
    // `--wedge` wedges the message into every variant. The winner still
    // decompresses to the cover, the digest carries the target, and the run
    // says it carried a message. (That `--rip` recovers it is proven in
    // tests/rip_interop.rs, against the real tool.)
    let cover = b"the quick brown fox jumps over the lazy dog. ".repeat(30);
    let cover_path = write_file("fancy_wedge_cover.raw", &deflate_compress(&cover));
    let message_path = write_file("fancy_wedge_message.txt", b"both at once");
    let out_path = scratch("fancy_wedge_out.raw");

    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("ab")
        .arg("--wedge")
        .arg(&message_path)
        .arg("-o")
        .arg(&out_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "fancy --wedge failed: {stderr}");
    assert!(
        stderr.contains("wedging"),
        "the banner names the message:\n{stderr}"
    );
    assert!(
        stderr.contains("12-byte message"),
        "the result says it carried it:\n{stderr}"
    );
    assert_eq!(deflate_inflate(&std::fs::read(&out_path).unwrap()), cover);
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_wedge_reports_a_missing_message_file() {
    let cover_path = write_file("fancy_wedge_nomsg.raw", &deflate_compress(b"abcabcabc"));
    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("a")
        .arg("--wedge")
        .arg(scratch("no_such_message.txt"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no_such_message.txt"));
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_grinds_a_crc32() {
    // The reported digest is the standard CRC-32 of the output file: 8 hex
    // digits, checked against flate2's CRC.
    let cover = b"the quick brown fox jumps over the lazy dog. ".repeat(30);
    let cover_path = write_file("fancy_crc_cover.raw", &deflate_compress(&cover));
    let out_path = scratch("fancy_crc_out.raw");
    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("ab")
        .args(["--hash", "crc32", "--at", "prefix", "-o"])
        .arg(&out_path)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("grinding CRC-32"), "{stderr}");
    let written = std::fs::read(&out_path).unwrap();
    let mut crc = flate2::Crc::new();
    crc.update(&written);
    let digest = format!("{:08x}", crc.sum());
    assert!(digest.starts_with("ab"));
    assert!(
        stderr.contains(&digest),
        "reported digest should be {digest}:\n{stderr}"
    );
    assert_eq!(deflate_inflate(&written), cover);
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_refuses_a_target_longer_than_the_checksum() {
    let cover_path = write_file("fancy_crc_long.raw", &deflate_compress(b"abcabcabc"));
    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("deadbeef0")
        .args(["--hash", "crc32"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("CRC-32 is only 8"));
}

#[cfg(feature = "fancy")]
#[test]
fn fancy_rejects_zero_threads() {
    let cover_path = write_file("fancy_zero_threads.raw", &deflate_compress(b"abcabcabc"));
    let out = bin()
        .arg("fancy")
        .arg(&cover_path)
        .arg("a")
        .arg("--threads")
        .arg("0")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--threads must be a positive integer"));
}

#[cfg(feature = "fancy")]
#[test]
fn one_thread_grinds_the_same_winner_every_time() {
    // The reproducible mode: identical input, identical output file.
    let cover = b"the quick brown fox jumps over the lazy dog. ".repeat(30);
    let cover_path = write_file("fancy_repro_cover.raw", &deflate_compress(&cover));
    let run = |name: &str| {
        let out_path = scratch(name);
        let out = bin()
            .arg("fancy")
            .arg(&cover_path)
            .arg("abc")
            .arg("--threads")
            .arg("1")
            .arg("-o")
            .arg(&out_path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::read(out_path).unwrap()
    };
    assert_eq!(run("fancy_repro_a.raw"), run("fancy_repro_b.raw"));
}

#[test]
fn a_container_cover_is_named_in_the_failure() {
    // When a cover cannot be read, the message says so — and if the bytes are a
    // recognisable wrapper, it adds the note explaining what to do about it.
    // Both halves matter: the note is the whole point of sniffing on the error
    // path, and it must not appear for input that is simply broken.
    let mut bad_gzip = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff];
    bad_gzip.extend_from_slice(&[0xff; 16]); // a gzip wrapper around non-DEFLATE
    bad_gzip.extend_from_slice(&[0u8; 8]); // crc32 + isize
    let gz_path = write_file("explain_bad.gz", &bad_gzip);
    let out = bin()
        .arg("variants")
        .arg(&gz_path)
        .arg("2")
        .arg("-o")
        .arg(scratch("explain_gz"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("cannot read cover"),
        "the failure itself should be reported; got:\n{stderr}"
    );
    assert!(
        stderr.contains("note:") && stderr.contains("looks like a gzip file"),
        "a gzip cover should carry the unwrap-it-first note; got:\n{stderr}"
    );

    // Input that is not a container gets the failure and nothing invented.
    let junk_path = write_file("explain_junk.raw", &[0xff; 12]);
    let out = bin()
        .arg("variants")
        .arg(&junk_path)
        .arg("2")
        .arg("-o")
        .arg(scratch("explain_junk"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("cannot read cover"), "got:\n{stderr}");
    assert!(
        !stderr.contains("note:"),
        "nothing to advise about plain bad input; got:\n{stderr}"
    );
}

#[test]
fn help_shows_runnable_examples() {
    let out = bin().arg("--help").output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("EXAMPLES:"));
    // Every command should appear in an example.
    for needle in [
        "deepflate cover ",
        "deepflate bare ",
        "deepflate wedge ",
        "deepflate variants ",
        "deepflate fancy ",
    ] {
        assert!(stdout.contains(needle), "no example for `{needle}`");
    }
}

#[test]
fn wedge_on_invalid_deflate_fails_with_readable_message() {
    let bad = write_file("bad.bin", b"not a valid deflate stream at all");
    let message = write_file("bad_message.bin", b"p");

    let out = bin().arg("wedge").arg(&bad).arg(&message).output().unwrap();

    assert!(!out.status.success());
    // The hand-written Display impl surfaces a human-readable reason, not Debug.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cannot wedge"), "stderr was: {stderr}");
}

#[test]
fn variants_command_writes_distinct_files_that_decompress_identically() {
    let cover = b"the quick brown fox jumps over the lazy dog. ".repeat(20);
    let compressed_path = write_file("variants_in.bin", &deflate_compress(&cover));
    let prefix = scratch("variants_out");
    for i in 0..16 {
        let _ = std::fs::remove_file(format!("{}.{i}", prefix.display()));
    }

    let status = bin()
        .arg("variants")
        .arg(&compressed_path)
        .arg("5")
        .arg("-o")
        .arg(&prefix)
        .status()
        .unwrap();
    assert!(status.success());

    // Collect the produced files (<prefix>.0, .1, …).
    let mut variants = Vec::new();
    for i in 0.. {
        match std::fs::read(format!("{}.{i}", prefix.display())) {
            Ok(bytes) => variants.push(bytes),
            Err(_) => break,
        }
    }
    assert!(
        variants.len() >= 2,
        "expected multiple variants, got {}",
        variants.len()
    );

    // Byte-distinct compressed forms...
    let unique: std::collections::HashSet<&Vec<u8>> = variants.iter().collect();
    assert_eq!(
        unique.len(),
        variants.len(),
        "variants must be byte-distinct"
    );

    // ...but every one decompresses to the same cover.
    for v in &variants {
        assert_eq!(deflate_inflate(v), cover);
    }
}

#[test]
fn variants_command_is_container_aware_and_keeps_every_entry() {
    // A .zip in yields N valid .zips out — byte-distinct, all entries intact.
    const MULTI_ZIP: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/multi.zip"
    ));
    let zip_path = write_file("variants_zip_in.zip", MULTI_ZIP);
    let prefix = scratch("variants_zip_out");
    for i in 0..16 {
        let _ = std::fs::remove_file(format!("{}.{i}", prefix.display()));
    }

    let status = bin()
        .arg("variants")
        .arg(&zip_path)
        .arg("4")
        .arg("-o")
        .arg(&prefix)
        .status()
        .unwrap();
    assert!(status.success());

    let mut variants = Vec::new();
    for i in 0.. {
        match std::fs::read(format!("{}.{i}", prefix.display())) {
            Ok(bytes) => variants.push(bytes),
            Err(_) => break,
        }
    }
    assert!(variants.len() >= 2, "expected multiple zip variants");

    let unique: std::collections::HashSet<&Vec<u8>> = variants.iter().collect();
    assert_eq!(
        unique.len(),
        variants.len(),
        "variants must be byte-distinct"
    );

    let expected = zip_entries(MULTI_ZIP);
    for v in &variants {
        assert_eq!(
            zip_entries(v),
            expected,
            "every zip variant keeps all entries"
        );
    }
}

#[test]
fn variants_requires_an_output_prefix() {
    let compressed_path = write_file("variants_noout.bin", &deflate_compress(b"aaaaaaaaaa"));
    let out = bin()
        .arg("variants")
        .arg(&compressed_path)
        .arg("3")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("-o"));
}
