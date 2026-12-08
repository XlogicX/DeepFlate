//! Cross-tool interop: DeepFlate embeds, DeflateDefector `--rip` extracts.
//!
//! This is the one-to-one guarantee — DeepFlate has no extractor of its own, so
//! the only proof a message is recoverable is that the real tool recovers it.
//! We assert `--rip --rip-out` reproduces the exact framed bytes we embedded,
//! both for a bare carrier and for one that also carries real cover data.
//!
//! Gated: runs only when python3 is available and deflatedefector.py is found
//! (https://github.com/XlogicX/DeflateDefector). Point `DEEPFLATE_DEFLATEDEFECTOR`
//! at your copy of `deflatedefector.py`; without it the tests look in
//! `~/code/DeflateDefector/`. When neither is there they skip cleanly, so
//! `cargo test` still passes on machines without the tool.

use std::path::{Path, PathBuf};
use std::process::Command;

fn deflatedefector() -> Option<PathBuf> {
    let path = match std::env::var("DEEPFLATE_DEFLATEDEFECTOR") {
        Ok(p) => PathBuf::from(p),
        Err(_) => PathBuf::from(std::env::var("HOME").ok()?)
            .join("code/DeflateDefector/deflatedefector.py"),
    };
    path.exists().then_some(path)
}

fn python3_available() -> bool {
    Command::new("python3")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Guard shared by every test: the tool path, or `None` (after noting the skip)
/// when the tool or python3 is unavailable.
fn tool_or_skip() -> Option<PathBuf> {
    let Some(dd) = deflatedefector() else {
        eprintln!("SKIP: deflatedefector not found (set DEEPFLATE_DEFLATEDEFECTOR)");
        return None;
    };
    if !python3_available() {
        eprintln!("SKIP: python3 not available");
        return None;
    }
    Some(dd)
}

/// What `--rip` should return: the framed message, zero-padded to a 32-byte
/// multiple (exactly what the block tables carry). Cover data a block emits is
/// drawn from its coded set, so it does not change the ripped bytes.
fn expected_ripped(message: &[u8]) -> Vec<u8> {
    let mut framed = deepflate::stego::frame(message);
    let padded = framed.len().div_ceil(deepflate::stego::CHUNK) * deepflate::stego::CHUNK;
    framed.resize(padded, 0);
    framed
}

/// Write `stego` to a temp file, run `deflatedefector --rip --rip-out`, and
/// return the bytes it recovered. Panics with the tool's output if it wrote no
/// file. `tag` keeps concurrent tests' temp files distinct.
fn rip(dd: &Path, stego: &[u8], tag: &str) -> Vec<u8> {
    let dir = std::env::temp_dir();
    let stego_path = dir.join(format!("deepflate_interop_{tag}_stego.bin"));
    let out_path = dir.join(format!("deepflate_interop_{tag}_ripped.bin"));
    std::fs::write(&stego_path, stego).unwrap();
    let _ = std::fs::remove_file(&out_path);

    let output = Command::new("python3")
        .arg(dd)
        .args(["--rip", "--rip-out"])
        .arg(&out_path)
        .arg("--data")
        .arg(&stego_path)
        .output()
        .expect("failed to run deflatedefector");

    std::fs::read(&out_path).unwrap_or_else(|_| {
        panic!(
            "deflatedefector wrote no --rip-out file.\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    })
}

#[test]
fn rip_recovers_message_with_no_cover() {
    let Some(dd) = tool_or_skip() else { return };

    // A binary message: a zero run (all-zero chunk), high bytes, and enough
    // length to span several blocks.
    let mut message = vec![0u8; 40];
    message.extend_from_slice(b"binary message w/ high bytes: ");
    message.extend([0xFF, 0xFE, 0x00, 0x80, 0x7F]);
    message.extend(0u8..=99);

    let ripped = rip(&dd, &deepflate::stego::embed(&message), "nocover");
    assert_eq!(
        ripped,
        expected_ripped(&message),
        "--rip did not recover the exact bytes DeepFlate embedded (no cover)",
    );
}

#[test]
fn rip_recovers_message_from_cover_carrying_blocks() {
    let Some(dd) = tool_or_skip() else { return };

    // A real cover rides the stego blocks (and, for bytes they cannot code, a
    // trailing fixed block). `--rip` must still recover the exact message,
    // undisturbed by the emitted cover — the whole point of Milestone 2.3.
    let cover = b"<html><body>Nothing to see here, just an ordinary page.</body></html>";
    let message = b"But actually, there's something unusual coded into the tables!";

    let stego = deepflate::stego::embed_with_cover(cover, message);

    // Sanity: the carrier really does decompress to the cover (Invariant 1),
    // proven independently below by our own suite; here we only assert Invariant
    // 2 cross-tool.
    let ripped = rip(&dd, &stego, "cover");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from cover-carrying blocks",
    );
}

#[test]
fn rip_recovers_message_from_a_wedge() {
    let Some(dd) = tool_or_skip() else { return };

    // Wedge a message into an already-compressed cover (workflow a): the cover's
    // LZ matches are preserved in the stego blocks, and their length/distance
    // symbols are invisible to `--rip`. It must still recover the exact message.
    let cover = b"repeat repeat repeat <html>same same same</html> repeat repeat".repeat(3);
    let compressed = deflate_compress(&cover);
    let message = b"a message wedged into a pre-compressed cover, matches and all";

    let stego = deepflate::stego::wedge(&compressed, message).expect("cover is valid deflate");
    let ripped = rip(&dd, &stego, "wedge");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedge",
    );
}

#[test]
fn rip_recovers_message_with_an_incompressible_cover() {
    let Some(dd) = tool_or_skip() else { return };

    // An incompressible cover: its all-literal tail rides STORED blocks (which
    // carry no Huffman table). `--rip` must skip those and still recover the
    // message from the stego dynamic blocks.
    let cover: Vec<u8> = (0..3000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let message = b"message behind an incompressible cover full of stored blocks";

    let stego = deepflate::stego::embed_with_cover(&cover, message);
    let ripped = rip(&dd, &stego, "stored");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message past stored blocks",
    );
}

#[test]
fn rip_recovers_message_from_a_wedged_gzip_container() {
    let Some(dd) = tool_or_skip() else { return };

    // The real product for Tier 1: a `.gz` file — what people actually have.
    // `wedge_container` peels the gzip framing, wedges the DEFLATE core, and
    // re-seals it. DeflateDefector dispatches on the gzip magic and hands the
    // whole file to infgen, which strips the wrapper before the block loop runs.
    // The exact message must come back out, unchanged by the container.
    let cover = b"gzip cover: the quick brown fox jumps over the lazy dog. ".repeat(4);
    let gz = gzip_compress(&cover);
    let message = b"a message wedged into a .gz and recovered through its wrapper";

    let stego = deepflate::stego::wedge_container(&gz, message).expect("gzip cover is valid");
    let ripped = rip(&dd, &stego, "gzip");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged gzip container",
    );
}

#[test]
fn rip_recovers_message_from_a_wedged_zlib_container() {
    let Some(dd) = tool_or_skip() else { return };

    // The other Tier 1 wrapper: a zlib stream, what `zlib.compress` and most
    // library bindings emit. It has no magic, so DeflateDefector treats it as a
    // bare stream and lets infgen recognise and strip the zlib header. `--rip`
    // must still recover the exact message.
    let cover = b"zlib cover: pack my box with five dozen liquor jugs. ".repeat(4);
    let zl = zlib_compress(&cover);
    let message = b"a message wedged into a zlib stream and ripped back out";

    let stego = deepflate::stego::wedge_container(&zl, message).expect("zlib cover is valid");
    let ripped = rip(&dd, &stego, "zlib");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged zlib container",
    );
}

/// A real PNG produced by an independent encoder (Pillow), committed as a fixture.
const SAMPLE_PNG: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.png"
));

#[test]
fn rip_recovers_message_from_a_wedged_png_container() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier 2: a real PNG. `wedge_container` peels the pixel stream out of the
    // IDAT chunks, wedges its DEFLATE core, and re-chunks/re-CRCs the IDATs.
    // DeflateDefector concatenates the IDATs (`idat_from_bytes`) and hands the
    // result to infgen, which strips the zlib wrapper. The exact message must
    // come back out, undisturbed by the container.
    let message = b"a message wedged into a PNG and ripped from its IDAT stream";

    let stego =
        deepflate::stego::wedge_container(SAMPLE_PNG, message).expect("sample.png is valid");
    let ripped = rip(&dd, &stego, "png");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged PNG container",
    );
}

/// A real multi-entry ZIP (Python `zipfile`), committed as a fixture: two DEFLATE
/// entries then a stored one, so the carrier is not the only or last entry.
const MULTI_ZIP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/multi.zip"
));

#[test]
fn rip_recovers_message_from_a_wedged_zip_container() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier 2: a real ZIP. `wedge_container` wedges the first DEFLATE entry and
    // fixes up the sizes and offsets that shift. DeflateDefector enumerates the
    // entries (`_zip_streams`, central-directory order) and rips the flagged one —
    // the carrier — recovering the exact message while the other entries stay
    // clean. This exercises the offset fixups: b.txt and c.bin sit after a.txt.
    let message = b"a message wedged into the first DEFLATE entry of a ZIP archive";

    let stego = deepflate::stego::wedge_container(MULTI_ZIP, message).expect("multi.zip is valid");
    let ripped = rip(&dd, &stego, "zip");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged ZIP container",
    );
}

#[cfg(feature = "fancy")]
#[test]
fn rip_recovers_message_from_a_fancy_wedged_zip() {
    let Some(dd) = tool_or_skip() else { return };

    // Wedge and grind in one pass: every attempt wedges the message into a
    // differently-encoded cover, so the winner has the fancy checksum AND a
    // message the real tool can rip. Grinding an already-wedged file instead
    // would re-encode the stream from scratch and erase the message.
    use deepflate::variate::fancy::{HashKind, Placement, Search, grind};
    let message = b"a message that survives the fancy grind";
    let search = Search {
        kind: HashKind::Md5,
        targets: &["ab"],
        placement: Placement::Anywhere,
        max_tries: 1_000_000,
        threads: 4,
        message: Some(message),
    };
    let win = grind(
        MULTI_ZIP,
        deepflate::inflate::MAX_OUTPUT,
        &search,
        |_, _| true,
    )
    .expect("multi.zip is valid")
    .expect("a two-digit fragment anywhere turns up fast");
    assert!(win.digest.contains("ab"));
    let (framing, _) = deepflate::container::unwrap(&win.compressed).unwrap();
    assert_eq!(
        framing.container(),
        Some(deepflate::container::Container::Zip)
    );

    let ripped = rip(&dd, &win.compressed, "fancy_zip");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged + fancy-ground ZIP",
    );
}

/// A real PDF (classic xref, two /FlateDecode streams), committed as a fixture.
const SAMPLE_PDF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.pdf"
));

#[test]
fn rip_recovers_message_from_a_wedged_pdf_container() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier 3: a real PDF. `wedge_container` wedges the first /FlateDecode stream
    // and fixes the /Length + xref offsets. DeflateDefector's `_pdf_flate_streams`
    // enumerates the same streams in byte order and rips the flagged (carrier) one.
    let message = b"a message wedged into the first /FlateDecode stream of a PDF";

    let stego =
        deepflate::stego::wedge_container(SAMPLE_PDF, message).expect("sample.pdf is valid");
    let ripped = rip(&dd, &stego, "pdf");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged PDF container",
    );
}

/// A compressed SWF (`CWS`) fixture — an 8-byte header then a zlib body.
const SAMPLE_SWF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.swf"
));

#[test]
fn rip_recovers_message_from_a_wedged_swf_container() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier-N: a compressed Flash movie. `wedge_container` peels the 8-byte SWF
    // header and the zlib wrapper, wedges the body's DEFLATE core, and re-seals.
    // DeflateDefector's new CWS branch strips the same 8 bytes and hands the zlib
    // to infgen. The exact message must come back.
    let message = b"a message wedged into the zlib body of a compressed SWF";

    let stego =
        deepflate::stego::wedge_container(SAMPLE_SWF, message).expect("sample.swf is valid");
    let ripped = rip(&dd, &stego, "swf");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged SWF container",
    );
}

/// A WOFF 1.0 web font fixture — a table directory of zlib-compressed tables.
const SAMPLE_WOFF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.woff"
));

#[test]
fn rip_recovers_message_from_a_wedged_woff_container() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier-N: a WOFF web font. `wedge_container` wedges the first compressed table
    // and fixes the compLength, following table offsets, and header length.
    // DeflateDefector's new WOFF parser enumerates the same tables and rips the
    // flagged (carrier) one.
    let message = b"a message wedged into the first compressed table of a WOFF font";

    let stego =
        deepflate::stego::wedge_container(SAMPLE_WOFF, message).expect("sample.woff is valid");
    let ripped = rip(&dd, &stego, "woff");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged WOFF container",
    );
}

/// A Deflate-compressed TIFF fixture — a single-strip image (StripOffsets /
/// StripByteCounts, one zlib stream).
const SAMPLE_TIFF: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.tif"
));

/// A multi-strip Deflate TIFF fixture — eight strips, each its own zlib stream,
/// with SHORT StripByteCounts. Exercises the strip-offset array fixup.
const SAMPLE_TIFF_MULTISTRIP: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample_multistrip.tif"
));

#[test]
fn rip_recovers_message_from_a_wedged_tiff_container() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier-N: a Deflate TIFF. `wedge_container` wedges strip 0 and slides the
    // carrier's StripByteCount plus every later strip offset and the IFD offset.
    // DeflateDefector's new TIFF parser enumerates the same strips and rips the
    // flagged (carrier) one.
    let message = b"a message wedged into strip zero of a Deflate-compressed TIFF";

    let stego =
        deepflate::stego::wedge_container(SAMPLE_TIFF, message).expect("sample.tif is valid");
    let ripped = rip(&dd, &stego, "tiff");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged TIFF container",
    );
}

#[test]
fn rip_recovers_message_from_a_wedged_multistrip_tiff() {
    let Some(dd) = tool_or_skip() else { return };

    let message = b"multi-strip TIFF: the carrier is strip 0, the rest ride along untouched";

    let stego = deepflate::stego::wedge_container(SAMPLE_TIFF_MULTISTRIP, message)
        .expect("sample_multistrip.tif is valid");
    let ripped = rip(&dd, &stego, "tiff_multistrip");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged multi-strip TIFF",
    );
}

/// A Minecraft Anvil region fixture — three chunks (two zlib, one gzip) in 4 KiB
/// sectors, indexed by the location table.
const SAMPLE_MCA: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.mca"
));

/// A real git packfile fixture — six objects (commit, tree, four blobs) produced by
/// `git repack`, closed by a SHA-1 trailer.
const SAMPLE_PACK: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/sample.pack"
));

#[test]
fn rip_recovers_message_from_a_wedged_git_pack() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier-N (hard tail): a git packfile. `wedge_container` wedges the *last* object
    // and recomputes the SHA-1 trailer. DeflateDefector's existing pack reader
    // enumerates every object and rips the flagged (carrier) one — so this needs no
    // read-side change, only the interop proof.
    let message = b"a message wedged into the last object of a git packfile";

    let stego =
        deepflate::stego::wedge_container(SAMPLE_PACK, message).expect("sample.pack is valid");
    let ripped = rip(&dd, &stego, "gitpack");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged git packfile",
    );
}

#[test]
fn a_wedged_git_pack_is_still_valid_to_git() {
    // The strongest validity check: hand the wedged pack to real git. `git
    // index-pack` rebuilds the sibling .idx from the pack alone and verifies every
    // object — it succeeds only if the pack framing and SHA-1 trailer are correct.
    if !Command::new("git")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        eprintln!("SKIP: git not available");
        return;
    }

    let message = b"validity check: git must accept this pack after the wedge";
    let stego =
        deepflate::stego::wedge_container(SAMPLE_PACK, message).expect("sample.pack is valid");

    let dir = std::env::temp_dir().join("deepflate_gitpack_verify");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pack_path = dir.join("wedged.pack");
    std::fs::write(&pack_path, &stego).unwrap();

    let output = Command::new("git")
        .arg("index-pack")
        .arg(&pack_path)
        .output()
        .expect("failed to run git index-pack");
    assert!(
        output.status.success(),
        "git index-pack rejected the wedged pack:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn rip_recovers_message_from_a_wedged_mca_container() {
    let Some(dd) = tool_or_skip() else { return };

    // Tier-N (hard tail): a Minecraft region file. `wedge_container` wedges the
    // first zlib chunk; a small message fits the chunk's existing sector, so nothing
    // in the location table moves. DeflateDefector's new region parser enumerates
    // the chunks and rips the flagged (carrier) one.
    let message = b"a message wedged into a Minecraft region chunk";

    let stego =
        deepflate::stego::wedge_container(SAMPLE_MCA, message).expect("sample.mca is valid");
    let ripped = rip(&dd, &stego, "mca");
    assert_eq!(
        ripped,
        expected_ripped(message),
        "--rip did not recover the message from a wedged region file",
    );
}

#[test]
fn rip_recovers_large_message_from_a_relocated_mca_chunk() {
    let Some(dd) = tool_or_skip() else { return };

    // A message too big for the carrier's one sector forces a relocation (the chunk
    // is appended at end-of-file and its location entry repointed). The rip must
    // still recover it — exercising the harder rewrap path end to end.
    let message = vec![b'Z'; 9000];

    let stego =
        deepflate::stego::wedge_container(SAMPLE_MCA, &message).expect("sample.mca is valid");
    let ripped = rip(&dd, &stego, "mca_reloc");
    assert_eq!(
        ripped,
        expected_ripped(&message),
        "--rip did not recover a large message from a relocated region chunk",
    );
}

/// Raw-DEFLATE compress with stock zlib — produces the pre-compressed cover a
/// wedge operates on (and gives it real LZ matches to preserve).
fn deflate_compress(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// gzip-wrap (RFC 1952) via stock zlib — a real `.gz` cover for the container path.
fn gzip_compress(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// zlib-wrap (RFC 1950) via stock zlib — a real zlib cover for the container path.
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}
