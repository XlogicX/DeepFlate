//! The work the GUI can ask for, and the statistics it reports afterwards.
//!
//! Every job is one of the CLI's commands routed through the same library entry
//! points, so the GUI cannot produce a carrier the CLI could not. What it adds
//! is *measurement*: the CLI writes bytes and says how many, this says where
//! they went — how much of the carrier is message channel, how much the stego
//! cost over plain compression, how many of the cover's matches survived.
//! Reporting only; nothing here changes what gets written.

use deepflate::deflate::deflate;
use deepflate::inflate::{inflate, tokens_to_bytes_with_limit};
use deepflate::lz;
use deepflate::stego;
use deepflate::token::Token;
use deepflate::variate;
use std::path::{Path, PathBuf};

/// Which embed workflow the cover selection implies. The three variants are the
/// CLI's three embed commands; picking "None" is exactly `deepflate bare`,
/// because the library defines `embed(p)` as `embed_with_cover(&[], p)`.
#[derive(Clone, PartialEq)]
pub enum Cover {
    None,
    Raw(PathBuf),
    Compressed(PathBuf),
}

pub enum Job {
    Embed {
        cover: Cover,
        message: PathBuf,
        output: PathBuf,
        limit: usize,
    },
    Watermark {
        cover: PathBuf,
        count: usize,
        prefix: PathBuf,
        limit: usize,
    },
}

#[derive(Debug)]
pub struct EmbedStats {
    /// Which CLI command this was equivalent to.
    pub command: &'static str,
    pub cover_bytes: usize,
    pub message_bytes: usize,
    pub framed_bytes: usize,
    pub chunks: usize,
    pub channel_bytes: usize,
    pub carrier_bytes: usize,
    /// The same cover compressed WITHOUT a message — the stego overhead is the
    /// difference, which is the number that says what embedding actually cost.
    pub baseline_bytes: usize,
    pub blocks: usize,
    pub stored_tail_tokens: usize,
    pub matches_kept: usize,
    pub output: PathBuf,
}

#[derive(Debug)]
pub struct WatermarkStats {
    pub requested: usize,
    pub written: usize,
    pub cover_bytes: usize,
    pub smallest: usize,
    pub largest: usize,
    /// Every variant re-decompressed and compared. The watermark's whole claim
    /// is "different bytes, identical output", so it is worth checking rather
    /// than asserting.
    pub all_same_output: bool,
    pub prefix: PathBuf,
}

#[derive(Debug)]
pub enum Stats {
    Embed(Box<EmbedStats>),
    Watermark(Box<WatermarkStats>),
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// Add the likely cause to a decode failure. A gzip or zlib file fails deep in
/// block parsing, so the raw error names whatever the decoder tripped over and
/// never mentions that the input was never raw DEFLATE to begin with.
fn explain(input: &[u8], failure: String) -> String {
    match deepflate::container::sniff(input) {
        Some(wrapper) => format!("{failure}\n{}", wrapper.advice()),
        None => failure,
    }
}

/// Replay a carrier to the bytes it decompresses to.
fn decompress(stream: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let tokens = inflate(stream.to_vec()).map_err(|e| e.to_string())?;
    tokens_to_bytes_with_limit(&tokens, limit).map_err(|e| e.to_string())
}

/// The content a carrier opens to, peeling any container (gzip/zlib/PNG/ZIP/PDF)
/// first — a bare stream unwraps to itself.
fn container_decompress(input: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let (_framing, core) = deepflate::container::unwrap(input).map_err(|e| e.to_string())?;
    decompress(&core, limit)
}

pub fn run(job: Job) -> Result<Stats, String> {
    match job {
        Job::Embed {
            cover,
            message,
            output,
            limit,
        } => embed(cover, &message, &output, limit),
        Job::Watermark {
            cover,
            count,
            prefix,
            limit,
        } => watermark(&cover, count, &prefix, limit),
    }
}

fn embed(cover: Cover, message: &Path, output: &Path, limit: usize) -> Result<Stats, String> {
    let message_bytes = read(message)?;

    let (command, cover_bytes, carrier) = match &cover {
        Cover::None => ("bare", Vec::new(), stego::embed(&message_bytes)),
        Cover::Raw(path) => {
            let raw = read(path)?;
            let carrier = stego::embed_with_cover(&raw, &message_bytes);
            ("cover", raw, carrier)
        }
        Cover::Compressed(path) => {
            let compressed = read(path)?;
            // Container-aware, exactly like the CLI's `wedge`: a bare DEFLATE
            // stream still wedges as before, and a gzip, zlib, PNG, ZIP, or PDF
            // carrier is unwrapped, wedged, and re-sealed as the same kind of file.
            let carrier = stego::wedge_container_with_limit(&compressed, &message_bytes, limit)
                .map_err(|e| explain(&compressed, format!("cannot wedge: {e}")))?;
            // The cover is whatever that container opens to.
            let raw = container_decompress(&compressed, limit)?;
            ("wedge", raw, carrier)
        }
    };

    write(output, &carrier)?;

    let framed = stego::frame(&message_bytes);
    let chunks = framed.len().div_ceil(stego::CHUNK);
    // The carrier can now be a container (the compressed path re-seals gzip,
    // zip, and the rest), so peel it to the DEFLATE core before counting blocks;
    // a bare carrier unwraps to itself.
    let (framing, core) = deepflate::container::unwrap(&carrier).map_err(|e| e.to_string())?;
    let tokens = inflate(core).map_err(|e| e.to_string())?;
    let blocks = tokens
        .iter()
        .filter(|t| matches!(t, Token::EndOfBlock))
        .count();
    let stored_tail_tokens = match tokens.iter().rposition(|t| matches!(t, Token::EndOfBlock)) {
        Some(last) => tokens.len() - last - 1,
        None => tokens.len(),
    };

    Ok(Stats::Embed(Box::new(EmbedStats {
        command,
        cover_bytes: cover_bytes.len(),
        message_bytes: message_bytes.len(),
        framed_bytes: framed.len(),
        chunks,
        channel_bytes: chunks * stego::CHUNK,
        carrier_bytes: carrier.len(),
        // The same kind of file with no message in it: the cover compressed
        // plainly, then sealed in the carrier's own container. Comparing a
        // whole PNG against a bare stream would bill the PNG's own chunks to
        // the message.
        baseline_bytes: deepflate::container::rewrap(
            &framing,
            &deflate(&lz::compress(&cover_bytes)),
        )
        .map_err(|e| e.to_string())?
        .len(),
        blocks,
        stored_tail_tokens,
        matches_kept: tokens
            .iter()
            .filter(|t| matches!(t, Token::Match { .. }))
            .count(),
        output: output.to_path_buf(),
    })))
}

fn watermark(cover: &Path, count: usize, prefix: &Path, limit: usize) -> Result<Stats, String> {
    let compressed = read(cover)?;
    let variants = variate::variants_of_container_with_limit(&compressed, count, limit)
        .map_err(|e| explain(&compressed, format!("cannot read cover: {e}")))?;

    for (i, variant) in variants.iter().enumerate() {
        write(&PathBuf::from(format!("{}.{i}", prefix.display())), variant)?;
    }

    // Container-aware: every variant is the same kind of file as the cover and
    // must open to the same content.
    let expected = container_decompress(&compressed, limit)?;
    let mut all_same_output = true;
    for variant in &variants {
        if container_decompress(variant, limit).ok().as_ref() != Some(&expected) {
            all_same_output = false;
        }
    }

    Ok(Stats::Watermark(Box::new(WatermarkStats {
        requested: count,
        written: variants.len(),
        cover_bytes: expected.len(),
        smallest: variants.iter().map(|v| v.len()).min().unwrap_or(0),
        largest: variants.iter().map(|v| v.len()).max().unwrap_or(0),
        all_same_output,
        prefix: prefix.to_path_buf(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use deepflate::inflate::MAX_OUTPUT;

    fn tmp(name: &str, bytes: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!("deepflate_gui_{name}"));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn out(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("deepflate_gui_{name}"));
        let _ = std::fs::remove_file(&path);
        path
    }

    /// Compress with DeepFlate itself, to make a stream `wedge` can accept.
    fn compressed(raw: &[u8]) -> Vec<u8> {
        deflate(&lz::compress(raw))
    }

    /// A minimal gzip container around `raw`, so the container-aware wedge path
    /// has a real `.gz` to open. Built by hand rather than pulling a gzip crate
    /// into the GUI: a 10-byte header, DeepFlate's own DEFLATE body, then the
    /// CRC-32 and length trailer gzip requires.
    fn gzip(raw: &[u8]) -> Vec<u8> {
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = !0u32;
            for &byte in data {
                crc ^= byte as u32;
                for _ in 0..8 {
                    let mask = 0u32.wrapping_sub(crc & 1);
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
            !crc
        }
        let mut out = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff];
        out.extend(compressed(raw));
        out.extend(crc32(raw).to_le_bytes());
        out.extend((raw.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn cover_none_is_the_bare_command() {
        let output = out("bare_out.bin");
        let Ok(Stats::Embed(s)) = run(Job::Embed {
            cover: Cover::None,
            message: tmp("bare_message.bin", b"a message"),
            output: output.clone(),
            limit: MAX_OUTPUT,
        }) else {
            panic!("expected embed stats");
        };

        assert_eq!(s.command, "bare");
        assert_eq!(s.cover_bytes, 0);
        // 7-byte frame header + 9-byte message fits one 32-byte block.
        assert_eq!(s.framed_bytes, 16);
        assert_eq!(s.chunks, 1);
        assert_eq!(s.channel_bytes, 32);
        // Everything the encoder emits sits inside a block, so nothing trails
        // the last end-of-block marker. This is a count of what came *after* the
        // final marker, not of the tokens up to it — a stat that is easy to
        // report off by one or as a total, and reads plausibly either way.
        assert_eq!(s.stored_tail_tokens, 0);
        assert_eq!(
            decompress(&std::fs::read(&output).unwrap(), MAX_OUTPUT).unwrap(),
            b""
        );
    }

    #[test]
    fn raw_cover_is_the_cover_command_and_costs_something() {
        let cover = b"the cover text, repeated a few times. ".repeat(20);
        let output = out("raw_out.bin");
        let Ok(Stats::Embed(s)) = run(Job::Embed {
            cover: Cover::Raw(tmp("raw_cover.bin", &cover)),
            message: tmp("raw_message.bin", b"a message"),
            output: output.clone(),
            limit: MAX_OUTPUT,
        }) else {
            panic!("expected embed stats");
        };

        assert_eq!(s.command, "cover");
        assert_eq!(s.cover_bytes, cover.len());
        assert_eq!(
            decompress(&std::fs::read(&output).unwrap(), MAX_OUTPUT).unwrap(),
            cover
        );
        // The headline stat: embedding a message is not free.
        assert!(
            s.carrier_bytes > s.baseline_bytes,
            "carrier {} should exceed the plain baseline {}",
            s.carrier_bytes,
            s.baseline_bytes
        );
        // Nothing trails the final end-of-block marker here either — and unlike
        // the bare cover, this one has many tokens, so the count is measured from
        // a marker well away from index 0. With a single-token stream the offset
        // and the length coincide and any arithmetic over them agrees.
        assert!(s.blocks >= 1, "a cover this size emits at least one block");
        assert_eq!(s.stored_tail_tokens, 0);
    }

    #[test]
    fn compressed_cover_wedges_a_real_gzip_and_keeps_it_a_gzip() {
        // Parity with the CLI's container-aware `wedge`: a gzip in must give a
        // gzip out that opens to the same bytes, not a bare DEFLATE stream.
        let raw = b"<html>redirecting to the blog</html> ".repeat(40);
        let output = out("wedge_gzip_out.gz");
        let Ok(Stats::Embed(s)) = run(Job::Embed {
            cover: Cover::Compressed(tmp("wedge_gzip_cover.gz", &gzip(&raw))),
            message: tmp("wedge_gzip_message.bin", b"payload riding a gzip"),
            output: output.clone(),
            limit: MAX_OUTPUT,
        }) else {
            panic!("expected embed stats");
        };

        assert_eq!(s.command, "wedge");
        // The reported cover size is what the gzip opens to, not the .gz size.
        assert_eq!(s.cover_bytes, raw.len());

        let carrier = std::fs::read(&output).unwrap();
        assert_eq!(
            &carrier[..3],
            &[0x1f, 0x8b, 0x08],
            "a gzip cover must be re-sealed as a gzip"
        );
        assert_eq!(
            container_decompress(&carrier, MAX_OUTPUT).unwrap(),
            raw,
            "the wedged gzip must open to the original cover"
        );
    }

    #[test]
    fn a_container_carrier_is_compared_with_the_same_container() {
        // The plain baseline has to be the same kind of file as the carrier.
        // A wedged PNG is a whole PNG, so comparing it with a bare DEFLATE
        // stream would count the PNG's own chunks as cost of the message.
        let png = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/fixtures/sample.png"
        ))
        .unwrap();
        let output = out("png_baseline_out.png");
        let Ok(Stats::Embed(s)) = run(Job::Embed {
            cover: Cover::Compressed(tmp("png_baseline_cover.png", &png)),
            message: tmp("png_baseline_message.bin", b"a message"),
            output: output.clone(),
            limit: MAX_OUTPUT,
        }) else {
            panic!("expected embed stats");
        };
        let carrier = std::fs::read(&output).unwrap();
        let (_, carrier_core) = deepflate::container::unwrap(&carrier).unwrap();
        let wrapper = carrier.len() - carrier_core.len();
        let plain_core = deflate(&lz::compress(
            &container_decompress(&png, MAX_OUTPUT).unwrap(),
        ))
        .len();
        assert_eq!(s.baseline_bytes, plain_core + wrapper);
        assert!(s.carrier_bytes > s.baseline_bytes);
    }

    #[test]
    fn compressed_cover_is_the_wedge_command_and_keeps_matches() {
        let raw = b"repeat repeat repeat the same the same ".repeat(20);
        let output = out("wedge_out.bin");
        let Ok(Stats::Embed(s)) = run(Job::Embed {
            cover: Cover::Compressed(tmp("wedge_cover.bin", &compressed(&raw))),
            message: tmp("wedge_message.bin", b"a message in a wedge"),
            output: output.clone(),
            limit: MAX_OUTPUT,
        }) else {
            panic!("expected embed stats");
        };

        assert_eq!(s.command, "wedge");
        // The reported cover size is what the INPUT decompresses to, not the
        // size of the compressed file the user picked.
        assert_eq!(s.cover_bytes, raw.len());
        assert!(
            s.matches_kept > 0,
            "a wedge must preserve the cover's back-references"
        );
        assert_eq!(
            decompress(&std::fs::read(&output).unwrap(), MAX_OUTPUT).unwrap(),
            raw
        );
    }

    #[test]
    fn the_advanced_ceiling_refuses_an_oversized_wedge() {
        // Same guard the CLI's --max-decompressed sets; the GUI just spells it
        // in MiB. A tiny value must refuse rather than expand.
        let raw = b"x".repeat(500);
        let error = run(Job::Embed {
            cover: Cover::Compressed(tmp("limit_cover.bin", &compressed(&raw))),
            message: tmp("limit_message.bin", b"p"),
            output: out("limit_out.bin"),
            limit: 16,
        })
        .unwrap_err();
        assert!(error.contains("exceed"), "unexpected error: {error}");
    }

    #[test]
    fn watermark_writes_the_files_and_verifies_them() {
        let raw = b"the quick brown fox jumps over the lazy dog. ".repeat(30);
        let prefix = std::env::temp_dir().join("deepflate_gui_wm_out");
        for i in 0..8 {
            let _ = std::fs::remove_file(format!("{}.{i}", prefix.display()));
        }

        let Ok(Stats::Watermark(s)) = run(Job::Watermark {
            cover: tmp("wm_cover.bin", &compressed(&raw)),
            count: 4,
            prefix: prefix.clone(),
            limit: MAX_OUTPUT,
        }) else {
            panic!("expected watermark stats");
        };

        assert_eq!(s.requested, 4);
        assert!(s.written >= 1 && s.written <= 4);
        assert_eq!(s.cover_bytes, raw.len());
        assert!(s.all_same_output, "variants must decompress identically");
        for i in 0..s.written {
            let path = PathBuf::from(format!("{}.{i}", prefix.display()));
            assert!(path.exists(), "{} should exist", path.display());
        }
    }
}
