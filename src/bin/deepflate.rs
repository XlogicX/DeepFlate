//! DeepFlate CLI — steganography and watermarking for DEFLATE streams.
//!
//! Five commands over the library's entry points:
//!   deepflate wedge    <compressed-cover> <message> [-o out]   (embed, workflow a)
//!   deepflate cover    <raw-cover> <message>        [-o out]   (embed, workflow b)
//!   deepflate bare     <message>                    [-o out]   (message-only carrier)
//!   deepflate variants <compressed-cover> <count>    -o prefix (split-pair watermark)
//!   deepflate fancy    <compressed-cover> <hex-targets> [-o out]  (vanity checksum)
//!
//! Message extraction is deliberately absent — that is DeflateDefector's `--rip`,
//! the single source of truth for pulling a message back out; the watermark has
//! no message at all. Arg parsing is hand-rolled (no `clap`) so the crate stays
//! dependency-free.

#![forbid(unsafe_code)]

use deepflate::stego;
use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "\
DeepFlate — steganography and watermarking for DEFLATE streams.

USAGE:
    deepflate wedge    <compressed-cover> <message> [-o <out>]
    deepflate cover    <raw-cover> <message>        [-o <out>]
    deepflate bare     <message>                    [-o <out>]
    deepflate variants <compressed-cover> <count>    -o <prefix>
    deepflate fancy    <compressed-cover> <hex-targets> [--hash md5|sha256|crc32]
                       [--at anywhere|prefix|suffix] [--max-tries N]
                       [--threads N] [--wedge <message>] [-o <out>]

COMMANDS:
    wedge     Slip <message> into an existing compressed DEFLATE stream,
              preserving its cover bytes and LZ matches. Accepts raw DEFLATE,
              gzip (.gz), zlib, PNG, ZIP, PDF, SWF, WOFF, TIFF, Anvil (.mca), or git .pack — the same kind comes back out.
    cover     Compress raw <cover> bytes into a carrier that hides <message>.
    bare      Emit a message-only carrier (decompresses to nothing).
    variants  Write up to <count> distinct compressed forms of an existing
              stream — a split-pair watermark — each with a unique hash but all
              opening to the identical content. Container-aware like `wedge`
              (raw, .gz, zlib, PNG, ZIP, PDF, SWF, WOFF, TIFF, .mca, .pack): the same kind comes back out, one
              per file. Files are <prefix>.0, .1, …
    fancy     Grind those same forms until the whole file's checksum carries any
              of <hex-targets> (comma-separated), then write that winner.
              Container-aware like `wedge` (raw, .gz, zlib, PNG, ZIP, PDF, SWF, WOFF, TIFF, .mca, .pack) — the
              digest is of the file you get back. More targets = more exits =
              found sooner. Each hex char is ~16x more tries; `--at anywhere`
              beats a fixed end. Reports tries as it goes.

OPTIONS:
    -o, --output <FILE>   Write the carrier to FILE instead of stdout (for
                          `variants`, the required output-file prefix).
    --max-decompressed <SIZE>
                          Refuse a cover that decompresses past SIZE
                          (default 256M). Accepts a K/M/G suffix.
    --hash <md5|sha256|crc32>
                          `fancy`: which checksum to grind (default md5). crc32
                          is 8 hex digits, so targets can be at most 8 long.
    --at <anywhere|prefix|suffix>
                          `fancy`: where a target must land in the digest
                          (default anywhere — the easiest).
    --max-tries <N>       `fancy`: give up after N variants (default 10000000).
    --threads <N>         `fancy`: grind on N threads (default: every core).
                          With 1, the same input always gives the same winner;
                          with more, the first worker to hit wins.
    --wedge <message>     `fancy`: also wedge <message> into the file, in the
                          same pass, so the winner carries both the checksum
                          and the message (`deflatedefector --rip` recovers it).
                          Fancy on an already-wedged file would wipe its message.
    -h, --help            Show this help.

EXAMPLES:
    # Hide a message inside a file you have in plain form.
    deepflate cover page.html message.bin -o carrier.bin

    # A carrier that decompresses to nothing but still carries the message.
    deepflate bare message.bin -o carrier.bin

    # Recover the message — a SEPARATE tool, since DeepFlate only embeds.
    deflatedefector --rip --rip-out got.bin --data carrier.bin

    # Wedge into a .gz you already have — the output is a valid .gz that still
    # decompresses to the same bytes, now carrying the message.
    deepflate wedge page.gz message.bin -o carrier.gz

    # Watermark a file into N interchangeable copies: same content, distinct
    # bytes (so distinct checksums). Container-aware, so a .gz/.zip/.png in yields
    # that same kind out — writes mark.0 … mark.7, each a valid file.
    deepflate variants page.gz 8 -o mark

    # A fancy checksum: grind page.raw until its MD5 ends with c0ffee.
    deepflate fancy page.raw c0ffee --at suffix -o coffee.raw

    # Several fragments at once — whichever is found first wins (and it is faster).
    deepflate fancy cover.zip '1337,abcdef,c0ffee,badc0de' -o out.zip

    # Hide a message AND give the file a fancy checksum, in one pass.
    deepflate fancy cover.zip c0de --wedge secret.txt -o out.zip

WHY --max-decompressed EXISTS:
    `wedge`, `variants`, and `fancy` decompress a file you hand them, and DEFLATE
    expands by up to 1032:1 — a 30 MB input can legitimately ask for 30 GB of memory.
    The default ceiling stops a hostile or corrupt file from taking the machine
    down. Raise it only when you know the cover really is that large, and only
    for a file you trust: `--max-decompressed 4G`. The other commands (`cover`,
    `bare`) compress input you supply rather than decompressing it, so the
    option does not apply to them.

Message extraction is DeflateDefector's job (`deflatedefector --rip`); the
watermark has no message and no decode side. By design, DeepFlate only embeds.
";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("deepflate: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Parse the command line, run the requested embed, and write the carrier.
/// Every failure path returns a message `main` prints to stderr.
fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return Ok(());
    }

    let command = args[0].as_str();
    let opts = parse_options(&args[1..])?;

    // `variants` writes many files and `fancy` grinds for one, so neither fits
    // the single-carrier flow below.
    if command == "variants" {
        return run_variants(
            &opts.positionals,
            opts.output.as_deref(),
            opts.max_decompressed,
        );
    }
    if command == "fancy" {
        return run_fancy(&opts);
    }

    let Options {
        positionals,
        output,
        max_decompressed,
        ..
    } = opts;

    let carrier = match command {
        "wedge" => {
            check_arity(&positionals, command, 2, "<compressed-cover> <message>")?;
            let cover = read_file(&positionals[0])?;
            // `wedge_container` handles a bare DEFLATE stream and the wrappers
            // people actually have — a `.gz` in yields a valid `.gz` out, likewise
            // zlib. The wrapper's checksums cover the decompressed bytes, which the
            // wedge preserves, so they stay valid unchanged.
            stego::wedge_container_with_limit(
                &cover,
                &read_file(&positionals[1])?,
                max_decompressed,
            )
            .map_err(|e| format!("cannot wedge: {e}"))?
        }
        "cover" => {
            check_arity(&positionals, command, 2, "<raw-cover> <message>")?;
            stego::embed_with_cover(&read_file(&positionals[0])?, &read_file(&positionals[1])?)
        }
        "bare" => {
            check_arity(&positionals, command, 1, "<message>")?;
            stego::embed(&read_file(&positionals[0])?)
        }
        other => return Err(format!("unknown command `{other}` (try --help)")),
    };

    write_output(output.as_deref(), &carrier)
}

/// The `variants` command: write up to `<count>` distinct compressed forms of an
/// existing stream (a split-pair watermark), all decompressing to the same
/// bytes, as `<prefix>.0`, `.1`, …. Requires `-o` since it emits many files.
fn run_variants(
    positionals: &[String],
    output: Option<&str>,
    max_decompressed: usize,
) -> Result<(), String> {
    check_arity(positionals, "variants", 2, "<compressed-cover> <count>")?;
    let prefix = output.ok_or("`variants` needs -o <prefix> to name its output files")?;
    let count: usize = positionals[1].parse().map_err(|_| {
        format!(
            "<count> must be a non-negative integer, got `{}`",
            positionals[1]
        )
    })?;
    let compressed = read_file(&positionals[0])?;

    let variants =
        deepflate::variate::variants_of_container_with_limit(&compressed, count, max_decompressed)
            .map_err(|e| explain(&compressed, format!("cannot read cover: {e}")))?;

    for (i, variant) in variants.iter().enumerate() {
        let path = format!("{prefix}.{i}");
        std::fs::write(&path, variant).map_err(|e| format!("writing {path}: {e}"))?;
    }
    match variants.len() {
        0 => eprintln!("wrote 0 variants"),
        n => eprintln!("wrote {n} variant(s): {prefix}.0 .. {prefix}.{}", n - 1),
    }
    Ok(())
}

/// The `fancy` command: grind equivalent compressed forms of `<compressed-cover>`
/// until one's checksum carries any of `<hex-targets>` (comma-separated), then
/// write that winner. A fancy watermark — the split-pair engine with a target set.
#[cfg(feature = "fancy")]
fn run_fancy(opts: &Options) -> Result<(), String> {
    use deepflate::variate::fancy::{self, HashKind, Placement, Stopped};

    check_arity(
        &opts.positionals,
        "fancy",
        2,
        "<compressed-cover> <hex-targets>",
    )?;
    let compressed = read_file(&opts.positionals[0])?;
    let message = opts.wedge.as_deref().map(read_file).transpose()?;

    // A comma-separated set of fragments; a digest wins on the first it satisfies.
    let lowered = opts.positionals[1].to_ascii_lowercase();
    let targets: Vec<&str> = lowered
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if targets.is_empty() {
        return Err(
            "<hex-targets> is empty (give one hex fragment, or a comma-separated list)".into(),
        );
    }
    if let Some(bad) = targets.iter().find(|t| !fancy::valid_target(t)) {
        return Err(format!(
            "each target must be non-empty hex ([0-9a-f]); `{bad}` is not"
        ));
    }

    let kind = match opts.hash.as_deref().unwrap_or("md5") {
        "md5" => HashKind::Md5,
        "sha256" => HashKind::Sha256,
        "crc32" => HashKind::Crc32,
        other => {
            return Err(format!(
                "--hash must be md5, sha256, or crc32, got `{other}`"
            ));
        }
    };
    if let Some(long) = targets.iter().find(|t| t.len() > kind.hex_len()) {
        return Err(format!(
            "`{long}` is {} digits, but a {} is only {} — it can never match",
            long.len(),
            kind.name(),
            kind.hex_len()
        ));
    }
    let placement = match opts.placement.as_deref().unwrap_or("anywhere") {
        "anywhere" => Placement::Anywhere,
        "prefix" => Placement::Prefix,
        "suffix" => Placement::Suffix,
        other => {
            return Err(format!(
                "--at must be anywhere, prefix, or suffix, got `{other}`"
            ));
        }
    };
    let max_tries = opts.max_tries.unwrap_or(10_000_000);
    let threads = opts
        .threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));

    let hash_name = kind.name();
    eprintln!(
        "grinding {hash_name} for {} target(s) [{}] ({placement:?}), up to {max_tries} tries on {threads} thread(s)…",
        targets.len(),
        targets.join(", ")
    );
    if let (Some(path), Some(message)) = (&opts.wedge, &message) {
        eprintln!(
            "wedging {} ({} bytes) into every variant",
            path,
            message.len()
        );
    }

    let outcome = fancy::grind(
        &compressed,
        opts.max_decompressed,
        &fancy::Search {
            kind,
            targets: &targets,
            placement,
            max_tries,
            threads,
            message: message.as_deref(),
        },
        |n, _digest| {
            // Called every attempt; keep stderr sane by printing on the cadence.
            if n.is_multiple_of(fancy::PROGRESS_EVERY) {
                eprintln!("  {n} tried…");
            }
            true // the CLI never cancels
        },
    )
    .map_err(|e| explain(&compressed, format!("cannot read cover: {e}")))?;

    match outcome {
        Ok(win) => {
            eprintln!(
                "found `{}` after {} tries: {}",
                win.fragment, win.attempts, win.digest
            );
            if let Some(message) = &message {
                eprintln!(
                    "the winner carries the {}-byte message; `deflatedefector --rip` recovers it",
                    message.len()
                );
            }
            write_output(opts.output.as_deref(), &win.compressed)
        }
        Err((Stopped::HitLimit, n)) => Err(format!(
            "no match in {n} tries — raise --max-tries, add/shorten targets, or use --at anywhere"
        )),
        Err((Stopped::Exhausted, n)) => Err(format!(
            "exhausted {n} distinct variant(s) without a match: this cover has too little \
             variability for these targets (a more compressible cover, or shorter targets, gives more)"
        )),
        // The CLI's progress hook always returns true, so this cannot arise here.
        Err((Stopped::Cancelled, n)) => Err(format!("cancelled after {n} tries")),
    }
}

/// Without the `fancy` feature the subcommand still parses, but reports that the
/// build cannot serve it rather than silently missing.
#[cfg(not(feature = "fancy"))]
fn run_fancy(_opts: &Options) -> Result<(), String> {
    Err("this build was compiled without fancy support (rebuild with the `fancy` feature)".into())
}

/// Everything the flags carry, once separated from the positional arguments.
struct Options {
    positionals: Vec<String>,
    output: Option<String>,
    max_decompressed: usize,
    /// `fancy` only: which checksum, where the target sits, and the try ceiling.
    /// Only read by the feature-gated `fancy` command; parsed regardless so the
    /// flags give a clear error rather than "unknown option" on a codec-only build.
    #[cfg_attr(not(feature = "fancy"), allow(dead_code))]
    hash: Option<String>,
    #[cfg_attr(not(feature = "fancy"), allow(dead_code))]
    placement: Option<String>,
    #[cfg_attr(not(feature = "fancy"), allow(dead_code))]
    max_tries: Option<u64>,
    #[cfg_attr(not(feature = "fancy"), allow(dead_code))]
    threads: Option<usize>,
    /// `fancy` only: a message file to wedge into every variant.
    #[cfg_attr(not(feature = "fancy"), allow(dead_code))]
    wedge: Option<String>,
}

/// Split option flags from positional arguments. Handles `-o`/`--output <FILE>`
/// and `--max-decompressed <SIZE>`; any other `-`-prefixed token is an error
/// (help is handled before this).
fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut positionals = Vec::new();
    let mut output = None;
    let mut max_decompressed = deepflate::inflate::MAX_OUTPUT;
    let mut hash = None;
    let mut placement = None;
    let mut max_tries = None;
    let mut threads = None;
    let mut wedge = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                let path = args.get(i).ok_or("-o/--output needs a file path")?;
                output = Some(path.clone());
            }
            "--max-decompressed" => {
                i += 1;
                let size = args.get(i).ok_or("--max-decompressed needs a size")?;
                max_decompressed = parse_size(size)?;
            }
            "--hash" => {
                i += 1;
                hash = Some(
                    args.get(i)
                        .ok_or("--hash needs md5, sha256, or crc32")?
                        .clone(),
                );
            }
            "--at" => {
                i += 1;
                placement = Some(
                    args.get(i)
                        .ok_or("--at needs anywhere, prefix, or suffix")?
                        .clone(),
                );
            }
            "--max-tries" => {
                i += 1;
                let n = args.get(i).ok_or("--max-tries needs a count")?;
                max_tries =
                    Some(n.parse().map_err(|_| {
                        format!("--max-tries must be a positive integer, got `{n}`")
                    })?);
            }
            "--wedge" => {
                i += 1;
                wedge = Some(args.get(i).ok_or("--wedge needs a message file")?.clone());
            }
            "--threads" => {
                i += 1;
                let n = args.get(i).ok_or("--threads needs a count")?;
                threads =
                    Some(n.parse().ok().filter(|&t: &usize| t > 0).ok_or_else(|| {
                        format!("--threads must be a positive integer, got `{n}`")
                    })?);
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option `{flag}` (try --help)"));
            }
            positional => positionals.push(positional.to_string()),
        }
        i += 1;
    }
    Ok(Options {
        positionals,
        output,
        max_decompressed,
        hash,
        placement,
        max_tries,
        threads,
        wedge,
    })
}

/// Parse a byte count, accepting a `K`/`M`/`G` suffix for binary multiples
/// (`64M` is 67108864). Plain digits are bytes.
fn parse_size(text: &str) -> Result<usize, String> {
    let bad = || format!("--max-decompressed wants a size like 512M, got `{text}`");
    let (digits, unit) = match text.chars().last() {
        Some('K' | 'k') => (&text[..text.len() - 1], 1024),
        Some('M' | 'm') => (&text[..text.len() - 1], 1024 * 1024),
        Some('G' | 'g') => (&text[..text.len() - 1], 1024 * 1024 * 1024),
        _ => (text, 1),
    };
    let count: usize = digits.parse().map_err(|_| bad())?;
    count
        .checked_mul(unit)
        .ok_or_else(|| format!("--max-decompressed size `{text}` overflows a usize"))
}

/// Require exactly `n` positional arguments; otherwise report the expected form.
/// The callers index `positionals` directly after this passes.
fn check_arity(
    positionals: &[String],
    command: &str,
    n: usize,
    expected: &str,
) -> Result<(), String> {
    if positionals.len() == n {
        Ok(())
    } else {
        Err(format!(
            "`{command}` takes {expected} (got {} argument(s))",
            positionals.len()
        ))
    }
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("reading {path}: {e}"))
}

/// Add the likely cause to a decode failure. A gzip or zlib file fails somewhere
/// deep in block parsing, and the raw error describes whatever the decoder
/// tripped over rather than the fact that the input was never raw DEFLATE.
fn explain(input: &[u8], failure: String) -> String {
    match deepflate::container::sniff(input) {
        Some(wrapper) => format!("{failure}\n  note: {}", wrapper.advice()),
        None => failure,
    }
}

fn write_output(path: Option<&str>, bytes: &[u8]) -> Result<(), String> {
    match path {
        Some(p) => fs::write(p, bytes).map_err(|e| format!("writing {p}: {e}")),
        None => io::stdout()
            .write_all(bytes)
            .map_err(|e| format!("writing stdout: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_size_reads_plain_bytes_and_binary_suffixes() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("512"), Ok(512));
        // Exact values matter: a multiplier that is off by a factor hands the
        // caller a ceiling thousands of times smaller or larger than they asked
        // for, and a limit that is quietly wrong is worse than none at all.
        assert_eq!(parse_size("1K"), Ok(1024));
        assert_eq!(parse_size("1k"), Ok(1024));
        assert_eq!(parse_size("1M"), Ok(1024 * 1024));
        assert_eq!(parse_size("2m"), Ok(2 * 1024 * 1024));
        assert_eq!(parse_size("1G"), Ok(1024 * 1024 * 1024));
        assert_eq!(parse_size("4g"), Ok(4 * 1024 * 1024 * 1024));
    }

    #[test]
    fn parse_size_rejects_nonsense_and_overflow() {
        for bad in ["banana", "", "K", "1.5M", "-1", "1MB", " 1M"] {
            assert!(parse_size(bad).is_err(), "`{bad}` should not parse");
        }
        // The multiply has to be checked rather than wrapping: a silent wrap
        // would turn an absurd request into a tiny ceiling.
        assert!(parse_size(&format!("{}G", usize::MAX)).is_err());
    }
}
