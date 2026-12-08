//! The error type for decoding (and later encoding) DEFLATE streams.

use std::fmt;

/// Something went wrong while decoding a DEFLATE stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeflateError {
    /// The stream ended in the middle of a block — a read ran past the end.
    UnexpectedEof,
    /// A block used a block type we do not handle. The value is the raw 2-bit
    /// BTYPE field. All three real types (0 stored, 1 fixed, 2 dynamic) are
    /// decoded, so in practice this means BTYPE 3, the format's reserved value.
    UnsupportedBlockType(u8),
    /// A decoded symbol fell outside the valid range for its table — e.g. a
    /// literal/length symbol of 286 or 287, which no valid stream emits.
    InvalidSymbol(usize),
    /// A dynamic block's code-length description was malformed — a repeat code
    /// with nothing to repeat, or a run overshooting the declared table size.
    InvalidCodeLengths,
    /// A stored block's LEN and NLEN fields were not one's-complements, so the
    /// block header is corrupt (RFC 1951 §3.2.4).
    InvalidStoredLength,
    /// A match/back-reference pointed before the start of the output — an
    /// impossible distance for the amount of data decoded so far.
    DistanceTooFar,
    /// Replaying the token stream would produce more than the caller's byte
    /// limit. DEFLATE expands up to 1032:1, so a small hostile stream can ask
    /// for arbitrarily much memory; the value is the limit that was exceeded.
    OutputTooLarge(usize),
    /// A recognised container (gzip/zlib/…) was structurally broken — a header
    /// field ran off the end, or there was no room for the trailer.
    MalformedContainer,
    /// A recognised container used a feature we cannot wedge through faithfully;
    /// the value names it (e.g. a zlib preset dictionary, or non-deflate gzip).
    UnsupportedContainer(&'static str),
}

/// Human-readable messages for the CLI and any `{}`-formatting. This is our
/// first *hand-written* trait impl (versus the derived `Debug`/`Clone` above):
/// we supply the one required method, `fmt`, ourselves.
impl fmt::Display for DeflateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeflateError::UnexpectedEof => write!(f, "stream ended mid-block (unexpected EOF)"),
            DeflateError::UnsupportedBlockType(bt) => {
                write!(f, "unsupported block type {bt} (only 0/1/2 are valid)")
            }
            DeflateError::InvalidSymbol(sym) => {
                write!(f, "symbol {sym} is out of range for its Huffman table")
            }
            DeflateError::InvalidCodeLengths => {
                write!(f, "malformed dynamic-block code-length description")
            }
            DeflateError::InvalidStoredLength => {
                write!(
                    f,
                    "corrupt stored-block length (LEN/NLEN are not complements)"
                )
            }
            DeflateError::DistanceTooFar => {
                write!(
                    f,
                    "back-reference distance points before the start of the output"
                )
            }
            DeflateError::OutputTooLarge(limit) => {
                write!(f, "decompressed output would exceed the {limit}-byte limit")
            }
            DeflateError::MalformedContainer => {
                write!(f, "container header/trailer is truncated or malformed")
            }
            DeflateError::UnsupportedContainer(what) => {
                write!(f, "unsupported container feature: {what}")
            }
        }
    }
}

/// Opt `DeflateError` into the standard error ecosystem. The trait has default
/// methods and only requires `Display` + `Debug` (both present now), so the body
/// is empty — this alone lets it be used as a `Box<dyn std::error::Error>`.
impl std::error::Error for DeflateError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_human_readable_and_differs_from_debug() {
        // `.to_string()` comes free from `Display` (the standard `ToString`
        // blanket impl), and reads better than the derived `Debug` variant name.
        assert_eq!(
            DeflateError::UnexpectedEof.to_string(),
            "stream ended mid-block (unexpected EOF)"
        );
        assert_eq!(
            DeflateError::UnsupportedBlockType(3).to_string(),
            "unsupported block type 3 (only 0/1/2 are valid)"
        );
        assert_eq!(
            format!("{:?}", DeflateError::DistanceTooFar),
            "DistanceTooFar"
        );
    }

    #[test]
    fn every_variant_says_something_specific() {
        // These strings are what the CLI and GUI put in front of a user when a
        // file will not decode, so each one has to name its own problem — a
        // variant whose arm was copied from its neighbour reads plausibly and
        // sends the reader after the wrong thing.
        //
        // Worth stating why this is a test at all: mutation testing does not
        // reach here. It generates a single mutant for this whole file, because
        // there is no branch or arithmetic to flip — only format strings. A
        // wrong message is invisible to it and visible to every user.
        let all = [
            DeflateError::UnexpectedEof,
            DeflateError::UnsupportedBlockType(3),
            DeflateError::InvalidSymbol(999),
            DeflateError::InvalidCodeLengths,
            DeflateError::InvalidStoredLength,
            DeflateError::DistanceTooFar,
            DeflateError::OutputTooLarge(4096),
            DeflateError::MalformedContainer,
            DeflateError::UnsupportedContainer("ZIP64 archive"),
        ];

        let mut seen: Vec<String> = Vec::new();
        for error in all {
            let shown = error.to_string();
            assert!(!shown.is_empty(), "{error:?} has no message");
            assert!(
                !seen.contains(&shown),
                "{error:?} repeats another variant's message: {shown}"
            );
            seen.push(shown);
        }

        // The two that carry a value must actually print it, rather than
        // describing the problem in the abstract.
        assert!(DeflateError::InvalidSymbol(999).to_string().contains("999"));
        assert!(
            DeflateError::OutputTooLarge(4096)
                .to_string()
                .contains("4096"),
            "the limit is the actionable part — it tells the user what to raise"
        );
        assert!(
            DeflateError::UnsupportedContainer("ZIP64 archive")
                .to_string()
                .contains("ZIP64 archive"),
            "the unsupported feature is named by the caller and must survive"
        );
    }
}
