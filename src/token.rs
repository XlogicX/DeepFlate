//! The LZ77 token stream a DEFLATE block decodes into.

/// One decoded DEFLATE symbol. A block is a sequence of these, always ending in
/// [`Token::EndOfBlock`]. Keeping the stream as tokens (rather than only the
/// final bytes) is what lets DeepFlate re-emit and weave messages into a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    /// A single literal byte, copied straight to the output.
    Literal(u8),
    /// A back-reference: copy `length` bytes from `distance` bytes earlier in
    /// the already-decoded output. Per RFC 1951, `length` is 3..=258 and
    /// `distance` is 1..=32768.
    Match { length: u16, distance: u16 },
    /// The end-of-block marker (symbol 256).
    EndOfBlock,
}
