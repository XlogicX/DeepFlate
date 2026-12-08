//! DeepFlate — a steganographic wedge for DEFLATE-compressed data.
//!
//! This crate hand-rolls a DEFLATE (RFC 1951) codec that keeps the LZ token
//! structure visible, so a stego message can be woven into the Huffman tables
//! and the stream still decompresses to the same cover bytes.
//!
//! Built up in small pieces; see the milestone plan.

#![forbid(unsafe_code)]

pub mod bitio;
pub mod container;
pub mod deflate;
pub mod error;
pub mod huffman;
pub mod inflate;
pub mod lz;
pub mod stego;
pub mod tables;
pub mod token;
pub mod variate;

#[cfg(test)]
mod tests {
    #[test]
    fn toolchain_smoke_test() {
        // Proves the crate builds and the test harness runs.
        assert_eq!(2 + 2, 4);
    }
}
