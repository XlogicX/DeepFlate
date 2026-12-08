//! Static DEFLATE tables from RFC 1951 §3.2.5–§3.2.6.
//!
//! These are the fixed lookup tables the format defines: how each length and
//! distance code maps to a base value plus a count of extra bits, the peculiar
//! order the code-length-code lengths are stored in, and the two predefined
//! ("fixed") Huffman tables. Nothing here computes — it is all data the parser
//! and emitter index into.

/// Base length for each length code 257..=285, indexed by `code - 257`. The
/// real length is this base plus the value of [`LENGTH_EXTRA_BITS`] extra bits
/// read from the stream (RFC 1951 §3.2.5).
pub const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

/// Extra bits to read for each length code 257..=285 (same indexing).
pub const LENGTH_EXTRA_BITS: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Base distance for each distance code 0..=29. The real distance is this base
/// plus the value of [`DIST_EXTRA_BITS`] extra bits.
pub const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// Extra bits to read for each distance code 0..=29 (same indexing).
pub const DIST_EXTRA_BITS: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// The order in which the 19 code-length-code lengths are stored in a dynamic
/// block header (RFC 1951 §3.2.7): the first length in the header is for
/// code-length symbol 16, the next for 17, and so on.
pub const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Code lengths of the fixed distance table: 30 codes, all 5 bits (§3.2.6).
pub const FIXED_DIST_LENGTHS: [u8; 30] = [5; 30];

/// Code lengths of the fixed literal/length table (RFC 1951 §3.2.6): symbols
/// 0–143 use 8 bits, 144–255 use 9, 256–279 use 7, 280–287 use 8.
pub fn fixed_litlen_lengths() -> [u8; 288] {
    let mut lengths = [8u8; 288]; // 8 already covers 0..=143 and 280..=287
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_sizes_match_the_spec() {
        assert_eq!(LENGTH_BASE.len(), 29); // length codes 257..=285
        assert_eq!(LENGTH_EXTRA_BITS.len(), 29);
        assert_eq!(DIST_BASE.len(), 30); // distance codes 0..=29
        assert_eq!(DIST_EXTRA_BITS.len(), 30);
        assert_eq!(CODE_LENGTH_ORDER.len(), 19);
    }

    #[test]
    fn length_table_endpoints() {
        // Code 257 -> length 3, 0 extra bits; code 285 -> exactly 258, 0 extra.
        assert_eq!((LENGTH_BASE[0], LENGTH_EXTRA_BITS[0]), (3, 0));
        assert_eq!((LENGTH_BASE[28], LENGTH_EXTRA_BITS[28]), (258, 0));
        // Code 266 (index 9) -> base 13 with 1 extra bit.
        assert_eq!((LENGTH_BASE[9], LENGTH_EXTRA_BITS[9]), (13, 1));
    }

    #[test]
    fn distance_table_endpoints() {
        assert_eq!((DIST_BASE[0], DIST_EXTRA_BITS[0]), (1, 0));
        assert_eq!((DIST_BASE[29], DIST_EXTRA_BITS[29]), (24577, 13));
    }

    #[test]
    fn code_length_order_is_the_rfc_permutation() {
        assert_eq!(CODE_LENGTH_ORDER[0], 16);
        assert_eq!(CODE_LENGTH_ORDER[3], 0);
        assert_eq!(CODE_LENGTH_ORDER[18], 15);
    }

    #[test]
    fn fixed_litlen_lengths_are_correct() {
        let lengths = fixed_litlen_lengths();
        // Spot-check the four boundaries.
        assert_eq!(lengths[0], 8);
        assert_eq!(lengths[143], 8);
        assert_eq!(lengths[144], 9);
        assert_eq!(lengths[255], 9);
        assert_eq!(lengths[256], 7);
        assert_eq!(lengths[279], 7);
        assert_eq!(lengths[280], 8);
        assert_eq!(lengths[287], 8);
        // Exact counts per the spec (proves the fill ranges are right).
        assert_eq!(lengths.iter().copied().filter(|&l| l == 8).count(), 152); // 144 + 8
        assert_eq!(lengths.iter().copied().filter(|&l| l == 9).count(), 112);
        assert_eq!(lengths.iter().copied().filter(|&l| l == 7).count(), 24);
    }
}
