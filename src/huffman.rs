//! Canonical Huffman codes, per RFC 1951 §3.2.2.
//!
//! DEFLATE never transmits the actual bit patterns of a Huffman code. It
//! transmits only each symbol's *code length* (how many bits it uses), and
//! both encoder and decoder rebuild the identical bit patterns from those
//! lengths using one fixed rule — the "canonical" assignment:
//!
//! 1. Shorter codes take smaller numeric values than longer codes.
//! 2. Within a single length, codes are handed out in increasing symbol order.
//!
//! Follow that rule exactly and the two sides never disagree. This is the
//! correct, integer-based version of the proof of concept's string-based
//! `nonprefix.construct`.

use std::collections::HashMap;

use crate::bitio::BitReader;

/// Given each symbol's code length (`lengths[i]` is the bit length of symbol
/// `i`, or `0` if that symbol is unused), return each symbol's canonical code
/// value. Entry `i` is `Some(code)` when the symbol is used, `None` when its
/// length is `0`. Only the low `lengths[i]` bits of `code` are meaningful.
///
/// Precondition: lengths must be at most 15 (DEFLATE's cap); larger lengths can
/// overflow the `u16` code accumulator. Validity of the *set* of lengths
/// (complete, not oversubscribed) is checked elsewhere — this is just the
/// mechanical assignment.
pub fn codes_from_lengths(lengths: &[u8]) -> Vec<Option<u16>> {
    // Widest code we must handle. Derived from the data so this stands alone;
    // for real DEFLATE tables it will be <= 15.
    let max_bits = lengths.iter().copied().max().unwrap_or(0) as usize;

    // Step 1: count how many codes use each bit length.
    // bl_count[n] = number of symbols whose code length is exactly n.
    let mut bl_count = vec![0u16; max_bits + 1];
    for &len in lengths {
        bl_count[len as usize] += 1;
    }
    bl_count[0] = 0; // length 0 means "unused" — it is never a real code.

    // Step 2: the smallest code value used at each bit length. Going one bit
    // deeper shifts left (makes room for one more bit) and steps past every
    // code already spent at the shallower length.
    // Accumulate in u32 so a malformed (oversubscribed) set of lengths can't
    // overflow the accumulator; valid DEFLATE codes are <= 15 bits and always
    // fit back into u16.
    let mut next_code = vec![0u32; max_bits + 1];
    let mut code = 0u32;
    for bits in 1..=max_bits {
        code = (code + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code;
    }

    // Step 3: hand out consecutive values within each length, in symbol order.
    let mut codes = Vec::with_capacity(lengths.len());
    for &len in lengths {
        if len == 0 {
            codes.push(None);
        } else {
            let assigned = next_code[len as usize];
            next_code[len as usize] += 1;
            codes.push(Some(assigned as u16));
        }
    }
    codes
}

/// Does this set of code lengths form a *complete* prefix code — one that fills
/// the whole code space with no gaps and no oversubscription? By the Kraft
/// equality that means `Σ 2^(maxlen - len) == 2^maxlen` over the used symbols
/// (length > 0). DEFLATE requires litlen/dist tables to be complete; the one
/// exception (a lone 1-bit distance code) is deliberately *incomplete* and
/// handled separately.
pub fn is_complete(lengths: &[u8]) -> bool {
    let max_len = lengths.iter().copied().max().unwrap_or(0);
    if max_len == 0 {
        return false; // no codes at all
    }
    let mut used_space: u64 = 0;
    for &len in lengths {
        if len > 0 {
            used_space += 1u64 << (max_len - len);
        }
    }
    used_space == 1u64 << max_len
}

/// Generate length-limited canonical Huffman code lengths for the given symbol
/// `frequencies`, with every length capped at `max_len` bits (DEFLATE's cap is
/// 15). Entry `i` is the bit length of symbol `i`, or 0 when `frequencies[i]`
/// is 0. The result is always a complete prefix code — this is the
/// length-limited Huffman the proof of concept never had (its `build_huffman_tree`
/// ignores the cap, producing illegal >15-bit codes on skewed data).
///
/// Uses package-merge (Larmore–Hirschberg): correct by construction, since it
/// only ever builds `max_len` levels, no code can exceed `max_len` bits.
/// Precondition: the number of used symbols must be <= 2^`max_len` (always true
/// for DEFLATE — at most 286 symbols against 2^15).
pub fn code_lengths_from_frequencies(frequencies: &[u32], max_len: u8) -> Vec<u8> {
    let mut lengths = vec![0u8; frequencies.len()];
    let mut used: Vec<usize> = (0..frequencies.len())
        .filter(|&i| frequencies[i] > 0)
        .collect();
    match used.len() {
        0 => return lengths,
        // A single used symbol still needs one bit: DEFLATE has no zero-length
        // codes for a symbol that is actually emitted.
        1 => {
            lengths[used[0]] = 1;
            return lengths;
        }
        _ => {}
    }

    // Base "coins", lightest first (ties broken by symbol index for a
    // deterministic result).
    used.sort_by_key(|&s| (frequencies[s], s));
    let n = used.len();
    let base: Vec<u64> = used.iter().map(|&s| frequencies[s] as u64).collect();

    // Build up `max_len` levels: each round packages consecutive pairs of the
    // current (ascending) list, then merges the base coins back in, a base coin
    // going first on a tie. A coin's symbol set is never materialised — each
    // level records only whether an entry is a base coin (and which) or a
    // package of the two entries below it. That keeps the build at
    // O(n * max_len) instead of copying ever-longer symbol lists.
    let mut levels: Vec<Vec<Coin>> = Vec::with_capacity(max_len as usize);
    levels.push((0..n).map(Coin::Leaf).collect());
    let mut weights = base.clone();
    for _ in 1..max_len {
        let packages: Vec<u64> = weights.chunks_exact(2).map(|p| p[0] + p[1]).collect();
        let mut merged = Vec::with_capacity(n + packages.len());
        let mut merged_weights = Vec::with_capacity(n + packages.len());
        let (mut i, mut j) = (0, 0);
        while i < n || j < packages.len() {
            if j == packages.len() || (i < n && base[i] <= packages[j]) {
                merged.push(Coin::Leaf(i));
                merged_weights.push(base[i]);
                i += 1;
            } else {
                merged.push(Coin::Package);
                merged_weights.push(packages[j]);
                j += 1;
            }
        }
        levels.push(merged);
        weights = merged_weights;
    }

    // The 2n-2 lightest coins of the top level are the solution; a symbol's
    // code length is how many of them cover it. The packages among a level's
    // chosen prefix are its first `m` packages, which are built from exactly
    // the first `2m` entries of the level below — so the choice is a prefix
    // at every level and can be counted top-down without walking any tree.
    let mut take = 2 * n - 2;
    for level in levels.iter().rev() {
        let mut packages = 0;
        for coin in &level[..take.min(level.len())] {
            match *coin {
                Coin::Leaf(k) => lengths[used[k]] += 1,
                Coin::Package => packages += 1,
            }
        }
        take = 2 * packages;
    }
    lengths
}

/// One entry of a package-merge level: a base coin (by its index in the
/// sorted symbol list), or a package of the two entries beneath it.
#[derive(Clone, Copy)]
enum Coin {
    Leaf(usize),
    Package,
}

/// A decoder for one canonical Huffman table. Built once from a table's code
/// lengths, then reused to pull many symbols out of a bit stream.
pub struct HuffmanDecoder {
    /// Lookup from `(code length, code value)` to the symbol index. Canonical
    /// codes are prefix-free, so as we grow a code one bit at a time, at most
    /// one `(length, code)` pair can ever match — the instant it does, that is
    /// our symbol.
    lookup: HashMap<(u8, u16), usize>,
    /// The longest code in this table, so `decode` can give up on a corrupt
    /// stream instead of reading forever.
    max_len: u8,
}

impl HuffmanDecoder {
    /// Build a decoder from each symbol's code length (same convention as
    /// [`codes_from_lengths`]: `lengths[i]` bits for symbol `i`, 0 = unused).
    pub fn from_lengths(lengths: &[u8]) -> HuffmanDecoder {
        let codes = codes_from_lengths(lengths);
        let mut lookup = HashMap::new();
        let mut max_len = 0;
        for (symbol, maybe_code) in codes.iter().copied().enumerate() {
            if let Some(code) = maybe_code {
                let len = lengths[symbol];
                lookup.insert((len, code), symbol);
                max_len = max_len.max(len);
            }
        }
        HuffmanDecoder { lookup, max_len }
    }

    /// Read and decode one symbol from `reader`, MSB-first. Returns the symbol
    /// index, or `None` if the stream ends or no code matches within this
    /// table's longest length (a corrupt stream).
    pub fn decode(&self, reader: &mut BitReader) -> Option<usize> {
        let mut code: u16 = 0;
        let mut len: u8 = 0;
        while len < self.max_len {
            // The bit just read becomes the new *least* significant bit of
            // `code`, which means the *first* bit read ends up most significant
            // once we stop — exactly DEFLATE's MSB-first code packing.
            let bit = reader.read_bit()?;
            code = (code << 1) | bit as u16;
            len += 1;
            if let Some(&symbol) = self.lookup.get(&(len, code)) {
                return Some(symbol);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitio::{BitReader, BitWriter};
    use proptest::prelude::*;

    /// The original package-merge, which carries each coin's symbol list
    /// explicitly. Slow (it copies ever-longer lists) but transparently right;
    /// kept as the oracle the fast version must agree with exactly, tie-breaks
    /// included, since a different but equally valid table would change every
    /// grind's output for the same cover.
    fn reference_code_lengths(frequencies: &[u32], max_len: u8) -> Vec<u8> {
        #[derive(Clone)]
        struct Coin {
            weight: u64,
            symbols: Vec<usize>,
        }
        fn merge(a: &[Coin], b: &[Coin]) -> Vec<Coin> {
            let mut out = Vec::with_capacity(a.len() + b.len());
            let (mut i, mut j) = (0, 0);
            while i < a.len() && j < b.len() {
                if a[i].weight <= b[j].weight {
                    out.push(a[i].clone());
                    i += 1;
                } else {
                    out.push(b[j].clone());
                    j += 1;
                }
            }
            out.extend_from_slice(&a[i..]);
            out.extend_from_slice(&b[j..]);
            out
        }
        let mut lengths = vec![0u8; frequencies.len()];
        let mut used: Vec<usize> = (0..frequencies.len())
            .filter(|&i| frequencies[i] > 0)
            .collect();
        match used.len() {
            0 => return lengths,
            1 => {
                lengths[used[0]] = 1;
                return lengths;
            }
            _ => {}
        }
        used.sort_by_key(|&s| (frequencies[s], s));
        let n = used.len();
        let base: Vec<Coin> = (0..n)
            .map(|k| Coin {
                weight: frequencies[used[k]] as u64,
                symbols: vec![k],
            })
            .collect();
        let mut current = base.clone();
        for _ in 1..max_len {
            let mut packages = Vec::new();
            let mut i = 0;
            while i + 1 < current.len() {
                let mut symbols = current[i].symbols.clone();
                symbols.extend_from_slice(&current[i + 1].symbols);
                packages.push(Coin {
                    weight: current[i].weight + current[i + 1].weight,
                    symbols,
                });
                i += 2;
            }
            current = merge(&base, &packages);
        }
        for coin in current.iter().take(2 * n - 2) {
            for &k in &coin.symbols {
                lengths[used[k]] += 1;
            }
        }
        lengths
    }

    proptest! {
        /// The fast package-merge returns exactly the reference's lengths, on
        /// flat, sparse, and wildly skewed tables, at DEFLATE's two caps.
        #[test]
        fn fast_package_merge_matches_the_reference(
            (freqs, max_len) in prop_oneof![Just(7u8), Just(15u8)].prop_flat_map(|max_len| {
                // At most 2^max_len symbols, so every table is a legal input.
                let most = if max_len == 7 { 128 } else { 300 };
                let freq = prop_oneof![
                    3 => Just(0u32),
                    3 => 1u32..20,
                    2 => 1u32..100_000,
                    1 => (0u32..31).prop_map(|e| 1u32 << e),
                ];
                (prop::collection::vec(freq, 0..=most), Just(max_len))
            }),
        ) {
            prop_assert_eq!(
                code_lengths_from_frequencies(&freqs, max_len),
                reference_code_lengths(&freqs, max_len)
            );
        }
    }

    #[test]
    fn rfc_1951_worked_example() {
        // The example from RFC 1951 §3.2.2 itself: symbols A..H with these
        // lengths produce exactly these codes.
        let lengths = [3, 3, 3, 3, 3, 2, 4, 4];
        let codes = codes_from_lengths(&lengths);
        assert_eq!(
            codes,
            vec![
                Some(0b010),  // A
                Some(0b011),  // B
                Some(0b100),  // C
                Some(0b101),  // D
                Some(0b110),  // E
                Some(0b00),   // F
                Some(0b1110), // G
                Some(0b1111), // H
            ]
        );
    }

    #[test]
    fn two_one_bit_codes() {
        // Two symbols, one bit each: the codes are 0 and 1.
        assert_eq!(codes_from_lengths(&[1, 1]), vec![Some(0), Some(1)]);
    }

    #[test]
    fn unused_symbols_get_none() {
        // A length of 0 means "no code for this symbol".
        assert_eq!(codes_from_lengths(&[0, 1, 1]), vec![None, Some(0), Some(1)]);
    }

    #[test]
    fn all_unused_is_all_none() {
        assert_eq!(codes_from_lengths(&[0, 0, 0]), vec![None, None, None]);
    }

    #[test]
    fn empty_input_is_empty() {
        let empty: Vec<Option<u16>> = vec![];
        assert_eq!(codes_from_lengths(&[]), empty);
    }

    #[test]
    fn deflate_fixed_litlen_landmarks() {
        // The fixed literal/length table (RFC 1951 §3.2.6): 8-bit codes for
        // symbols 0-143, 9-bit for 144-255, 7-bit for 256-279, 8-bit for
        // 280-287. The RFC lists the boundary code values explicitly.
        let mut lengths = vec![8u8; 144];
        lengths.extend(vec![9u8; 112]);
        lengths.extend(vec![7u8; 24]);
        lengths.extend(vec![8u8; 8]);

        let codes = codes_from_lengths(&lengths);
        assert_eq!(codes[0], Some(0x30)); // 00110000
        assert_eq!(codes[143], Some(0xBF)); // 10111111
        assert_eq!(codes[144], Some(0x190)); // 110010000
        assert_eq!(codes[255], Some(0x1FF)); // 111111111
        assert_eq!(codes[256], Some(0x000)); // 0000000
        assert_eq!(codes[279], Some(0x017)); // 0010111
        assert_eq!(codes[280], Some(0xC0)); // 11000000
        assert_eq!(codes[287], Some(0xC7)); // 11000111
    }

    #[test]
    fn decodes_one_bit_symbols() {
        // Two symbols, one bit each: code 0 -> symbol 0, code 1 -> symbol 1.
        let decoder = HuffmanDecoder::from_lengths(&[1, 1]);
        // 0x02 = bits (LSB-first, the stream order) 0, 1, 0, 0, ...
        let mut reader = BitReader::new(vec![0x02]);
        assert_eq!(decoder.decode(&mut reader), Some(0)); // reads bit 0
        assert_eq!(decoder.decode(&mut reader), Some(1)); // reads bit 1
        assert_eq!(decoder.decode(&mut reader), Some(0)); // reads bit 0
    }

    #[test]
    fn decodes_rfc_example_symbol() {
        // The RFC 1951 §3.2.2 table again; symbol A (index 0) has the 3-bit
        // code 010 (MSB-first). To feed read_bit the bits 0,1,0 in that order,
        // the byte's low bits must be 0,1,0 -> 0b010 = 0x02.
        let lengths = [3, 3, 3, 3, 3, 2, 4, 4];
        let decoder = HuffmanDecoder::from_lengths(&lengths);
        let mut reader = BitReader::new(vec![0x02]);
        assert_eq!(decoder.decode(&mut reader), Some(0)); // A
    }

    #[test]
    fn returns_none_at_end_of_stream() {
        let decoder = HuffmanDecoder::from_lengths(&[1, 1]);
        let mut reader = BitReader::new(vec![]); // no bits at all
        assert_eq!(decoder.decode(&mut reader), None);
    }

    #[test]
    fn returns_none_on_unmatched_code() {
        // [2,2] assigns only codes 00 and 01; 10 and 11 are unused (an
        // "incomplete" table). Bits 1,1 form code 11, which matches nothing.
        let decoder = HuffmanDecoder::from_lengths(&[2, 2]);
        let mut reader = BitReader::new(vec![0x03]); // low bits 1,1,0,0,...
        assert_eq!(decoder.decode(&mut reader), None);
    }

    #[test]
    fn a_failed_decode_stops_at_the_tables_longest_code() {
        // How far a failed decode reads is part of its contract: this runs on
        // untrusted input, and over-reading past the table's longest code would
        // silently eat a bit that belongs to whatever follows. [1] codes only
        // symbol 0 as "0", so max_len is 1 and the bit 1 matches nothing — the
        // search must give up after exactly that one bit.
        let decoder = HuffmanDecoder::from_lengths(&[1]);
        let mut reader = BitReader::new(vec![0x03]); // low bits 1,1,0,0,...
        assert_eq!(decoder.decode(&mut reader), None);
        assert_eq!(
            reader.read_bit(),
            Some(1),
            "decode consumed more than max_len bits before giving up"
        );
    }

    #[test]
    fn complete_codes_are_recognized() {
        assert!(is_complete(&[1, 1])); // 0, 1 — fills a 1-bit space
        assert!(is_complete(&[1, 2, 2])); // 0, 10, 11
        assert!(is_complete(&[3, 3, 3, 3, 3, 2, 4, 4])); // the RFC §3.2.2 example
        assert!(is_complete(&crate::tables::fixed_litlen_lengths()));
    }

    #[test]
    fn incomplete_codes_are_rejected() {
        assert!(!is_complete(&[1])); // a lone 1-bit code leaves "1" unused
        assert!(!is_complete(&[2, 2])); // "10" and "11" unused
        assert!(!is_complete(&[])); // no codes
        assert!(!is_complete(&[0, 0])); // no codes
    }

    #[test]
    fn oversubscribed_codes_are_rejected() {
        assert!(!is_complete(&[1, 1, 1])); // three 1-bit codes is impossible
    }

    #[test]
    fn uniform_frequencies_give_a_balanced_code() {
        // Four equally likely symbols -> four 2-bit codes.
        assert_eq!(
            code_lengths_from_frequencies(&[1, 1, 1, 1], 15),
            vec![2, 2, 2, 2]
        );
    }

    #[test]
    fn single_used_symbol_gets_one_bit() {
        assert_eq!(code_lengths_from_frequencies(&[0, 7, 0], 15), vec![0, 1, 0]);
    }

    #[test]
    fn optimal_small_example() {
        // Weights 1,1,2: the heaviest symbol earns the 1-bit code.
        let lengths = code_lengths_from_frequencies(&[1, 1, 2], 15);
        assert_eq!(lengths, vec![2, 2, 1]);
        assert!(is_complete(&lengths));
    }

    #[test]
    fn respects_the_length_limit_on_skewed_input() {
        // Fibonacci weights force very long unlimited codes; cap them at 4 bits.
        let freqs = [1u32, 1, 2, 3, 5, 8, 13, 21, 34, 55];
        let lengths = code_lengths_from_frequencies(&freqs, 4);
        assert!(
            lengths.iter().all(|&l| l <= 4),
            "a code exceeded the 4-bit cap"
        );
        assert!(is_complete(&lengths));
    }

    /// Total bits to encode a stream with these symbol frequencies under these
    /// code lengths. This is the quantity package-merge exists to MINIMIZE.
    fn encoded_bits(freqs: &[u32], lengths: &[u8]) -> u64 {
        freqs
            .iter()
            .zip(lengths)
            .map(|(&f, &l)| f as u64 * l as u64)
            .sum()
    }

    /// The true minimum cost of any complete prefix code over `freqs`, by brute
    /// force: try every length assignment down to depth `n - 1` (no optimal
    /// Huffman tree is deeper than that) and keep the cheapest one satisfying
    /// the Kraft equality. Exponential, so tiny alphabets only — but it shares
    /// no logic with `code_lengths_from_frequencies`, which is exactly what
    /// makes it an oracle rather than a restatement.
    fn brute_force_min_bits(freqs: &[u32]) -> u64 {
        fn search(used: &[u32], depth: u8, i: usize, lengths: &mut [u8], best: &mut u64) {
            if i == used.len() {
                let kraft: u64 = lengths.iter().map(|&l| 1u64 << (depth - l)).sum();
                if kraft == 1u64 << depth {
                    let cost = used
                        .iter()
                        .zip(lengths.iter())
                        .map(|(&f, &l)| f as u64 * l as u64)
                        .sum();
                    *best = (*best).min(cost);
                }
                return;
            }
            for l in 1..=depth {
                lengths[i] = l;
                search(used, depth, i + 1, lengths, best);
            }
        }

        let used: Vec<u32> = freqs.iter().copied().filter(|&f| f > 0).collect();
        let depth = used.len().saturating_sub(1).max(1) as u8;
        let mut lengths = vec![0u8; used.len()];
        let mut best = u64::MAX;
        search(&used, depth, 0, &mut lengths, &mut best);
        best
    }

    #[test]
    fn generated_lengths_are_optimal_not_merely_legal() {
        // The proptest below proves the table is a LEGAL prefix code. That is a
        // strictly weaker claim than the one package-merge makes: it is supposed
        // to be the CHEAPEST legal code. A broken merge still yields a complete,
        // 15-bit-capped table that round-trips perfectly — it just spends more
        // bits, which no validity or roundtrip check can see. Only comparing
        // against an independent optimum catches that.
        let cases: [&[u32]; 8] = [
            &[1, 1],
            &[1, 2, 3],
            &[5, 1, 1, 1],
            &[3, 3, 3, 3],
            &[1, 1, 2, 3, 5],
            &[100, 1, 1, 1, 1],
            &[1, 2, 4, 8, 16],
            &[0, 5, 0, 3, 2, 7],
        ];
        for freqs in cases {
            let lengths = code_lengths_from_frequencies(freqs, 15);
            assert_eq!(
                encoded_bits(freqs, &lengths),
                brute_force_min_bits(freqs),
                "suboptimal code for {freqs:?}: got lengths {lengths:?}"
            );
        }
    }

    proptest! {
        // Optimality again, over random small alphabets. Kept small because the
        // oracle is exponential; the 15-bit cap never binds at this size, so the
        // length-limited answer and the plain-Huffman optimum coincide.
        #[test]
        fn generated_lengths_are_optimal_for_small_alphabets(
            freqs in prop::collection::vec(1u32..50, 2..7)
        ) {
            let lengths = code_lengths_from_frequencies(&freqs, 15);
            prop_assert_eq!(encoded_bits(&freqs, &lengths), brute_force_min_bits(&freqs));
        }

        // For any frequencies, the generated table is a legal DEFLATE Huffman
        // code: capped at 15 bits, complete, used<->nonzero, and every symbol's
        // canonical code round-trips through write_code -> decode.
        #[test]
        fn generated_lengths_are_a_valid_limited_code(
            mut freqs in prop::collection::vec(0u32..100, 2..64)
        ) {
            freqs[0] = freqs[0].max(1); // ensure at least two used symbols
            freqs[1] = freqs[1].max(1);

            let lengths = code_lengths_from_frequencies(&freqs, 15);
            prop_assert!(lengths.iter().all(|&l| l <= 15));
            for (i, &f) in freqs.iter().enumerate() {
                prop_assert_eq!(lengths[i] == 0, f == 0);
            }
            prop_assert!(is_complete(&lengths));

            let decoder = HuffmanDecoder::from_lengths(&lengths);
            for (sym, code) in codes_from_lengths(&lengths).iter().enumerate() {
                if let Some(code) = code {
                    let mut writer = BitWriter::new();
                    writer.write_code(*code, lengths[sym]);
                    let mut reader = BitReader::new(writer.finish());
                    prop_assert_eq!(decoder.decode(&mut reader), Some(sym));
                }
            }
        }
    }
}
