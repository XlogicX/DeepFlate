//! Bit-level reading and writing for DEFLATE streams.
//!
//! DEFLATE (RFC 1951 §3.1.1) packs bits into bytes **starting at the least
//! significant bit**: the first bit of the stream is bit 0 (the 1s place) of
//! byte 0, the next is bit 1 (the 2s place), and so on up to bit 7, then we
//! move to the next byte. `BitReader` walks a byte slice in exactly that order.

/// Reads a DEFLATE bit stream one bit at a time, LSB-first within each byte.
pub struct BitReader {
    /// The compressed bytes we are reading from.
    data: Vec<u8>,
    /// How many bits we have already consumed from the front of `data`.
    bit_pos: usize,
}

impl BitReader {
    /// Create a reader positioned at the very first bit of `data`.
    pub fn new(data: Vec<u8>) -> BitReader {
        BitReader { data, bit_pos: 0 }
    }

    /// Read and consume the next single bit.
    ///
    /// Returns `Some(0)` or `Some(1)` while bits remain, or `None` once the
    /// whole stream has been consumed.
    pub fn read_bit(&mut self) -> Option<u8> {
        let byte_index = self.bit_pos / 8;
        if byte_index >= self.data.len() {
            return None;
        }
        let bit_offset = self.bit_pos % 8;
        let bit = (self.data[byte_index] >> bit_offset) & 1;
        self.bit_pos += 1;
        Some(bit)
    }

    /// Read and consume `n` bits, LSB-first: the first bit read becomes bit 0
    /// of the result. This is how DEFLATE packs its integer fields (block type,
    /// LEN, HLIT, …) and the "extra bits" carried by length/distance codes.
    /// Returns `None` if fewer than `n` bits remain. `n` must be at most 32.
    pub fn read_bits(&mut self, n: u8) -> Option<u32> {
        let mut value = 0u32;
        for i in 0..n {
            let bit = self.read_bit()? as u32;
            value |= bit << i;
        }
        Some(value)
    }

    /// How many whole bytes have been consumed so far — the bit position rounded up
    /// to the next byte boundary. After a complete DEFLATE stream this is where a
    /// byte-aligned trailer (a zlib Adler-32) or the next back-to-back stream begins,
    /// which is how [`crate::inflate::inflate_measured`] walks a run of concatenated
    /// streams (e.g. the objects in a git packfile) that carry no length field.
    pub fn bytes_consumed(&self) -> usize {
        self.bit_pos.div_ceil(8)
    }

    /// Advance to the next byte boundary, discarding any leftover bits in the
    /// current byte. DEFLATE uses this before a stored block's byte-aligned
    /// LEN/NLEN header (RFC 1951 §3.2.4). A no-op if already aligned.
    pub fn align_to_byte(&mut self) {
        let leftover = self.bit_pos % 8;
        if leftover != 0 {
            self.bit_pos += 8 - leftover;
        }
    }
}

/// Writes a DEFLATE bit stream — the mirror of [`BitReader`]. Bits are packed
/// LSB-first within each byte, and Huffman codes are written most-significant
/// bit first, so a `BitReader` recovers exactly what was written.
#[derive(Default)]
pub struct BitWriter {
    /// Completed bytes.
    bytes: Vec<u8>,
    /// The byte currently being filled, low bits first.
    current: u8,
    /// How many bits of `current` are filled (0..8).
    nbits: u8,
}

impl BitWriter {
    /// Create an empty writer.
    pub fn new() -> BitWriter {
        BitWriter::default()
    }

    /// Append one bit (LSB-first packing), flushing a full byte when it fills.
    fn write_bit(&mut self, bit: u8) {
        self.current |= (bit & 1) << self.nbits;
        self.nbits += 1;
        if self.nbits == 8 {
            self.bytes.push(self.current);
            self.current = 0;
            self.nbits = 0;
        }
    }

    /// Write the low `n` bits of `value`, LSB-first — the mirror of
    /// [`BitReader::read_bits`]. For DEFLATE's integer fields and extra bits.
    pub fn write_bits(&mut self, value: u32, n: u8) {
        for i in 0..n {
            self.write_bit(((value >> i) & 1) as u8);
        }
    }

    /// Write a Huffman code of `len` bits, most-significant bit first — the
    /// mirror of how decoding accumulates a code, so it reads back identically.
    pub fn write_code(&mut self, code: u16, len: u8) {
        for i in (0..len).rev() {
            self.write_bit(((code >> i) & 1) as u8);
        }
    }

    /// Pad out to the next byte boundary with zero bits (used before a stored
    /// block's byte-aligned header). A no-op if already aligned.
    pub fn align_to_byte(&mut self) {
        if self.nbits > 0 {
            self.bytes.push(self.current);
            self.current = 0;
            self.nbits = 0;
        }
    }

    /// Consume the writer, flush any partial final byte (zero-padded), and
    /// return the completed bytes.
    pub fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.bytes.push(self.current);
        }
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bits_lsb_first() {
        // 0b1010_0011 = 0xA3. LSB-first, the bits come out low-to-high:
        // 1, 1, 0, 0, 0, 1, 0, 1.
        let mut reader = BitReader::new(vec![0xA3]);
        let expected = [1, 1, 0, 0, 0, 1, 0, 1];
        for want in expected {
            assert_eq!(reader.read_bit(), Some(want));
        }
        // Ninth read is past the end.
        assert_eq!(reader.read_bit(), None);
    }

    #[test]
    fn crosses_a_byte_boundary() {
        // byte 0 = 0x01 -> bits 1,0,0,0,0,0,0,0
        // byte 1 = 0x80 -> bits 0,0,0,0,0,0,0,1
        let mut reader = BitReader::new(vec![0x01, 0x80]);
        let expected = [
            1, 0, 0, 0, 0, 0, 0, 0, /* byte 1: */ 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        for want in expected {
            assert_eq!(reader.read_bit(), Some(want));
        }
        assert_eq!(reader.read_bit(), None);
    }

    #[test]
    fn reads_multi_bit_fields_lsb_first() {
        // 0xA3 = bits (LSB-first) 1, 1, 0, 0, 0, 1, 0, 1.
        let mut reader = BitReader::new(vec![0xA3]);
        // First 3 bits 1,1,0 -> integer 0b011 = 3 (bit0=1, bit1=1, bit2=0).
        assert_eq!(reader.read_bits(3), Some(0b011));
        // Next 5 bits 0,0,1,0,1 -> 0b10100 = 20.
        assert_eq!(reader.read_bits(5), Some(0b10100));
        assert_eq!(reader.read_bits(1), None); // exhausted
    }

    #[test]
    fn aligns_to_next_byte_boundary() {
        let mut reader = BitReader::new(vec![0xFF, 0xAB]);
        reader.read_bits(3); // consume 3 bits of byte 0
        reader.align_to_byte(); // skip the remaining 5 bits of byte 0
        // Now at byte 1 (0xAB): its low bit is 1.
        assert_eq!(reader.read_bit(), Some(1));
    }

    #[test]
    fn align_is_a_noop_when_already_aligned() {
        let mut reader = BitReader::new(vec![0x0F, 0xAB]);
        reader.read_bits(8); // consume exactly one byte -> already aligned
        reader.align_to_byte(); // should do nothing
        assert_eq!(reader.read_bit(), Some(1)); // byte 1 (0xAB) low bit
    }

    #[test]
    fn write_bits_then_read_bits_roundtrips() {
        let mut writer = BitWriter::new();
        writer.write_bits(0b011, 3);
        writer.write_bits(0b10100, 5);
        let bytes = writer.finish();
        assert_eq!(bytes, vec![0xA3]); // the exact byte the read_bits test consumes

        let mut reader = BitReader::new(bytes);
        assert_eq!(reader.read_bits(3), Some(0b011));
        assert_eq!(reader.read_bits(5), Some(0b10100));
    }

    #[test]
    fn write_code_is_msb_first() {
        // Canonical code 0b010 (value 2, length 3) is written high-bit-first as
        // bits 0, 1, 0. Packed LSB-first into a byte that is 0b010 = 0x02.
        let mut writer = BitWriter::new();
        writer.write_code(0b010, 3);
        assert_eq!(writer.finish(), vec![0x02]);
    }

    #[test]
    fn written_code_decodes_back_to_its_symbol() {
        use crate::huffman::HuffmanDecoder;
        // RFC 1951 §3.2.2 table: symbol A (index 0) has code 010, length 3.
        // Writing then decoding must recover it — proving both sides agree on
        // the LSB-first-stream / MSB-first-code convention.
        let decoder = HuffmanDecoder::from_lengths(&[3, 3, 3, 3, 3, 2, 4, 4]);
        let mut writer = BitWriter::new();
        writer.write_code(0b010, 3);
        let mut reader = BitReader::new(writer.finish());
        assert_eq!(decoder.decode(&mut reader), Some(0));
    }

    #[test]
    fn writer_align_pads_the_current_byte() {
        let mut writer = BitWriter::new();
        writer.write_bits(0b101, 3);
        writer.align_to_byte(); // flush 3 bits + 5 zero pad -> one byte
        writer.write_bits(0xFF, 8);
        assert_eq!(writer.finish(), vec![0b0000_0101, 0xFF]);
    }

    #[test]
    fn finish_flushes_a_partial_final_byte() {
        let mut writer = BitWriter::new();
        writer.write_bits(0b1, 1); // one bit -> zero-padded to byte 0x01
        assert_eq!(writer.finish(), vec![0x01]);
    }
}
