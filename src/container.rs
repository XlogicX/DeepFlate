//! Recognising the wrappers people mistake for raw DEFLATE — and peeling them
//! off so a message can be wedged into the DEFLATE core inside.
//!
//! DeepFlate reads raw DEFLATE (RFC 1951). Almost every DEFLATE stream in the
//! wild is wrapped in something first — gzip (RFC 1952) for `.gz` files, zlib
//! (RFC 1950) for `zlib.compress` and most library APIs, or a whole file format
//! like PNG (RFC 2083) whose pixel data is a zlib stream split across `IDAT`
//! chunks — and feeding one of those to the decoder makes it parse the wrapper's
//! bytes as if they were block data. It then fails somewhere further in,
//! reporting whatever nonsense that produced rather than the real problem.
//!
//! Two jobs live here:
//!
//! * [`sniff`] is a *diagnostic*: on an error path, ask whether the input merely
//!   had the wrong clothes on. The zlib check in particular is a heuristic that a
//!   raw stream could satisfy by coincidence — harmless as a hint on an
//!   already-broken input, a bug as a gate on a working one.
//! * [`unwrap`] / [`rewrap`] are the *container layer*: split a wrapped stream
//!   into its framing and the raw DEFLATE core, wedge the core, then re-seal.
//!   This is safe to run on a working stream because it *confirms* a candidate
//!   zlib by inflating the core it exposes rather than trusting the heuristic.
//!
//! Why the framing survives a wedge: for gzip and zlib every checksum (gzip
//! CRC-32 + ISIZE, zlib Adler-32) is computed over the *decompressed* bytes, and
//! a wedge preserves those exactly (Invariant 1), so the header and trailer stay
//! valid verbatim. PNG is the exception that proves the rule: its `IDAT` chunks
//! each carry a CRC-32 over the *compressed* bytes, which a wedge changes, so
//! those must be recomputed on the way out — but the zlib Adler-32 buried inside
//! the pixel stream still covers the decompressed image and rides along untouched.

use crate::error::DeflateError;
use crate::inflate::{inflate, inflate_measured};

/// The PNG signature (RFC 2083 §12.11): the 8 bytes that open every PNG file.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// The largest `IDAT` payload we emit when re-chunking a wedged PNG. Any split is
/// spec-valid (a decoder concatenates them before inflating); a modest cap keeps
/// individual chunks small and their 4-byte length field far from overflow.
const IDAT_CHUNK_MAX: usize = 1 << 16;

/// ZIP local file header signature (`PK\x03\x04`) — opens every entry and the file.
const ZIP_LOCAL_SIG: [u8; 4] = [b'P', b'K', 3, 4];
/// ZIP central directory header signature (`PK\x01\x02`).
const ZIP_CD_SIG: [u8; 4] = [b'P', b'K', 1, 2];
/// ZIP end-of-central-directory signature (`PK\x05\x06`).
const ZIP_EOCD_SIG: [u8; 4] = [b'P', b'K', 5, 6];
/// ZIP64 end-of-central-directory *locator* signature (`PK\x06\x07`) — its
/// presence means the archive uses 64-bit fields we do not rewrite.
const ZIP_ZIP64_LOCATOR_SIG: [u8; 4] = [b'P', b'K', 6, 7];
/// ZIP data descriptor signature (`PK\x07\x08`), optional before the descriptor.
const ZIP_DD_SIG: [u8; 4] = [b'P', b'K', 7, 8];
/// ZIP compression method 8 = DEFLATE (the only one we can wedge).
const ZIP_METHOD_DEFLATE: u16 = 8;
/// The 32-bit sentinel that says "the real value lives in a ZIP64 extra field".
const ZIP64_SENTINEL: u32 = 0xFFFF_FFFF;
/// How far back from the end the End Of Central Directory record can start: its
/// own 22 bytes plus the largest comment a 16-bit length can describe. Nothing
/// earlier can be the real EOCD — its declared comment length would have to
/// exceed what a `u16` holds to reach the end of the file — so the backwards
/// scan stops there. Named rather than written inline so the arithmetic sits in
/// a constant, where it is stated once and cannot be got wrong per use.
///
/// Widening this span cannot change any answer, only how long the scan runs:
/// `find_eocd` accepts a position only when `pos + 22 + comment_len` reaches the
/// end of the file, and `comment_len` is a `u16`, so every position it can
/// accept is already at or above `len - 65557`. That makes the `+`->`*` mutant
/// here equivalent. It is left in the MISSED list deliberately: the mutant sits
/// on a constant rather than inside a function, so its name is the bare
/// "replace + with *", which `variate.rs` also produces and which is a prefix of
/// all 153 `replace + with * in <fn>` names. There is no way to exclude it
/// without suppressing something real.
const ZIP_EOCD_SEARCH_SPAN: usize = 22 + 0xFFFF;

/// PDF version marker that opens the file (ISO 32000 §7.5.2), e.g. `%PDF-1.7`.
const PDF_SIGNATURE: &[u8] = b"%PDF-";
/// How far back from a `stream` keyword we look for its dictionary keywords —
/// the same window DeflateDefector's reader uses, so we agree on what counts.
const PDF_DICT_WINDOW: usize = 800;

/// Compressed-SWF signature (SWF spec §Header): `CWS` marks a zlib-compressed
/// SWF. `FWS` is uncompressed and `ZWS` is LZMA, neither of which we wedge.
const SWF_CWS_SIGNATURE: &[u8] = b"CWS";
/// The SWF file header before the compressed body: signature (3) + version (1) +
/// FileLength (4, the *uncompressed* total — preserved by a wedge, so verbatim).
const SWF_HEADER_LEN: usize = 8;

/// WOFF 1.0 signature (`wOFF`). The header is 44 bytes, then a table directory of
/// 20-byte big-endian entries, then each table's data (individually zlib-compressed
/// when it shrinks). All multi-byte fields are big-endian.
const WOFF_SIGNATURE: &[u8] = b"wOFF";
/// WOFF header length (SWF-style fixed header before the table directory).
const WOFF_HEADER_LEN: usize = 44;
/// WOFF table directory entry size: tag, offset, compLength, origLength, checksum.
const WOFF_ENTRY_LEN: usize = 20;

// TIFF (6.0) tags and constants. All multi-byte fields follow the file's byte
// order (`II` little-endian / `MM` big-endian).
const TIFF_TAG_COMPRESSION: u16 = 259;
const TIFF_TAG_STRIP_OFFSETS: u16 = 273;
const TIFF_TAG_STRIP_BYTE_COUNTS: u16 = 279;
const TIFF_TAG_TILE_OFFSETS: u16 = 324;
const TIFF_TAG_TILE_BYTE_COUNTS: u16 = 325;
/// TIFF compression values that mean DEFLATE (a zlib stream per strip/tile):
/// 8 = Adobe Deflate, 32946 = the older Deflate.
const TIFF_DEFLATE: [u16; 2] = [8, 32946];

/// git packfile magic (`PACK`), followed by a 4-byte version and 4-byte object
/// count, then the objects, then the trailer.
const GIT_PACK_SIG: &[u8] = b"PACK";
/// git packfile trailer: a SHA-1 over the whole preceding file (SHA-1 repositories,
/// the near-universal default; SHA-256 packs use a 32-byte trailer and are declined).
const GIT_PACK_TRAILER: usize = 20;

/// A container that *wraps* a DEFLATE stream rather than being one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    /// gzip (RFC 1952) — `.gz` files, the `gzip` command.
    Gzip,
    /// zlib (RFC 1950) — `zlib.compress`, and most language bindings' default.
    Zlib,
    /// PNG (RFC 2083) — pixel data as a zlib stream across `IDAT` chunks.
    Png,
    /// ZIP (PKWARE APPNOTE) — each entry a raw DEFLATE stream; also `.docx`,
    /// `.jar`, `.apk`, `.epub`, and the rest of the `PK\x03\x04` family.
    Zip,
    /// PDF (ISO 32000) — `/FlateDecode` object streams, a zlib stream each.
    Pdf,
    /// Compressed SWF (`CWS`) — an 8-byte header then a zlib stream of the body.
    Swf,
    /// WOFF 1.0 web font — a table directory of individually zlib-compressed tables.
    Woff,
    /// TIFF (Adobe Deflate) — image strips/tiles, each an individual zlib stream.
    Tiff,
    /// Minecraft Anvil region (`.mca`/`.mcr`) — 4 KiB-sector chunks, each a zlib
    /// (or gzip) stream, indexed by a location table.
    Mca,
    /// git packfile (`.pack`) — concatenated zlib objects under a `PACK` header,
    /// closed by a SHA-1 checksum over the whole file.
    GitPack,
}

impl Container {
    /// What the user should do about it, phrased for an error message.
    pub fn advice(self) -> &'static str {
        match self {
            Container::Gzip => {
                "this looks like a gzip file (.gz), which wraps a DEFLATE stream \
                 rather than being one; unwrap it first, e.g. \
                 `gzip -dc in.gz | python3 -c \"import zlib,sys; \
                 c=zlib.compressobj(9,zlib.DEFLATED,-15); \
                 sys.stdout.buffer.write(c.compress(sys.stdin.buffer.read())+c.flush())\" > in.raw`"
            }
            Container::Zlib => {
                "this looks like a zlib stream (what `zlib.compress` produces), \
                 which wraps a DEFLATE stream in a 2-byte header and a checksum; \
                 re-compress it raw with `zlib.compressobj(9, zlib.DEFLATED, -15)`"
            }
            Container::Png => {
                "this looks like a PNG image, which wraps its pixel data as a zlib \
                 stream split across IDAT chunks; `wedge` reads a PNG directly — \
                 only `variants` needs a bare DEFLATE stream"
            }
            Container::Zip => {
                "this looks like a ZIP archive (or a .docx/.jar/.apk/… built on \
                 ZIP), which wraps each file as its own raw DEFLATE stream; \
                 `wedge` reads a ZIP directly — only `variants` needs a bare \
                 DEFLATE stream"
            }
            Container::Pdf => {
                "this looks like a PDF, which wraps object data in `/FlateDecode` \
                 zlib streams; `wedge` reads a PDF directly — only `variants` \
                 needs a bare DEFLATE stream"
            }
            Container::Swf => {
                "this looks like a compressed SWF (CWS), whose body is a zlib \
                 stream after an 8-byte header; `wedge` reads it directly — only \
                 `variants` needs a bare DEFLATE stream"
            }
            Container::Woff => {
                "this looks like a WOFF font, whose tables are individually zlib- \
                 compressed; `wedge` reads it directly — only `variants` needs a \
                 bare DEFLATE stream"
            }
            Container::Tiff => {
                "this looks like a Deflate-compressed TIFF, whose image strips are \
                 individually zlib-compressed; `wedge` reads it directly — only \
                 `variants` needs a bare DEFLATE stream"
            }
            Container::Mca => {
                "this looks like a Minecraft Anvil region file (.mca/.mcr), whose \
                 chunks are individually zlib-compressed in 4 KiB sectors; `wedge` \
                 reads it directly — only `variants` needs a bare DEFLATE stream"
            }
            Container::GitPack => {
                "this looks like a git packfile (.pack), a run of zlib-compressed \
                 objects under a PACK header; `wedge` reads it directly — only \
                 `variants` needs a bare DEFLATE stream. Note: re-run `git \
                 index-pack` afterwards so the sibling .idx matches"
            }
        }
    }
}

/// Identify a wrapped stream, or `None` if `bytes` is not obviously one.
///
/// Only meaningful once decoding has already failed — see the module note.
pub fn sniff(bytes: &[u8]) -> Option<Container> {
    let (first, second) = (*bytes.first()?, *bytes.get(1)?);

    // gzip is unambiguous: a two-byte magic number.
    if first == 0x1f && second == 0x8b {
        return Some(Container::Gzip);
    }

    // PNG is unambiguous too: an 8-byte signature.
    if bytes.len() >= 8 && bytes[..8] == PNG_SIGNATURE {
        return Some(Container::Png);
    }

    // ZIP opens with a local file header signature.
    if bytes.get(0..4) == Some(&ZIP_LOCAL_SIG) {
        return Some(Container::Zip);
    }

    // PDF opens with a version marker.
    if bytes.starts_with(PDF_SIGNATURE) {
        return Some(Container::Pdf);
    }

    // git packfile: the `PACK` magic and a supported version word.
    if bytes.get(0..4) == Some(GIT_PACK_SIG) && matches!(read_u32_be(bytes, 4), Some(2 | 3)) {
        return Some(Container::GitPack);
    }

    // Compressed SWF opens with `CWS`.
    if bytes.starts_with(SWF_CWS_SIGNATURE) {
        return Some(Container::Swf);
    }

    // WOFF fonts open with `wOFF`.
    if bytes.starts_with(WOFF_SIGNATURE) {
        return Some(Container::Woff);
    }

    // TIFF opens with a byte-order mark and the magic 42.
    if bytes.get(0..4) == Some(b"II\x2a\x00") || bytes.get(0..4) == Some(b"MM\x00\x2a") {
        return Some(Container::Tiff);
    }

    // Anvil region files have no magic, but the structure is distinctive: a run of
    // 4 KiB sectors whose location table indexes non-overlapping zlib chunks. The
    // detector confirms an actual zlib carrier, so this does not fire on stray data.
    if matches!(mca_detect(bytes), Ok(Some(_))) {
        return Some(Container::Mca);
    }

    // zlib has no magic. Its first byte's low nibble is the compression method
    // (8 = deflate) and the first two bytes together are a multiple of 31
    // (RFC 1950 §2.2). Both can happen by chance in raw DEFLATE, hence
    // diagnostic-only.
    let header = u16::from(first) << 8 | u16::from(second);
    if first & 0x0f == 8 && header % 31 == 0 {
        return Some(Container::Zlib);
    }

    None
}

/// The framing around a DEFLATE core, kept so a wedged core can be re-sealed into
/// the same container (see the module note on why this is faithful). A bare
/// RFC 1951 stream has no framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framing {
    kind: Kind,
}

/// How to reconstruct a container from a (possibly wedged) core. Most wrappers
/// are *linear* — a header and trailer that bracket one contiguous core — but PNG
/// fragments the core across `IDAT` chunks, so it carries its own recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    /// A bare DEFLATE stream: the whole input is the core.
    Bare,
    /// gzip/zlib: `header ++ core ++ trailer`, both bracket bytes verbatim.
    Linear {
        container: Container,
        header: Vec<u8>,
        trailer: Vec<u8>,
    },
    /// PNG: the core is a zlib stream (`zlib_header ++ core ++ zlib_trailer`)
    /// re-chunked into `IDAT`s and dropped between the file's `prefix` (signature
    /// through the last chunk before the `IDAT` run) and `suffix` (everything
    /// after it). The `IDAT` CRC-32s are recomputed on rewrap; the zlib bracket
    /// covers the unchanged pixels and stays verbatim.
    Png {
        prefix: Vec<u8>,
        suffix: Vec<u8>,
        zlib_header: Vec<u8>,
        zlib_trailer: Vec<u8>,
    },
    /// ZIP: the carrier entry's raw DEFLATE data sits between `prefix` (the file
    /// up to that data) and `suffix` (its data descriptor, later entries, the
    /// central directory, and the EOCD). Growing the carrier shifts everything
    /// after it, so rewrap patches the sizes and offsets that record compressed
    /// bytes — all held here as positions into the two pieces. Every checksum is
    /// over the *uncompressed* entry, so no CRC is recomputed. See [`unwrap_zip`].
    Zip {
        prefix: Vec<u8>,
        suffix: Vec<u8>,
        /// Carrier's original compressed length, to size the growth delta.
        old_comp_len: usize,
        /// Carrier local-header `compressed size` field, in `prefix` — `None` for
        /// a streamed entry, whose local header keeps the spec-mandated 0 and
        /// whose real size lives only in the data descriptor.
        lh_compsize_pos: Option<usize>,
        /// Carrier data-descriptor `compressed size` field, in `suffix`, when the
        /// entry was written streamed (general-purpose flag bit 3).
        dd_compsize_pos: Option<usize>,
        /// Carrier central-directory `compressed size` field, in `suffix`.
        cd_compsize_pos: usize,
        /// Central-directory `local header offset` fields of entries that follow
        /// the carrier, in `suffix` — each shifts by the growth delta.
        cd_offset_positions: Vec<usize>,
        /// EOCD `central directory offset` field, in `suffix`.
        eocd_cd_offset_pos: usize,
    },
    /// PDF: the carrier is one `/FlateDecode` object stream — a zlib stream like
    /// PNG's, so the DEFLATE core is peeled and re-sealed the same way. Growing it
    /// slides every byte after it, so rewrap patches the `/Length` (variable-width
    /// ASCII, hence the split around it), each classic cross-reference-table entry
    /// for an object past the carrier (fixed 10-digit, width-safe), and the
    /// `startxref` offset. See [`unwrap_pdf`].
    Pdf {
        /// File up to the `/Length` value digits.
        head: Vec<u8>,
        /// Between the `/Length` digits and the stream data (`>> stream\n`).
        mid: Vec<u8>,
        /// After the stream data (`endstream`, later objects, xref, trailer).
        tail: Vec<u8>,
        /// Carrier zlib header (2 bytes) — the pixels/Adler survive, so verbatim.
        zlib_header: Vec<u8>,
        /// Carrier zlib Adler-32 trailer (4 bytes) — verbatim.
        zlib_trailer: Vec<u8>,
        /// Original stream length (the whole zlib stream), to size the delta.
        old_comp_len: usize,
        /// Width of the original `/Length` digits, to size the ASCII-width delta.
        old_length_width: usize,
        /// Positions in `tail` of the 10-digit xref offset fields for objects that
        /// follow the carrier — each slides by the total delta.
        xref_shift_positions: Vec<usize>,
        /// The `startxref` offset in `tail`: its position and original width, if it
        /// points past the carrier (the normal end-of-file placement).
        startxref: Option<(usize, usize)>,
    },
    /// WOFF: the carrier is one table's zlib stream (peeled like PNG). Growing it
    /// shifts every later block, so rewrap patches — all in the big-endian header +
    /// directory that sit in `prefix` — the carrier's `compLength`, the file
    /// `length`, and the offsets of blocks (tables, metadata, private) that follow
    /// the carrier. The re-emitted block is zero-padded to 4 bytes. Table checksums
    /// are over the *uncompressed* table, which a wedge preserves. See [`unwrap_woff`].
    Woff {
        prefix: Vec<u8>,
        suffix: Vec<u8>,
        /// Carrier zlib header (2 bytes) and Adler-32 trailer (4 bytes) — verbatim.
        zlib_header: Vec<u8>,
        zlib_trailer: Vec<u8>,
        /// The carrier's 4-byte-padded original length — offsets past it move by the
        /// change in this, since WOFF offsets step over padded blocks.
        old_padded_len: usize,
        /// Carrier directory `compLength` field, in `prefix`.
        complength_pos: usize,
        /// WOFF header `length` field (offset 8), in `prefix`.
        length_pos: usize,
        /// Big-endian offset fields in `prefix` (later tables' offsets, and the
        /// metadata/private offsets) that point past the carrier — each += delta.
        shift_positions: Vec<usize>,
    },
    /// TIFF: the carrier is one image strip's zlib stream (peeled like PNG). The
    /// IFD may sit before or after the image data, so patch positions are kept as
    /// *original* absolute offsets and remapped on rewrap. Growing the strip slides
    /// every byte after it: rewrap shifts each offset field whose value points past
    /// the carrier (the header IFD pointer, out-of-line IFD values, later strip
    /// offsets) and rewrites the carrier's byte count. Strip byte-counts/offsets can
    /// be SHORT or LONG, hence the per-field width. See [`unwrap_tiff`].
    Tiff {
        is_le: bool,
        prefix: Vec<u8>,
        suffix: Vec<u8>,
        zlib_header: Vec<u8>,
        zlib_trailer: Vec<u8>,
        /// Carrier strip byte count (the whole zlib stream), to size the delta.
        old_comp_len: usize,
        /// Carrier strip byte range, to remap patch positions across the splice.
        carrier_start: usize,
        carrier_end: usize,
        /// `(original position, width 2|4)` of offset fields pointing past the
        /// carrier — each value slides by the delta.
        shift_positions: Vec<(usize, u8)>,
        /// `(original position, width 2|4)` of the carrier's byte-count field, set
        /// to the new compressed length.
        count_position: (usize, u8),
    },
    /// Minecraft Anvil region: the carrier is one chunk's zlib stream, peeled like
    /// PNG. Chunks live in 4 KiB sectors indexed by a location table (offset + sector
    /// count per chunk). The whole `file` is kept; a wedge rewrites only the carrier's
    /// record — in place, re-zeroing its sector padding, when it still fits its
    /// allocation; otherwise the grown record is appended at end-of-file, its old
    /// sectors zeroed, and its one location-table entry repointed. No other chunk
    /// moves, so nothing else needs patching. See [`unwrap_mca`].
    Mca {
        file: Vec<u8>,
        /// Byte offset of the carrier's 4-byte location-table entry (sector 0).
        loc_entry_pos: usize,
        /// Byte offset of the carrier record (`offset * 4096`): 4-byte length,
        /// 1-byte compression type, then the zlib data.
        record_pos: usize,
        /// Carrier's allocated sector count (from its location entry).
        old_sector_count: usize,
        /// Carrier zlib header (2 bytes) and Adler-32 trailer (4 bytes) — verbatim.
        zlib_header: Vec<u8>,
        zlib_trailer: Vec<u8>,
    },
    /// git packfile: a `PACK` header, a run of zlib-compressed objects, and a 20-byte
    /// SHA-1 trailer over everything before it. The carrier is the *last* object —
    /// so growing it shifts nothing (no later object, hence no `OFS_DELTA`
    /// back-reference can straddle the growth) and the only fixup is recomputing the
    /// trailer. `prefix` is the whole file up to the carrier's zlib data; the carrier
    /// zlib bracket is peeled like PNG; nothing follows but the trailer, which rewrap
    /// regenerates with [`sha1`]. See [`unwrap_pack`].
    GitPack {
        prefix: Vec<u8>,
        zlib_header: Vec<u8>,
        zlib_trailer: Vec<u8>,
    },
}

impl Framing {
    /// Which container the stream was wrapped in, or `None` if it was already a
    /// bare RFC 1951 DEFLATE stream.
    pub fn container(&self) -> Option<Container> {
        match &self.kind {
            Kind::Bare => None,
            Kind::Linear { container, .. } => Some(*container),
            Kind::Png { .. } => Some(Container::Png),
            Kind::Zip { .. } => Some(Container::Zip),
            Kind::Pdf { .. } => Some(Container::Pdf),
            Kind::Woff { .. } => Some(Container::Woff),
            Kind::Tiff { .. } => Some(Container::Tiff),
            Kind::Mca { .. } => Some(Container::Mca),
            Kind::GitPack { .. } => Some(Container::GitPack),
        }
    }
}

/// Peel a wrapped stream into its framing and the raw DEFLATE core inside it.
///
/// gzip and PNG are recognised by their unambiguous magic/signature. A zlib
/// candidate (which has no magic) is *confirmed* by inflating the core it would
/// expose: chopping a real zlib header off leaves a valid DEFLATE stream, whereas
/// chopping two bytes off a raw stream wrecks its bit alignment and fails to
/// inflate. Anything not confirmed is returned as a bare stream — the whole input
/// is the core, framing empty. So this is safe to call on any input, not just an
/// error path.
///
/// Returns [`DeflateError::UnsupportedContainer`] for a zlib stream (including a
/// PNG's `IDAT` stream) that uses a preset dictionary (FDICT): its back-references
/// reach into a dictionary we do not have, so we cannot faithfully reproduce the
/// cover. Also errors on a structurally broken container.
pub fn unwrap(bytes: &[u8]) -> Result<(Framing, Vec<u8>), DeflateError> {
    if let Some(framed) = unwrap_gzip(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_png(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_zip(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_pdf(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_swf(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_woff(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_tiff(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_pack(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_mca(bytes)? {
        return Ok(framed);
    }
    if let Some(framed) = unwrap_zlib(bytes)? {
        return Ok(framed);
    }
    Ok((Framing { kind: Kind::Bare }, bytes.to_vec()))
}

/// Re-seal a (possibly wedged) DEFLATE `core` back into its original framing.
///
/// The inverse of [`unwrap`]. For a linear container `rewrap(&f, &core)` where
/// `(f, core) = unwrap(x)` reproduces `x` byte-for-byte. For PNG the pixels are
/// reproduced exactly but the `IDAT` chunking and CRCs are regenerated, so the
/// bytes may differ while the image does not.
///
/// Fallible only for ZIP: a wedge that pushes the archive past the 32-bit size
/// and offset fields returns [`DeflateError::UnsupportedContainer`] rather than
/// writing a corrupt archive (that case needs ZIP64, which we do not synthesize).
pub fn rewrap(framing: &Framing, core: &[u8]) -> Result<Vec<u8>, DeflateError> {
    match &framing.kind {
        Kind::Bare => Ok(core.to_vec()),
        Kind::Linear {
            header, trailer, ..
        } => {
            let mut out = Vec::with_capacity(header.len() + core.len() + trailer.len());
            out.extend_from_slice(header);
            out.extend_from_slice(core);
            out.extend_from_slice(trailer);
            Ok(out)
        }
        Kind::Png {
            prefix,
            suffix,
            zlib_header,
            zlib_trailer,
        } => {
            let mut zlib = Vec::with_capacity(zlib_header.len() + core.len() + zlib_trailer.len());
            zlib.extend_from_slice(zlib_header);
            zlib.extend_from_slice(core);
            zlib.extend_from_slice(zlib_trailer);

            let mut out = prefix.clone();
            for part in zlib.chunks(IDAT_CHUNK_MAX) {
                push_png_chunk(&mut out, b"IDAT", part);
            }
            out.extend_from_slice(suffix);
            Ok(out)
        }
        Kind::Zip {
            prefix,
            suffix,
            old_comp_len,
            lh_compsize_pos,
            dd_compsize_pos,
            cd_compsize_pos,
            cd_offset_positions,
            eocd_cd_offset_pos,
        } => {
            let new_comp = u32::try_from(core.len()).map_err(|_| {
                DeflateError::UnsupportedContainer("wedged ZIP entry exceeds a 32-bit size")
            })?;
            // How far every byte after the carrier's data slides.
            let delta = core.len() as i64 - *old_comp_len as i64;

            // The carrier's own compressed-size fields become the new length.
            let mut out = prefix.clone();
            if let Some(pos) = lh_compsize_pos {
                patch_u32_le(&mut out, *pos, new_comp)?;
            }
            out.extend_from_slice(core);

            let mut suffix = suffix.clone();
            patch_u32_le(&mut suffix, *cd_compsize_pos, new_comp)?;
            if let Some(pos) = dd_compsize_pos {
                patch_u32_le(&mut suffix, *pos, new_comp)?;
            }
            // Every offset recorded past the carrier slides by the same delta.
            for &pos in cd_offset_positions {
                let shifted = shift_offset(read_u32_le(&suffix, pos), delta)?;
                patch_u32_le(&mut suffix, pos, shifted)?;
            }
            let cd_offset = shift_offset(read_u32_le(&suffix, *eocd_cd_offset_pos), delta)?;
            patch_u32_le(&mut suffix, *eocd_cd_offset_pos, cd_offset)?;

            out.extend_from_slice(&suffix);
            Ok(out)
        }
        Kind::Pdf {
            head,
            mid,
            tail,
            zlib_header,
            zlib_trailer,
            old_comp_len,
            old_length_width,
            xref_shift_positions,
            startxref,
        } => {
            let mut zlib = Vec::with_capacity(zlib_header.len() + core.len() + zlib_trailer.len());
            zlib.extend_from_slice(zlib_header);
            zlib.extend_from_slice(core);
            zlib.extend_from_slice(zlib_trailer);

            let new_len = zlib.len();
            let new_len_digits = new_len.to_string().into_bytes();
            // Two sources of slide for everything past the carrier: the stream
            // grew (`delta`), and its ASCII `/Length` may have gained digits.
            let delta = new_len as i64 - *old_comp_len as i64;
            let width_delta = new_len_digits.len() as i64 - *old_length_width as i64;
            let shift = delta + width_delta;

            // head ++ new /Length digits ++ mid ++ new stream ++ patched tail.
            let mut out =
                Vec::with_capacity(head.len() + new_len_digits.len() + mid.len() + new_len);
            out.extend_from_slice(head);
            out.extend_from_slice(&new_len_digits);
            out.extend_from_slice(mid);
            out.extend_from_slice(&zlib);

            let mut tail = tail.clone();
            // Classic xref offsets are fixed 10-digit fields — patch in place.
            for &pos in xref_shift_positions {
                let old = read_ascii_int(&tail, pos, 10).ok_or(DeflateError::MalformedContainer)?;
                let shifted = u64::try_from(old as i64 + shift)
                    .ok()
                    .filter(|&v| v < 10_000_000_000)
                    .ok_or(DeflateError::UnsupportedContainer(
                        "wedged PDF exceeds 10-digit xref offsets",
                    ))?;
                write_ascii_int_padded(&mut tail, pos, 10, shifted);
            }
            // `startxref` is a variable-width value near EOF (nothing after it
            // records an offset), so a width change there is harmless — splice it.
            if let Some((pos, width)) = startxref {
                let old =
                    read_ascii_int(&tail, *pos, *width).ok_or(DeflateError::MalformedContainer)?;
                let shifted = u64::try_from(old as i64 + shift)
                    .map_err(|_| DeflateError::MalformedContainer)?;
                let digits = shifted.to_string().into_bytes();
                tail.splice(*pos..*pos + *width, digits);
            }

            out.extend_from_slice(&tail);
            Ok(out)
        }
        Kind::Woff {
            prefix,
            suffix,
            zlib_header,
            zlib_trailer,
            old_padded_len,
            complength_pos,
            length_pos,
            shift_positions,
        } => {
            let mut zlib = Vec::with_capacity(zlib_header.len() + core.len() + zlib_trailer.len());
            zlib.extend_from_slice(zlib_header);
            zlib.extend_from_slice(core);
            zlib.extend_from_slice(zlib_trailer);
            let new_comp = u32::try_from(zlib.len()).map_err(|_| {
                DeflateError::UnsupportedContainer("wedged WOFF table exceeds a 32-bit size")
            })?;
            let new_padded = align4(zlib.len());
            // WOFF offsets step over padded blocks, so everything past the carrier
            // moves by the change in *padded* length.
            let delta = new_padded as i64 - *old_padded_len as i64;

            let mut out = prefix.clone();
            patch_u32_be(&mut out, *complength_pos, new_comp)?;
            let new_length = shift_offset(read_u32_be(&out, *length_pos), delta)?;
            patch_u32_be(&mut out, *length_pos, new_length)?;
            for &pos in shift_positions {
                let shifted = shift_offset(read_u32_be(&out, pos), delta)?;
                patch_u32_be(&mut out, pos, shifted)?;
            }

            out.extend_from_slice(&zlib);
            out.resize(out.len() + (new_padded - zlib.len()), 0); // 4-byte padding
            out.extend_from_slice(suffix);
            Ok(out)
        }
        Kind::Tiff {
            is_le,
            prefix,
            suffix,
            zlib_header,
            zlib_trailer,
            old_comp_len,
            carrier_start,
            carrier_end,
            shift_positions,
            count_position,
        } => {
            let mut zlib = Vec::with_capacity(zlib_header.len() + core.len() + zlib_trailer.len());
            zlib.extend_from_slice(zlib_header);
            zlib.extend_from_slice(core);
            zlib.extend_from_slice(zlib_trailer);
            let new_len = zlib.len();
            let delta = new_len as i64 - *old_comp_len as i64;

            let mut out = Vec::with_capacity(prefix.len() + new_len + suffix.len());
            out.extend_from_slice(prefix);
            out.extend_from_slice(&zlib);
            out.extend_from_slice(suffix);

            // A field's position is unchanged before the carrier, and slid by delta
            // after it (the strip data grew/shrank in between).
            let remap = |pos: usize| {
                if pos < *carrier_start {
                    pos
                } else {
                    pos.wrapping_add_signed(delta as isize)
                }
            };
            for &(pos, width) in shift_positions {
                let np = remap(pos);
                let old =
                    read_uint_e(&out, np, width, *is_le).ok_or(DeflateError::MalformedContainer)?;
                let shifted = u64::try_from(old as i64 + delta)
                    .map_err(|_| DeflateError::MalformedContainer)?;
                write_uint_e(&mut out, np, width, *is_le, shifted)?;
            }
            let (cpos, cwidth) = *count_position;
            write_uint_e(&mut out, remap(cpos), cwidth, *is_le, new_len as u64)?;
            let _ = carrier_end; // (kept for symmetry with the parse; remap uses start + delta)
            Ok(out)
        }
        Kind::Mca {
            file,
            loc_entry_pos,
            record_pos,
            old_sector_count,
            zlib_header,
            zlib_trailer,
        } => {
            let mut zlib = Vec::with_capacity(zlib_header.len() + core.len() + zlib_trailer.len());
            zlib.extend_from_slice(zlib_header);
            zlib.extend_from_slice(core);
            zlib.extend_from_slice(zlib_trailer);

            let comptype = file[record_pos + 4]; // preserved (verified zlib on unwrap)
            let new_length = zlib.len() + 1; // + the compression-type byte
            let record_total = 4 + new_length; // + the length field itself
            let new_sector_count = record_total.div_ceil(MCA_SECTOR);

            let mut out = file.clone();
            if new_sector_count <= *old_sector_count {
                // Fits its allocation: rewrite the record in place and re-zero the
                // rest of its sectors. With an unchanged core this reproduces the
                // file byte-for-byte, and no location-table entry moves.
                patch_u32_be(&mut out, *record_pos, new_length as u32)?;
                out[record_pos + 4] = comptype;
                out[record_pos + 5..record_pos + 4 + new_length].copy_from_slice(&zlib);
                let alloc_end = record_pos + old_sector_count * MCA_SECTOR;
                out[record_pos + 4 + new_length..alloc_end].fill(0);
                Ok(out)
            } else {
                // Outgrew its allocation: append the record at end-of-file (4 KiB
                // aligned), zero the old sectors, and repoint the one location entry.
                // Nothing else moves, so no other entry needs patching.
                if new_sector_count > u8::MAX as usize {
                    return Err(DeflateError::UnsupportedContainer(
                        "wedged Anvil chunk needs more than 255 sectors",
                    ));
                }
                let new_offset = out.len() / MCA_SECTOR;
                if new_offset > 0x00FF_FFFF {
                    return Err(DeflateError::UnsupportedContainer(
                        "wedged Anvil region exceeds the 24-bit sector offset",
                    ));
                }
                let old_alloc_end = record_pos + old_sector_count * MCA_SECTOR;
                out[*record_pos..old_alloc_end].fill(0);

                let mut rec = Vec::with_capacity(new_sector_count * MCA_SECTOR);
                rec.extend_from_slice(&(new_length as u32).to_be_bytes());
                rec.push(comptype);
                rec.extend_from_slice(&zlib);
                rec.resize(new_sector_count * MCA_SECTOR, 0);
                out.extend_from_slice(&rec);

                write_u24_be(&mut out, *loc_entry_pos, new_offset as u32)?;
                out[loc_entry_pos + 3] = new_sector_count as u8;
                Ok(out)
            }
        }
        Kind::GitPack {
            prefix,
            zlib_header,
            zlib_trailer,
        } => {
            // The carrier is the last object, so the whole file is just
            // `prefix ++ carrier-zlib`, then a fresh SHA-1 over all of it. No offset
            // or delta fixups: nothing follows the carrier but the checksum.
            let mut out = Vec::with_capacity(
                prefix.len()
                    + zlib_header.len()
                    + core.len()
                    + zlib_trailer.len()
                    + GIT_PACK_TRAILER,
            );
            out.extend_from_slice(prefix);
            out.extend_from_slice(zlib_header);
            out.extend_from_slice(core);
            out.extend_from_slice(zlib_trailer);
            let digest = sha1(&out);
            out.extend_from_slice(&digest);
            Ok(out)
        }
    }
}

/// gzip framing (RFC 1952): a 10-byte fixed header plus optional FEXTRA/FNAME/
/// FCOMMENT/FHCRC fields, then the DEFLATE core, then an 8-byte trailer
/// (CRC-32 + ISIZE). `Ok(None)` when `bytes` is not gzip.
/// Compressed-SWF framing (SWF spec): a fixed 8-byte header — `CWS`, a version
/// byte, and a 4-byte *uncompressed* FileLength — followed by a zlib stream of
/// the body. The header is a linear wrapper: FileLength is over the decompressed
/// body (which a wedge preserves), and the zlib Adler-32 covers the same body, so
/// both survive a wedge untouched. `Ok(None)` when `bytes` is not a CWS.
fn unwrap_swf(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    if !bytes.starts_with(SWF_CWS_SIGNATURE) {
        return Ok(None);
    }
    let body = bytes
        .get(SWF_HEADER_LEN..)
        .ok_or(DeflateError::MalformedContainer)?;
    let Some(trailer_in_body) = zlib_split(body)? else {
        return Err(DeflateError::MalformedContainer);
    };
    // Header carries the 8-byte SWF header plus the 2-byte zlib header; the
    // trailer is the zlib Adler-32. Everything but the DEFLATE core is verbatim.
    let header_end = SWF_HEADER_LEN + 2;
    let trailer_start = SWF_HEADER_LEN + trailer_in_body;
    let framing = Framing {
        kind: Kind::Linear {
            container: Container::Swf,
            header: bytes[..header_end].to_vec(),
            trailer: bytes[trailer_start..].to_vec(),
        },
    };
    Ok(Some((framing, bytes[header_end..trailer_start].to_vec())))
}

/// WOFF 1.0 framing. A 44-byte header, then a directory of 20-byte big-endian
/// entries (tag, offset, compLength, origLength, checksum), then each table's data
/// — a zlib stream when it was compressed (compLength < origLength). We wedge the
/// first compressed table (directory order, the same one DeflateDefector rips) and
/// record the offset/length fields a wedge must slide. The checksums are over the
/// *uncompressed* tables, so they survive. `Ok(None)` when not a WOFF; errors on a
/// malformed one or one with no compressed table.
fn unwrap_woff(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    if !bytes.starts_with(WOFF_SIGNATURE) {
        return Ok(None);
    }
    // The header's `length` is the total size of the file. Require that it says
    // so. Everything past the carrier is slid by a delta applied to this number,
    // so a header already disagreeing with its own file cannot be rewritten into
    // a consistent one: `rewrap` would faithfully adjust the wrong value and hand
    // back a font that neither we nor anything else can parse again.
    let declared = read_u32_be(bytes, 8).ok_or(DeflateError::MalformedContainer)? as usize;
    if declared != bytes.len() {
        return Err(DeflateError::MalformedContainer);
    }
    let num_tables = read_u16_be(bytes, 12).ok_or(DeflateError::MalformedContainer)? as usize;
    let meta_offset = read_u32_be(bytes, 24).ok_or(DeflateError::MalformedContainer)? as usize;
    let priv_offset = read_u32_be(bytes, 36).ok_or(DeflateError::MalformedContainer)? as usize;

    // Walk the directory: pick the carrier (first compressed table) and note every
    // table's offset field so the ones past the carrier can be slid.
    let mut offset_fields: Vec<(usize, usize)> = Vec::new(); // (offset value, field pos)
    let mut carrier: Option<(usize, usize, usize)> = None; // (offset, compLength, compLength field pos)
    for i in 0..num_tables {
        let entry = WOFF_HEADER_LEN
            .checked_add(
                i.checked_mul(WOFF_ENTRY_LEN)
                    .ok_or(DeflateError::MalformedContainer)?,
            )
            .ok_or(DeflateError::MalformedContainer)?;
        let offset =
            read_u32_be(bytes, entry + 4).ok_or(DeflateError::MalformedContainer)? as usize;
        let comp_len =
            read_u32_be(bytes, entry + 8).ok_or(DeflateError::MalformedContainer)? as usize;
        let orig_len =
            read_u32_be(bytes, entry + 12).ok_or(DeflateError::MalformedContainer)? as usize;
        offset_fields.push((offset, entry + 4));
        if carrier.is_none() && comp_len < orig_len {
            carrier = Some((offset, comp_len, entry + 8));
        }
    }
    let (carrier_offset, comp_len, complength_pos) = carrier.ok_or(
        DeflateError::UnsupportedContainer("WOFF with no compressed table"),
    )?;

    // The carrier table's data is a zlib stream; the block is padded to 4 bytes.
    let data_end = carrier_offset
        .checked_add(comp_len)
        .ok_or(DeflateError::MalformedContainer)?;
    let data = bytes
        .get(carrier_offset..data_end)
        .ok_or(DeflateError::MalformedContainer)?;
    let Some(trailer_in_data) = zlib_split(data)? else {
        return Err(DeflateError::MalformedContainer);
    };
    let padded_len = align4(comp_len);
    let padded_end = carrier_offset
        .checked_add(padded_len)
        .filter(|&e| e <= bytes.len())
        .ok_or(DeflateError::MalformedContainer)?;

    // Big-endian offset fields (in the header/directory, all before the carrier's
    // data) that point past the carrier slide by the growth delta.
    let mut shift_positions: Vec<usize> = offset_fields
        .iter()
        .filter(|(off, _)| *off > carrier_offset)
        .map(|(_, pos)| *pos)
        .collect();
    if meta_offset > carrier_offset {
        shift_positions.push(24);
    }
    if priv_offset > carrier_offset {
        shift_positions.push(36);
    }

    let framing = Framing {
        kind: Kind::Woff {
            prefix: bytes[..carrier_offset].to_vec(),
            suffix: bytes[padded_end..].to_vec(),
            zlib_header: data[..2].to_vec(),
            zlib_trailer: data[trailer_in_data..].to_vec(),
            old_padded_len: padded_len,
            complength_pos,
            length_pos: 8,
            shift_positions,
        },
    };
    Ok(Some((
        framing,
        bytes[carrier_offset + 2..carrier_offset + trailer_in_data].to_vec(),
    )))
}

/// Round `n` up to a multiple of 4 (WOFF pads every block to a 4-byte boundary).
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// TIFF (6.0) framing. A byte-order mark, magic 42, and an offset to the Image
/// File Directory (IFD); the IFD's entries point at the image data — one or more
/// strips (or tiles), each an individual zlib stream when the Compression tag is
/// DEFLATE. Every strip is compressed the same way (compression is per-image), so
/// the carrier is simply strip 0. The IFD may sit before or after the image data,
/// so patch positions are kept as original absolute offsets and remapped across
/// the splice on rewrap. `Ok(None)` when not a TIFF; errors on BigTIFF, multi-page,
/// non-DEFLATE, or a malformed directory.
fn unwrap_tiff(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    let is_le = match bytes.get(0..4) {
        Some(b"II\x2a\x00") => true,
        Some(b"MM\x00\x2a") => false,
        _ => return Ok(None),
    };
    let first_ifd = read_u32e(bytes, 4, is_le).ok_or(DeflateError::MalformedContainer)? as usize;
    let num = read_u16e(bytes, first_ifd, is_le).ok_or(DeflateError::MalformedContainer)? as usize;

    // Walk the single IFD: find compression, the strip/tile offset+bytecount
    // entries, and every out-of-line value field (a candidate offset to slide).
    let mut compression: Option<u16> = None;
    let mut offsets_entry: Option<(u16, usize, usize)> = None; // (type, count, value-field pos)
    let mut counts_entry: Option<(u16, usize, usize)> = None;
    let mut outline_fields: Vec<usize> = Vec::new();
    for i in 0..num {
        let entry = first_ifd + 2 + i * 12;
        if entry + 12 > bytes.len() {
            return Err(DeflateError::MalformedContainer);
        }
        let tag = read_u16e(bytes, entry, is_le).ok_or(DeflateError::MalformedContainer)?;
        let typ = read_u16e(bytes, entry + 2, is_le).ok_or(DeflateError::MalformedContainer)?;
        let count =
            read_u32e(bytes, entry + 4, is_le).ok_or(DeflateError::MalformedContainer)? as usize;
        let value_field = entry + 8;
        let inline = tiff_type_size(typ).saturating_mul(count) <= 4;
        match tag {
            TIFF_TAG_COMPRESSION => {
                compression = read_u16e(bytes, value_field, is_le);
            }
            TIFF_TAG_STRIP_OFFSETS | TIFF_TAG_TILE_OFFSETS => {
                offsets_entry = Some((typ, count, value_field));
            }
            TIFF_TAG_STRIP_BYTE_COUNTS | TIFF_TAG_TILE_BYTE_COUNTS => {
                counts_entry = Some((typ, count, value_field));
            }
            _ => {}
        }
        if !inline {
            outline_fields.push(value_field);
        }
    }
    let next_ifd_pos = first_ifd + 2 + num * 12;
    let next_ifd =
        read_u32e(bytes, next_ifd_pos, is_le).ok_or(DeflateError::MalformedContainer)? as usize;

    let compression = compression.ok_or(DeflateError::UnsupportedContainer(
        "TIFF without a Compression tag",
    ))?;
    if !TIFF_DEFLATE.contains(&compression) {
        return Err(DeflateError::UnsupportedContainer(
            "TIFF not Deflate-compressed",
        ));
    }
    if next_ifd != 0 {
        return Err(DeflateError::UnsupportedContainer("multi-page TIFF"));
    }
    let (off_type, off_count, off_vf) = offsets_entry.ok_or(DeflateError::UnsupportedContainer(
        "TIFF without strip/tile offsets",
    ))?;
    let (cnt_type, cnt_count, cnt_vf) = counts_entry.ok_or(DeflateError::UnsupportedContainer(
        "TIFF without strip/tile byte counts",
    ))?;
    if off_count == 0 || off_count != cnt_count {
        return Err(DeflateError::MalformedContainer);
    }
    // Strip offsets/counts are SHORT or LONG; anything else we do not rewrite.
    if !matches!(off_type, 3 | 4) || !matches!(cnt_type, 3 | 4) {
        return Err(DeflateError::UnsupportedContainer(
            "TIFF strip arrays are not SHORT/LONG",
        ));
    }
    let off_width = tiff_type_size(off_type) as u8;
    let cnt_width = tiff_type_size(cnt_type) as u8;
    let off_positions = tiff_array_positions(bytes, off_vf, off_type, off_count, is_le)
        .ok_or(DeflateError::MalformedContainer)?;
    let cnt_positions = tiff_array_positions(bytes, cnt_vf, cnt_type, cnt_count, is_le)
        .ok_or(DeflateError::MalformedContainer)?;

    // Carrier = strip 0.
    let carrier_offset = read_uint_e(bytes, off_positions[0], off_width, is_le)
        .ok_or(DeflateError::MalformedContainer)? as usize;
    let carrier_count = read_uint_e(bytes, cnt_positions[0], cnt_width, is_le)
        .ok_or(DeflateError::MalformedContainer)? as usize;
    let carrier_end = carrier_offset
        .checked_add(carrier_count)
        .filter(|&e| e <= bytes.len())
        .ok_or(DeflateError::MalformedContainer)?;
    if carrier_offset < 8 {
        return Err(DeflateError::MalformedContainer);
    }
    let data = &bytes[carrier_offset..carrier_end];
    let Some(trailer_in_data) = zlib_split(data)? else {
        return Err(DeflateError::MalformedContainer);
    };

    // Every offset field whose value points at or past the carrier's data slides.
    let mut shift_positions: Vec<(usize, u8)> = Vec::new();
    if first_ifd >= carrier_end {
        shift_positions.push((4, 4));
    }
    // No case for the next-IFD pointer: a non-zero one is rejected as multi-page
    // well above, so by here it is always 0 and there is nothing to slide. (If
    // multi-page ever becomes supported, this needs a `next_ifd >= carrier_end`
    // arm alongside the `first_ifd` one.)
    for &vf in &outline_fields {
        let v = read_u32e(bytes, vf, is_le).ok_or(DeflateError::MalformedContainer)? as usize;
        if v >= carrier_end {
            shift_positions.push((vf, 4));
        }
    }
    for &pos in &off_positions {
        let v = read_uint_e(bytes, pos, off_width, is_le).ok_or(DeflateError::MalformedContainer)?
            as usize;
        if v >= carrier_end {
            shift_positions.push((pos, off_width));
        }
    }

    let framing = Framing {
        kind: Kind::Tiff {
            is_le,
            prefix: bytes[..carrier_offset].to_vec(),
            suffix: bytes[carrier_end..].to_vec(),
            zlib_header: data[..2].to_vec(),
            zlib_trailer: data[trailer_in_data..].to_vec(),
            old_comp_len: carrier_count,
            carrier_start: carrier_offset,
            carrier_end,
            shift_positions,
            count_position: (cnt_positions[0], cnt_width),
        },
    };
    Ok(Some((
        framing,
        bytes[carrier_offset + 2..carrier_offset + trailer_in_data].to_vec(),
    )))
}

/// Byte size of a TIFF field type (BYTE/ASCII=1, SHORT=2, LONG=4, RATIONAL=8, …);
/// unknown types are treated as 1, keeping their values inline and inert.
fn tiff_type_size(t: u16) -> usize {
    match t {
        3 | 8 => 2,
        4 | 9 | 11 => 4,
        5 | 10 | 12 => 8,
        _ => 1,
    }
}

/// Positions of each element of a TIFF value array: inline in the value field when
/// it fits 4 bytes, else at the out-of-line offset the field points to. `None` if
/// any element would fall outside `bytes`.
fn tiff_array_positions(
    bytes: &[u8],
    value_field: usize,
    typ: u16,
    count: usize,
    is_le: bool,
) -> Option<Vec<usize>> {
    let esize = tiff_type_size(typ);
    let total = esize.checked_mul(count)?;
    let base = if total <= 4 {
        value_field
    } else {
        read_u32e(bytes, value_field, is_le)? as usize
    };
    let mut positions = Vec::new();
    for i in 0..count {
        let pos = base.checked_add(i.checked_mul(esize)?)?;
        if pos.checked_add(esize)? > bytes.len() {
            return None;
        }
        positions.push(pos);
    }
    Some(positions)
}

/// Read a byte-order-aware `u16`.
fn read_u16e(bytes: &[u8], pos: usize, is_le: bool) -> Option<u16> {
    if is_le {
        read_u16_le(bytes, pos)
    } else {
        read_u16_be(bytes, pos)
    }
}

/// Read a byte-order-aware `u32`.
fn read_u32e(bytes: &[u8], pos: usize, is_le: bool) -> Option<u32> {
    if is_le {
        read_u32_le(bytes, pos)
    } else {
        read_u32_be(bytes, pos)
    }
}

/// Read a 2- or 4-byte byte-order-aware unsigned integer.
fn read_uint_e(bytes: &[u8], pos: usize, width: u8, is_le: bool) -> Option<u64> {
    match width {
        2 => read_u16e(bytes, pos, is_le).map(u64::from),
        4 => read_u32e(bytes, pos, is_le).map(u64::from),
        _ => None,
    }
}

/// Overwrite a 2- or 4-byte byte-order-aware unsigned integer, failing if `value`
/// does not fit the field.
fn write_uint_e(
    buf: &mut [u8],
    pos: usize,
    width: u8,
    is_le: bool,
    value: u64,
) -> Result<(), DeflateError> {
    match width {
        2 => {
            let v = u16::try_from(value).map_err(|_| {
                DeflateError::UnsupportedContainer("wedged TIFF exceeds a 16-bit field")
            })?;
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf.get_mut(pos..pos + 2)
                .ok_or(DeflateError::MalformedContainer)?
                .copy_from_slice(&b);
            Ok(())
        }
        4 => {
            let v = u32::try_from(value).map_err(|_| {
                DeflateError::UnsupportedContainer("wedged TIFF exceeds a 32-bit field")
            })?;
            let b = if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            buf.get_mut(pos..pos + 4)
                .ok_or(DeflateError::MalformedContainer)?
                .copy_from_slice(&b);
            Ok(())
        }
        _ => Err(DeflateError::MalformedContainer),
    }
}

/// One sector of a Minecraft Anvil region file.
const MCA_SECTOR: usize = 4096;
/// Sectors reserved for the header: the 4 KiB location table + 4 KiB timestamps.
const MCA_HEADER_SECTORS: usize = 2;
/// Chunks per region: a 32×32 grid, one 4-byte location entry each.
const MCA_ENTRIES: usize = 1024;
/// Chunk compression type for a zlib stream (the Minecraft default).
const MCA_COMP_ZLIB: u8 = 2;

/// Where the carrier chunk of an Anvil region lives, plus its zlib split. Shared by
/// [`unwrap_mca`] (which builds the framing) and [`sniff`] (which just needs the
/// yes/no), so the structural validation is written once.
struct McaCarrier {
    /// Byte offset of the carrier's location-table entry (in sector 0).
    loc_entry_pos: usize,
    /// Byte offset of the carrier record (`offset * 4096`).
    record_pos: usize,
    /// Carrier's allocated sector count.
    sector_count: usize,
    /// Byte offset of the carrier's zlib data (past the 4-byte length + type byte).
    data_pos: usize,
    /// Length of that zlib data.
    data_len: usize,
    /// Trailer offset *within* the zlib data (`zlib_split` result).
    trailer_in_data: usize,
}

/// Detect an Anvil region file and locate its carrier chunk — the first present,
/// zlib-compressed chunk in location-table order.
///
/// Region files carry no magic number, so detection is structural and strict: the
/// file is a whole number of 4 KiB sectors (at least the two header sectors); every
/// present chunk sits past the header, within the file, and does not overlap
/// another; and the chosen carrier's data is a genuinely inflatable zlib stream.
/// That last check is what makes a false positive on non-region data implausible.
/// `Ok(None)` when it does not look like a region file.
fn mca_detect(bytes: &[u8]) -> Result<Option<McaCarrier>, DeflateError> {
    let len = bytes.len();
    let file_sectors = len / MCA_SECTOR;
    // Stated in sectors rather than as the byte product `MCA_SECTOR *
    // MCA_HEADER_SECTORS`: the file has to be whole sectors anyway, and the
    // product form invites a mutation (`*` as `+`) that no test can kill,
    // because 4098 and 8192 admit exactly the same multiples of 4096.
    //
    // Widening this `<` to `<=` is likewise unkillable — it changes behaviour
    // only for a file of exactly two sectors, which is all header, so no entry
    // can pass the bounds check below and both forms return `Ok(None)`. It is
    // left visible in the MISSED list on purpose: an `exclude_re` is matched by
    // mutant name, and every name here is "replace < with <= in mca_detect",
    // so suppressing it would also suppress the `offset < MCA_HEADER_SECTORS`
    // check further down, which is very much killable.
    if !len.is_multiple_of(MCA_SECTOR) || file_sectors < MCA_HEADER_SECTORS {
        return Ok(None);
    }

    // Parse the location table, validating bounds and non-overlap; collect the
    // present chunks in table order.
    let mut used = vec![false; file_sectors];
    used[..MCA_HEADER_SECTORS].fill(true);
    let mut present: Vec<(usize, usize, usize)> = Vec::new(); // (entry idx, offset, count)
    for i in 0..MCA_ENTRIES {
        let e = i * 4;
        let offset = read_u24_be(bytes, e).ok_or(DeflateError::MalformedContainer)? as usize;
        let count = bytes[e + 3] as usize;
        if offset == 0 && count == 0 {
            continue; // absent chunk
        }
        if offset < MCA_HEADER_SECTORS || count == 0 {
            return Ok(None);
        }
        let end = match offset.checked_add(count) {
            Some(end) if end <= file_sectors => end,
            _ => return Ok(None),
        };
        for slot in &mut used[offset..end] {
            if *slot {
                return Ok(None); // overlapping chunks — not a region file
            }
            *slot = true;
        }
        present.push((i, offset, count));
    }
    if present.is_empty() {
        return Ok(None);
    }

    // Carrier = the first present chunk that is a valid zlib stream.
    for (idx, offset, count) in present {
        let record_pos = offset * MCA_SECTOR;
        let Some(length) = read_u32_be(bytes, record_pos) else {
            continue;
        };
        let length = length as usize;
        // The record (4-byte length + `length` bytes) must fit its allocation.
        // `== 0` rather than `< 1`: the length counts the compression-type byte,
        // so zero is the one impossible value, and saying so directly keeps this
        // from reading as a threshold that could sensibly be some other number.
        if length == 0 || 4 + length > count * MCA_SECTOR {
            continue;
        }
        let comptype = bytes[record_pos + 4];
        if comptype != MCA_COMP_ZLIB {
            continue; // gzip/uncompressed chunk: passes through, not a carrier
        }
        let data_pos = record_pos + 5;
        let data_len = length - 1;
        let data = bytes
            .get(data_pos..data_pos + data_len)
            .ok_or(DeflateError::MalformedContainer)?;
        if let Some(trailer_in_data) = zlib_split(data)? {
            return Ok(Some(McaCarrier {
                loc_entry_pos: idx * 4,
                record_pos,
                sector_count: count,
                data_pos,
                data_len,
                trailer_in_data,
            }));
        }
    }
    Ok(None)
}

/// Minecraft Anvil region framing (`.mca`/`.mcr`). See [`mca_detect`] for the
/// structure. The carrier chunk's zlib stream is peeled like PNG's (its Adler-32 is
/// over the chunk NBT, which a wedge preserves, so it stays verbatim). `Ok(None)`
/// when `bytes` is not a region file.
fn unwrap_mca(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    let Some(c) = mca_detect(bytes)? else {
        return Ok(None);
    };
    let data = &bytes[c.data_pos..c.data_pos + c.data_len];
    let framing = Framing {
        kind: Kind::Mca {
            file: bytes.to_vec(),
            loc_entry_pos: c.loc_entry_pos,
            record_pos: c.record_pos,
            old_sector_count: c.sector_count,
            zlib_header: data[..2].to_vec(),
            zlib_trailer: data[c.trailer_in_data..].to_vec(),
        },
    };
    Ok(Some((framing, data[2..c.trailer_in_data].to_vec())))
}

/// Read a 3-byte big-endian unsigned integer (Anvil sector offsets).
fn read_u24_be(bytes: &[u8], pos: usize) -> Option<u32> {
    let b = bytes.get(pos..pos + 3)?;
    Some(u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]))
}

/// Overwrite a 3-byte big-endian unsigned integer.
fn write_u24_be(buf: &mut [u8], pos: usize, value: u32) -> Result<(), DeflateError> {
    let slot = buf
        .get_mut(pos..pos + 3)
        .ok_or(DeflateError::MalformedContainer)?;
    slot[0] = (value >> 16) as u8;
    slot[1] = (value >> 8) as u8;
    slot[2] = value as u8;
    Ok(())
}

/// Total byte length of the single zlib stream at the front of `data` (which may be
/// followed by more bytes): the 2-byte header, the DEFLATE body measured by
/// inflating it, and the 4-byte Adler-32. `Ok(None)` if `data` does not begin with a
/// zlib header. This is how [`unwrap_pack`] walks from one packed object to the next,
/// since a packfile records no per-object length.
fn zlib_stream_len(data: &[u8]) -> Result<Option<usize>, DeflateError> {
    let (&cmf, &flg) = match (data.first(), data.get(1)) {
        (Some(a), Some(b)) => (a, b),
        _ => return Ok(None),
    };
    if !(cmf & 0x0f == 8 && (u16::from(cmf) << 8 | u16::from(flg)) % 31 == 0) {
        return Ok(None);
    }
    if flg & 0x20 != 0 {
        return Err(DeflateError::UnsupportedContainer(
            "zlib stream with a preset dictionary (FDICT)",
        ));
    }
    let raw = data.get(2..).ok_or(DeflateError::MalformedContainer)?;
    let (_tokens, deflate_len) =
        inflate_measured(raw.to_vec()).map_err(|_| DeflateError::MalformedContainer)?;
    let total = deflate_len
        .checked_add(2 + 4) // zlib header + Adler-32
        .filter(|&t| t <= data.len())
        .ok_or(DeflateError::MalformedContainer)?;
    Ok(Some(total))
}

/// git packfile framing. A `PACK` header (magic, version, object count), a run of
/// zlib-compressed objects, and a 20-byte SHA-1 trailer over the whole preceding
/// file. The carrier is the **last** object: with nothing after it, growing it moves
/// no other object and cannot lengthen any `OFS_DELTA` back-reference, so re-sealing
/// is just "peel the carrier's zlib, splice the new core, recompute the trailer".
///
/// Objects carry no compressed-length field, so we locate the last one by walking:
/// each object is a variable-length header, an optional delta base reference, then a
/// zlib stream whose length is found by inflating it. `Ok(None)` when not a packfile;
/// errors on an unsupported version, a walk that does not land exactly on the
/// trailer, or a malformed object.
fn unwrap_pack(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    if bytes.get(0..4) != Some(GIT_PACK_SIG) {
        return Ok(None);
    }
    let version = read_u32_be(bytes, 4).ok_or(DeflateError::MalformedContainer)?;
    if version != 2 && version != 3 {
        return Err(DeflateError::UnsupportedContainer(
            "unsupported git pack version",
        ));
    }
    let count = read_u32_be(bytes, 8).ok_or(DeflateError::MalformedContainer)? as usize;
    if count == 0 {
        return Err(DeflateError::UnsupportedContainer(
            "git pack with no objects",
        ));
    }
    // The trailer is the final 20 bytes; objects live between the 12-byte header and
    // it. (A SHA-256 pack's 32-byte trailer would leave the walk short of `pos`, and
    // is declined by the exact-landing check below.)
    let trailer_start = bytes
        .len()
        .checked_sub(GIT_PACK_TRAILER)
        .filter(|&t| t >= 12)
        .ok_or(DeflateError::MalformedContainer)?;

    let mut pos = 12usize;
    let mut carrier_start = None;
    for _ in 0..count {
        // Object header varint: first byte's bits 4..6 are the type, its MSB (and
        // each following byte's MSB) marks continuation. We only need to skip it.
        let mut c = *bytes.get(pos).ok_or(DeflateError::MalformedContainer)?;
        pos += 1;
        let typ = (c >> 4) & 7;
        while c & 0x80 != 0 {
            c = *bytes.get(pos).ok_or(DeflateError::MalformedContainer)?;
            pos += 1;
        }
        // Delta base reference, if any: OFS_DELTA a base-distance varint, REF_DELTA a
        // 20-byte base name. Types 0 and 5 are undefined.
        match typ {
            6 => loop {
                let b = *bytes.get(pos).ok_or(DeflateError::MalformedContainer)?;
                pos += 1;
                if b & 0x80 == 0 {
                    break;
                }
            },
            7 => {
                pos = pos
                    .checked_add(20)
                    .filter(|&p| p <= trailer_start)
                    .ok_or(DeflateError::MalformedContainer)?;
            }
            0 | 5 => return Err(DeflateError::MalformedContainer),
            _ => {}
        }
        // `pos` is now at the object's zlib stream. Measure it to find the next one.
        let stream = bytes
            .get(pos..trailer_start)
            .ok_or(DeflateError::MalformedContainer)?;
        let zlen = zlib_stream_len(stream)?.ok_or(DeflateError::MalformedContainer)?;
        carrier_start = Some(pos);
        pos = pos
            .checked_add(zlen)
            .ok_or(DeflateError::MalformedContainer)?;
        if pos > trailer_start {
            return Err(DeflateError::MalformedContainer);
        }
    }
    // A well-formed pack's objects end exactly where the trailer begins.
    if pos != trailer_start {
        return Err(DeflateError::MalformedContainer);
    }
    let carrier_start = carrier_start.ok_or(DeflateError::MalformedContainer)?;

    // The carrier is the last object, so its zlib stream is exactly the bytes from
    // `carrier_start` up to the trailer — `zlib_split` can bracket it directly.
    let data = &bytes[carrier_start..trailer_start];
    let Some(trailer_in_data) = zlib_split(data)? else {
        return Err(DeflateError::MalformedContainer);
    };
    let framing = Framing {
        kind: Kind::GitPack {
            prefix: bytes[..carrier_start].to_vec(),
            zlib_header: data[..2].to_vec(),
            zlib_trailer: data[trailer_in_data..].to_vec(),
        },
    };
    Ok(Some((framing, data[2..trailer_in_data].to_vec())))
}

/// SHA-1 (FIPS 180-4) of `bytes`. A git packfile is closed by, and named after, the
/// SHA-1 of its contents; a wedge changes those contents, so the 20-byte trailer is
/// recomputed here. SHA-1 is used purely as an integrity checksum in this role (git,
/// not us, relies on it), so a compact self-contained implementation — keeping the
/// codec dependency-free, like the PNG [`crc32`] — is the right trade.
fn sha1(bytes: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);

    // Pad: a 0x80 byte, zeros up to 56 mod 64, then the 64-bit big-endian bit length.
    let mut msg = bytes.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn unwrap_gzip(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    if bytes.first() != Some(&0x1f) || bytes.get(1) != Some(&0x8b) {
        return Ok(None);
    }
    // Method must be 8 (deflate); anything else is a gzip we cannot wedge.
    if bytes.get(2) != Some(&8) {
        return Err(DeflateError::UnsupportedContainer(
            "gzip using a non-deflate compression method",
        ));
    }
    let flg = *bytes.get(3).ok_or(DeflateError::MalformedContainer)?;
    let mut pos = 10usize; // fixed header: magic, CM, FLG, MTIME(4), XFL, OS
    if flg & 0x04 != 0 {
        // FEXTRA: 2-byte length then that many bytes.
        let xlen = u16::from(*bytes.get(pos).ok_or(DeflateError::MalformedContainer)?)
            | u16::from(*bytes.get(pos + 1).ok_or(DeflateError::MalformedContainer)?) << 8;
        pos += 2 + xlen as usize;
    }
    if flg & 0x08 != 0 {
        pos = zero_terminated_end(bytes, pos)?; // FNAME
    }
    if flg & 0x10 != 0 {
        pos = zero_terminated_end(bytes, pos)?; // FCOMMENT
    }
    if flg & 0x02 != 0 {
        pos += 2; // FHCRC: 2-byte header CRC-16
    }
    // Trailer is the last 8 bytes; the core is everything between. The `t >= pos`
    // filter is what rejects a header that runs into or past the trailer, so
    // reaching the next line already means `pos <= trailer_start`.
    let trailer_start = bytes
        .len()
        .checked_sub(8)
        .filter(|&t| t >= pos)
        .ok_or(DeflateError::MalformedContainer)?;
    let framing = Framing {
        kind: Kind::Linear {
            container: Container::Gzip,
            header: bytes[..pos].to_vec(),
            trailer: bytes[trailer_start..].to_vec(),
        },
    };
    Ok(Some((framing, bytes[pos..trailer_start].to_vec())))
}

/// Advance past a NUL-terminated header field, returning the index just after
/// the terminator. Errors if the field runs off the end unterminated.
fn zero_terminated_end(bytes: &[u8], start: usize) -> Result<usize, DeflateError> {
    let rel = bytes
        .get(start..)
        .and_then(|s| s.iter().position(|&b| b == 0))
        .ok_or(DeflateError::MalformedContainer)?;
    Ok(start + rel + 1)
}

/// zlib framing (RFC 1950): a 2-byte header (+4 bytes DICTID if FDICT), the
/// DEFLATE core, then a 4-byte Adler-32 trailer. Confirmed by inflating the
/// exposed core — `Ok(None)` when the candidate does not check out as zlib.
fn unwrap_zlib(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    let Some(trailer_start) = zlib_split(bytes)? else {
        return Ok(None);
    };
    let framing = Framing {
        kind: Kind::Linear {
            container: Container::Zlib,
            header: bytes[..2].to_vec(),
            trailer: bytes[trailer_start..].to_vec(),
        },
    };
    Ok(Some((framing, bytes[2..trailer_start].to_vec())))
}

/// If `bytes` is a confirmed zlib stream (RFC 1950), return the index where its
/// 4-byte Adler-32 trailer begins: header is `[..2]`, DEFLATE core `[2..idx]`,
/// trailer `[idx..]`. `Ok(None)` when the header does not check out as zlib;
/// `Err` for a preset-dictionary (FDICT) stream we cannot follow.
///
/// Shared by the zlib and PNG paths — a PNG's concatenated `IDAT` payload is a
/// plain zlib stream, so it splits the same way.
fn zlib_split(bytes: &[u8]) -> Result<Option<usize>, DeflateError> {
    let (&cmf, &flg) = match (bytes.first(), bytes.get(1)) {
        (Some(a), Some(b)) => (a, b),
        _ => return Ok(None),
    };
    // CM=8 (deflate) and the two header bytes a multiple of 31 (RFC 1950 §2.2).
    if !(cmf & 0x0f == 8 && (u16::from(cmf) << 8 | u16::from(flg)) % 31 == 0) {
        return Ok(None);
    }
    if flg & 0x20 != 0 {
        return Err(DeflateError::UnsupportedContainer(
            "zlib stream with a preset dictionary (FDICT)",
        ));
    }
    let Some(trailer_start) = bytes.len().checked_sub(4).filter(|&t| t >= 2) else {
        return Ok(None);
    };
    // Confirm: a real zlib core inflates cleanly; a coincidental header on raw
    // DEFLATE leaves a mis-aligned core that does not. We only need it to parse.
    if inflate(bytes[2..trailer_start].to_vec()).is_err() {
        return Ok(None);
    }
    Ok(Some(trailer_start))
}

/// PNG framing (RFC 2083): the 8-byte signature, then type-length-value chunks.
/// The pixel data is a single zlib stream carried across a *consecutive* run of
/// `IDAT` chunks; we gather that run, treat the concatenation as a zlib stream,
/// and expose the DEFLATE core inside it. Everything before the run (signature,
/// IHDR, ancillary chunks) and after it (IEND, trailing chunks) is kept verbatim.
///
/// `Ok(None)` when `bytes` is not a PNG. Errors on a PNG with no `IDAT`, with
/// `IDAT` chunks that are not consecutive (the gathered stream would be
/// incomplete), or whose `IDAT` stream is not valid zlib.
fn unwrap_png(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    if bytes.len() < 8 || bytes[..8] != PNG_SIGNATURE {
        return Ok(None);
    }

    // Walk the chunk sequence, tracking where the IDAT run sits. `Before` the run
    // everything is prefix; `In` the run we append each IDAT's payload; once a
    // non-IDAT chunk closes the run we are `After` it, and a later IDAT means the
    // run was not contiguous — the pixel stream we gathered would be missing bytes.
    #[derive(PartialEq)]
    enum State {
        Before,
        In,
        After,
    }
    let mut state = State::Before;
    let mut pos = 8usize;
    let mut idat = Vec::new();
    let mut prefix_end = 0usize;
    let mut suffix_start = bytes.len();

    while pos < bytes.len() {
        let len = read_u32_be(bytes, pos).ok_or(DeflateError::MalformedContainer)? as usize;
        let ctype = bytes
            .get(pos + 4..pos + 8)
            .ok_or(DeflateError::MalformedContainer)?;
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or(DeflateError::MalformedContainer)?;
        let chunk_end = data_end
            .checked_add(4) // 4-byte CRC
            .ok_or(DeflateError::MalformedContainer)?;
        if chunk_end > bytes.len() {
            return Err(DeflateError::MalformedContainer);
        }

        if ctype == b"IDAT" {
            match state {
                State::Before => {
                    prefix_end = pos;
                    state = State::In;
                }
                State::In => {}
                State::After => {
                    return Err(DeflateError::UnsupportedContainer(
                        "PNG with non-contiguous IDAT chunks",
                    ));
                }
            }
            idat.extend_from_slice(&bytes[data_start..data_end]);
            suffix_start = chunk_end; // provisional: end of the run so far
        } else if state == State::In {
            state = State::After;
            suffix_start = pos; // the run ends where this chunk begins
        }

        pos = chunk_end;
    }

    if state == State::Before {
        return Err(DeflateError::UnsupportedContainer(
            "PNG has no IDAT image data",
        ));
    }

    let Some(trailer_start) = zlib_split(&idat)? else {
        return Err(DeflateError::MalformedContainer);
    };
    let framing = Framing {
        kind: Kind::Png {
            prefix: bytes[..prefix_end].to_vec(),
            suffix: bytes[suffix_start..].to_vec(),
            zlib_header: idat[..2].to_vec(),
            zlib_trailer: idat[trailer_start..].to_vec(),
        },
    };
    Ok(Some((framing, idat[2..trailer_start].to_vec())))
}

/// ZIP framing (PKWARE APPNOTE). A ZIP is a run of local-file-header + data
/// records, then a central directory listing every entry, then the end-of-
/// central-directory record (EOCD). Each entry's data is a *raw* DEFLATE stream
/// (method 8), so it is the core directly — no inner wrapper to peel.
///
/// We wedge one entry: the first DEFLATE entry in central-directory order (the
/// order `zipfile.infolist()` yields, so DeflateDefector reads the same one). A
/// wedge grows that entry, sliding every byte after it, so unwrap records the
/// positions of the size and offset fields rewrap must patch: the carrier's
/// compressed-size (in its local header, its central-directory header, and its
/// data descriptor when streamed), every following entry's local-header offset,
/// and the EOCD's central-directory offset. CRCs are over the uncompressed entry,
/// which a wedge preserves, so none are recomputed.
///
/// `Ok(None)` when `bytes` does not open with a local file header. Errors on a
/// ZIP with no DEFLATE entry, an encrypted carrier, or ZIP64 fields we do not
/// rewrite. `Ok(None)`-vs-`Err` mirrors the other unwrappers: a matched magic
/// that then fails to parse is an error, not a fall-through to "bare".
fn unwrap_zip(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    if bytes.get(0..4) != Some(&ZIP_LOCAL_SIG) {
        return Ok(None);
    }
    let eocd = find_eocd(bytes).ok_or(DeflateError::MalformedContainer)?;
    // A ZIP64 locator sits immediately before the EOCD; its presence means 64-bit
    // fields we do not synthesize.
    if eocd >= 20 && bytes.get(eocd - 20..eocd - 16) == Some(&ZIP_ZIP64_LOCATOR_SIG) {
        return Err(DeflateError::UnsupportedContainer("ZIP64 archive"));
    }
    let cd_offset = read_u32_le(bytes, eocd + 16).ok_or(DeflateError::MalformedContainer)? as usize;
    if cd_offset == ZIP64_SENTINEL as usize {
        return Err(DeflateError::UnsupportedContainer("ZIP64 archive"));
    }
    let eocd_cd_offset_pos = eocd + 16;

    // Walk the central directory. Record every entry's offset field (to slide the
    // ones past the carrier) and pick the first DEFLATE entry as the carrier.
    let mut pos = cd_offset;
    let mut offset_fields: Vec<(usize, usize)> = Vec::new(); // (local_offset, field_pos)
    let mut carrier: Option<Carrier> = None;
    while bytes.get(pos..pos + 4) == Some(&ZIP_CD_SIG) {
        let flag = read_u16_le(bytes, pos + 8).ok_or(DeflateError::MalformedContainer)?;
        let method = read_u16_le(bytes, pos + 10).ok_or(DeflateError::MalformedContainer)?;
        let comp_size = read_u32_le(bytes, pos + 20).ok_or(DeflateError::MalformedContainer)?;
        let uncomp_size = read_u32_le(bytes, pos + 24).ok_or(DeflateError::MalformedContainer)?;
        let name_len =
            read_u16_le(bytes, pos + 28).ok_or(DeflateError::MalformedContainer)? as usize;
        let extra_len =
            read_u16_le(bytes, pos + 30).ok_or(DeflateError::MalformedContainer)? as usize;
        let comment_len =
            read_u16_le(bytes, pos + 32).ok_or(DeflateError::MalformedContainer)? as usize;
        let local_offset = read_u32_le(bytes, pos + 42).ok_or(DeflateError::MalformedContainer)?;

        // A ZIP64 sentinel in any size/offset means the true value is in an extra
        // field we would have to rewrite — out of scope.
        if comp_size == ZIP64_SENTINEL
            || uncomp_size == ZIP64_SENTINEL
            || local_offset == ZIP64_SENTINEL
        {
            return Err(DeflateError::UnsupportedContainer("ZIP64 archive"));
        }

        offset_fields.push((local_offset as usize, pos + 42));
        if carrier.is_none() && method == ZIP_METHOD_DEFLATE {
            if flag & 0x0001 != 0 {
                return Err(DeflateError::UnsupportedContainer("encrypted ZIP entry"));
            }
            carrier = Some(Carrier {
                flag,
                comp_size: comp_size as usize,
                cd_compsize_pos: pos + 20,
                local_offset: local_offset as usize,
            });
        }

        pos = pos
            .checked_add(46 + name_len + extra_len + comment_len)
            .ok_or(DeflateError::MalformedContainer)?;
        // `>=`, not `>`: a record that steps to exactly the end is already
        // contradictory, since `find_eocd` only got us here by matching an EOCD
        // in the last 22 bytes, which such a record has swallowed. The stride is
        // built from the record's own declared field lengths, so it is attacker
        // input and lands wherever it likes.
        if pos >= bytes.len() {
            return Err(DeflateError::MalformedContainer);
        }
    }

    let carrier = carrier.ok_or(DeflateError::UnsupportedContainer(
        "ZIP with no DEFLATE-compressed entry",
    ))?;

    // Locate the carrier's local header and its compressed data.
    let lo = carrier.local_offset;
    if bytes.get(lo..lo + 4) != Some(&ZIP_LOCAL_SIG) {
        return Err(DeflateError::MalformedContainer);
    }
    let name_len = read_u16_le(bytes, lo + 26).ok_or(DeflateError::MalformedContainer)? as usize;
    let extra_len = read_u16_le(bytes, lo + 28).ok_or(DeflateError::MalformedContainer)? as usize;
    let data_start = lo
        .checked_add(30 + name_len + extra_len)
        .ok_or(DeflateError::MalformedContainer)?;
    let data_end = data_start
        .checked_add(carrier.comp_size)
        .ok_or(DeflateError::MalformedContainer)?;
    // The carrier's data must lie entirely before the central directory: in a
    // well-formed archive all local data precedes it. This also guarantees every
    // field we patch (central-directory sizes/offsets, the EOCD offset) sits at or
    // after `data_end`, so the `- data_end` conversions below cannot underflow.
    if data_end > cd_offset {
        return Err(DeflateError::MalformedContainer);
    }

    // A streamed entry (general-purpose flag bit 3) records its true sizes in a
    // data descriptor after the data, optionally led by a signature.
    let dd_compsize_pos = if carrier.flag & 0x0008 != 0 {
        let has_sig = bytes.get(data_end..data_end + 4) == Some(&ZIP_DD_SIG);
        let dd = data_end + if has_sig { 8 } else { 4 }; // skip [signature] + CRC
        // The four bytes at `dd` need no end-of-buffer check: the carrier's
        // directory record was read in full, so `cd_offset + 46 <= bytes.len()`,
        // and the `data_end > cd_offset` rejection above therefore leaves
        // `data_end` at least 46 bytes short of the end. `dd` is at most
        // `data_end + 8`. This leans on the same rejection the field-position
        // conversions do — loosen that and this needs a bound again.
        Some(dd - data_end) // relative to the suffix, which starts at data_end
    } else {
        None
    };

    // The central directory (and everything in it) sits after the carrier's data,
    // so its field positions are all inside the suffix.
    let cd_offset_positions = offset_fields
        .iter()
        .filter(|(local_offset, _)| *local_offset > carrier.local_offset)
        .map(|(_, field_pos)| field_pos - data_end)
        .collect();

    let framing = Framing {
        kind: Kind::Zip {
            prefix: bytes[..data_start].to_vec(),
            suffix: bytes[data_end..].to_vec(),
            old_comp_len: carrier.comp_size,
            // A streamed entry keeps its local-header size at 0 (the data
            // descriptor is the source of truth); otherwise patch it.
            lh_compsize_pos: if dd_compsize_pos.is_some() {
                None
            } else {
                Some(lo + 18)
            },
            dd_compsize_pos,
            cd_compsize_pos: carrier.cd_compsize_pos - data_end,
            cd_offset_positions,
            eocd_cd_offset_pos: eocd_cd_offset_pos - data_end,
        },
    };
    Ok(Some((framing, bytes[data_start..data_end].to_vec())))
}

/// The carrier entry, gleaned from its central-directory header.
struct Carrier {
    flag: u16,
    comp_size: usize,
    cd_compsize_pos: usize,
    local_offset: usize,
}

/// Find the End Of Central Directory record: its signature, scanning back from
/// the end past a trailing comment of up to 65535 bytes, whose declared comment
/// length matches the bytes that actually follow it (so a signature that happens
/// to appear inside the comment or the data is not mistaken for the real one).
fn find_eocd(bytes: &[u8]) -> Option<usize> {
    let mut pos = bytes.len().checked_sub(22)?; // EOCD is at least 22 bytes
    let min = bytes.len().saturating_sub(ZIP_EOCD_SEARCH_SPAN);
    loop {
        if bytes.get(pos..pos + 4) == Some(&ZIP_EOCD_SIG) {
            let comment_len = read_u16_le(bytes, pos + 20)? as usize;
            if pos + 22 + comment_len == bytes.len() {
                return Some(pos);
            }
        }
        if pos == min {
            return None;
        }
        pos -= 1;
    }
}

/// Read a little-endian `u16` at `pos`, or `None` if fewer than 2 bytes remain.
fn read_u16_le(bytes: &[u8], pos: usize) -> Option<u16> {
    let b = bytes.get(pos..pos + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

/// Read a big-endian `u16` at `pos`, or `None` if fewer than 2 bytes remain.
fn read_u16_be(bytes: &[u8], pos: usize) -> Option<u16> {
    let b = bytes.get(pos..pos + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]))
}

/// Overwrite the big-endian `u32` at `pos` (WOFF's fields are big-endian).
fn patch_u32_be(buf: &mut [u8], pos: usize, value: u32) -> Result<(), DeflateError> {
    let slot = buf
        .get_mut(pos..pos + 4)
        .ok_or(DeflateError::MalformedContainer)?;
    slot.copy_from_slice(&value.to_be_bytes());
    Ok(())
}

/// Read a little-endian `u32` at `pos`, or `None` if fewer than 4 bytes remain.
fn read_u32_le(bytes: &[u8], pos: usize) -> Option<u32> {
    let b = bytes.get(pos..pos + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Overwrite the little-endian `u32` at `pos`. Errors rather than panics if the
/// position is out of range — the positions come from a trusted parse, so this is
/// a belt-and-suspenders guard.
fn patch_u32_le(buf: &mut [u8], pos: usize, value: u32) -> Result<(), DeflateError> {
    let slot = buf
        .get_mut(pos..pos + 4)
        .ok_or(DeflateError::MalformedContainer)?;
    slot.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Slide a 32-bit offset/length field by `delta`, failing if the result leaves
/// the range a 32-bit field can hold (a wedge only grows a file, but a hostile
/// input could sit near the ceiling). Shared by the ZIP and WOFF rewrappers.
fn shift_offset(value: Option<u32>, delta: i64) -> Result<u32, DeflateError> {
    let value = value.ok_or(DeflateError::MalformedContainer)?;
    let shifted = i64::from(value) + delta;
    u32::try_from(shifted).map_err(|_| {
        DeflateError::UnsupportedContainer("wedged file exceeds a 32-bit offset field")
    })
}

/// PDF framing (ISO 32000). Object data lives in `/FlateDecode` streams, each a
/// zlib stream — so the DEFLATE core peels out like PNG's. We wedge the first
/// such stream (byte order) with a *direct* integer `/Length`: the same stream
/// DeflateDefector rips, since it enumerates `stream` keywords in byte order.
///
/// Growing the carrier slides every later byte, so rewrap patches the `/Length`
/// value (variable-width ASCII), the classic cross-reference-table offsets of
/// objects that start after the carrier (fixed 10-digit), and `startxref`.
///
/// v1 handles the common shape and rejects the rest cleanly — never a corrupt
/// PDF: classic `xref` tables only (not cross-reference streams), one xref
/// section (no incremental updates / `/Prev`), unencrypted, and a direct-integer
/// `/Length` carrier whose xref sits after it. `Ok(None)` when not a PDF.
fn unwrap_pdf(bytes: &[u8]) -> Result<Option<(Framing, Vec<u8>)>, DeflateError> {
    if !bytes.starts_with(PDF_SIGNATURE) {
        return Ok(None);
    }
    // Shapes we cannot faithfully rewrite: refuse rather than corrupt. (These
    // string probes can trip on identical bytes inside a compressed stream; a
    // false positive only costs us a wedge, never correctness.)
    if find(bytes, b"/Encrypt", 0).is_some() {
        return Err(DeflateError::UnsupportedContainer("encrypted PDF"));
    }
    if find(bytes, b"/Prev", 0).is_some() || count(bytes, b"startxref") != 1 {
        return Err(DeflateError::UnsupportedContainer(
            "PDF with incremental updates",
        ));
    }

    // Resolve the sole startxref and require a classic `xref` table there.
    let sx = find(bytes, b"startxref", 0).ok_or(DeflateError::MalformedContainer)?;
    let (xref_offset, sx_value_pos, sx_value_width) = parse_startxref(bytes, sx)?;
    // Sliced open-ended rather than `xref_offset + 4`: the offset is ASCII digits
    // straight out of the file, so it can be any u64 and the addition is what
    // overflows - before the bounds check it was supposed to feed.
    if !bytes
        .get(xref_offset..)
        .is_some_and(|at| at.starts_with(b"xref"))
    {
        return Err(DeflateError::UnsupportedContainer(
            "PDF cross-reference stream",
        ));
    }

    // The first wedgeable `/FlateDecode` stream is the carrier.
    let carrier = find_pdf_carrier(bytes)?.ok_or(DeflateError::UnsupportedContainer(
        "PDF with no wedgeable /FlateDecode stream",
    ))?;
    let stream_end = carrier.data.end;

    // The xref table (and startxref) must sit past the carrier so their positions
    // land in the tail we patch; a linearized PDF with an early xref is refused.
    if xref_offset < stream_end {
        return Err(DeflateError::UnsupportedContainer(
            "PDF cross-reference table precedes the carrier",
        ));
    }

    let stream_data = &bytes[carrier.data.clone()];
    let Some(trailer_start) = zlib_split(stream_data)? else {
        return Err(DeflateError::MalformedContainer);
    };
    let xref_shift_positions = parse_xref_shifts(bytes, xref_offset, stream_end)?;

    let framing = Framing {
        kind: Kind::Pdf {
            head: bytes[..carrier.length_digits.start].to_vec(),
            mid: bytes[carrier.length_digits.end..carrier.data.start].to_vec(),
            tail: bytes[stream_end..].to_vec(),
            zlib_header: stream_data[..2].to_vec(),
            zlib_trailer: stream_data[trailer_start..].to_vec(),
            old_comp_len: stream_data.len(),
            old_length_width: carrier.length_digits.len(),
            xref_shift_positions,
            startxref: Some((sx_value_pos - stream_end, sx_value_width)),
        },
    };
    Ok(Some((framing, stream_data[2..trailer_start].to_vec())))
}

/// A PDF carrier stream: the byte ranges of its `/Length` value digits and its
/// (zlib) stream data.
struct PdfCarrier {
    length_digits: std::ops::Range<usize>,
    data: std::ops::Range<usize>,
}

/// The first `/FlateDecode` stream with a direct integer `/Length` whose data is
/// a valid zlib stream — enumerating `stream` keywords in byte order, as the
/// reader does. `Ok(None)` if there is none.
fn find_pdf_carrier(bytes: &[u8]) -> Result<Option<PdfCarrier>, DeflateError> {
    let mut search = 0;
    while let Some(kw) = find(bytes, b"stream", search) {
        search = kw + 6;
        // Skip the `stream` inside `endstream` (preceded by a letter).
        if kw > 0 && bytes[kw - 1].is_ascii_alphabetic() {
            continue;
        }
        // Stream data begins right after `stream` + its CR?LF end-of-line.
        let data_start = match bytes.get(kw + 6) {
            Some(b'\n') => kw + 7,
            Some(b'\r') if bytes.get(kw + 7) == Some(&b'\n') => kw + 8,
            _ => continue,
        };
        // `/FlateDecode` must be in the dictionary window before the keyword.
        let window = kw.saturating_sub(PDF_DICT_WINDOW);
        if find(&bytes[window..kw], b"/FlateDecode", 0).is_none() {
            continue;
        }
        let Some(length_digits) = parse_direct_length(bytes, window, kw) else {
            continue;
        };
        let length: usize = ascii_to_usize(&bytes[length_digits.clone()]).unwrap_or(0);
        let Some(data_end) = data_start.checked_add(length).filter(|&e| e <= bytes.len()) else {
            continue;
        };
        // Confirm it really is a zlib stream we can peel.
        if !matches!(zlib_split(&bytes[data_start..data_end]), Ok(Some(_))) {
            continue;
        }
        return Ok(Some(PdfCarrier {
            length_digits,
            data: data_start..data_end,
        }));
    }
    Ok(None)
}

/// The digit range of a direct integer `/Length` in `bytes[from..to]`, or `None`
/// if the nearest `/Length` before `to` is absent or an indirect reference
/// (`/Length 12 0 R`), which we cannot follow.
fn parse_direct_length(bytes: &[u8], from: usize, to: usize) -> Option<std::ops::Range<usize>> {
    let rel = rfind(&bytes[from..to], b"/Length")?;
    let mut p = from + rel + b"/Length".len();
    while p < to && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    let start = p;
    while p < to && bytes[p].is_ascii_digit() {
        p += 1;
    }
    if p == start {
        return None;
    }
    let end = p;
    // An indirect reference has a second integer (the generation) then `R`.
    while p < to && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    if p < to && bytes[p].is_ascii_digit() {
        return None;
    }
    Some(start..end)
}

/// Parse `startxref`: `(offset value, position of its digits, digit width)`.
fn parse_startxref(bytes: &[u8], sx: usize) -> Result<(usize, usize, usize), DeflateError> {
    let mut p = sx + b"startxref".len();
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    let start = p;
    while p < bytes.len() && bytes[p].is_ascii_digit() {
        p += 1;
    }
    let value = ascii_to_usize(bytes.get(start..p).unwrap_or(&[]))
        .ok_or(DeflateError::MalformedContainer)?;
    Ok((value, start, p - start))
}

/// Walk the classic xref table at `xref_offset`, returning the tail-relative
/// positions (measured from `stream_end`) of the 10-digit offset fields of
/// in-use (`n`) entries whose object starts after the carrier — the ones a wedge
/// slides. Entries are the fixed 20-byte lines of ISO 32000 §7.5.4.
fn parse_xref_shifts(
    bytes: &[u8],
    xref_offset: usize,
    stream_end: usize,
) -> Result<Vec<usize>, DeflateError> {
    let mut p = xref_offset + 4; // past "xref"
    let mut positions = Vec::new();
    loop {
        p = skip_ws(bytes, p);
        if bytes.get(p..p + 7) == Some(b"trailer") {
            break;
        }
        // Subsection header: "<start> <count>".
        let (_start, after_start) = read_uint(bytes, p).ok_or(DeflateError::MalformedContainer)?;
        let (count, after_count) = read_uint(bytes, skip_ws(bytes, after_start))
            .ok_or(DeflateError::MalformedContainer)?;
        p = skip_ws(bytes, after_count);
        for _ in 0..count {
            if p + 20 > bytes.len() {
                return Err(DeflateError::MalformedContainer);
            }
            let offset = read_ascii_int(bytes, p, 10).ok_or(DeflateError::MalformedContainer)?;
            if bytes[p + 17] == b'n' && offset as usize >= stream_end {
                positions.push(p - stream_end);
            }
            p += 20; // fixed-width entry
        }
    }
    Ok(positions)
}

/// Parse a run of ASCII digits at `p`, returning `(value, index past it)`.
fn read_uint(bytes: &[u8], p: usize) -> Option<(u64, usize)> {
    let start = p;
    let mut p = p;
    while p < bytes.len() && bytes[p].is_ascii_digit() {
        p += 1;
    }
    Some((read_ascii_int(bytes, start, p - start)?, p))
}

/// Parse exactly `width` ASCII decimal digits at `pos` into a `u64`.
fn read_ascii_int(bytes: &[u8], pos: usize, width: usize) -> Option<u64> {
    let slice = bytes.get(pos..pos + width)?;
    if width == 0 {
        return None;
    }
    let mut value: u64 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(value)
}

/// Parse a whole ASCII decimal slice into a `usize`.
fn ascii_to_usize(digits: &[u8]) -> Option<usize> {
    read_ascii_int(digits, 0, digits.len()).and_then(|v| usize::try_from(v).ok())
}

/// Overwrite `buf[pos..pos+width]` with `value` as zero-padded ASCII decimal.
/// The caller guarantees `value < 10^width`.
fn write_ascii_int_padded(buf: &mut [u8], pos: usize, width: usize, value: u64) {
    let mut value = value;
    for i in (0..width).rev() {
        buf[pos + i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
}

/// Advance past ASCII whitespace.
fn skip_ws(bytes: &[u8], mut p: usize) -> usize {
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    p
}

/// First index of `needle` in `hay` at or after `from`.
fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > hay.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

/// Last index of `needle` in `hay`.
fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    (0..=hay.len() - needle.len())
        .rev()
        .find(|&i| &hay[i..i + needle.len()] == needle)
}

/// How many non-overlapping-enough occurrences of `needle` are in `hay`.
fn count(hay: &[u8], needle: &[u8]) -> usize {
    let mut total = 0;
    let mut i = 0;
    while let Some(p) = find(hay, needle, i) {
        total += 1;
        i = p + 1;
    }
    total
}

/// Read a big-endian `u32` at `pos`, or `None` if fewer than 4 bytes remain.
fn read_u32_be(bytes: &[u8], pos: usize) -> Option<u32> {
    let b = bytes.get(pos..pos + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Append one PNG chunk: `length(4) ++ type(4) ++ data ++ CRC-32(4)`, the CRC
/// taken over the type and data (RFC 2083 §12.13). `data` is bounded by
/// [`IDAT_CHUNK_MAX`] at the one call site, so its length fits a `u32`.
fn push_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&[ctype, data]).to_be_bytes());
}

/// The CRC-32 that gzip, zlib's PNG, ZIP and `cksum -a crc32b` share
/// (reflected, polynomial `0xEDB88320`), folded over the given byte slices in
/// order.
///
/// Slicing-by-8: eight bytes per step through eight 256-entry tables built at
/// compile time. The fancy grind takes a CRC of the whole output file on every
/// attempt, where the bit-at-a-time form (kept in the tests as the reference)
/// would cost more than building the variant.
pub(crate) fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        let mut chunks = part.chunks_exact(8);
        for c in &mut chunks {
            let lo = crc ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
            let hi = u32::from_le_bytes([c[4], c[5], c[6], c[7]]);
            crc = CRC_TABLES[7][(lo & 0xff) as usize]
                ^ CRC_TABLES[6][((lo >> 8) & 0xff) as usize]
                ^ CRC_TABLES[5][((lo >> 16) & 0xff) as usize]
                ^ CRC_TABLES[4][(lo >> 24) as usize]
                ^ CRC_TABLES[3][(hi & 0xff) as usize]
                ^ CRC_TABLES[2][((hi >> 8) & 0xff) as usize]
                ^ CRC_TABLES[1][((hi >> 16) & 0xff) as usize]
                ^ CRC_TABLES[0][(hi >> 24) as usize];
        }
        for &byte in chunks.remainder() {
            crc = (crc >> 8) ^ CRC_TABLES[0][((crc ^ u32::from(byte)) & 0xff) as usize];
        }
    }
    !crc
}

/// `CRC_TABLES[0][b]` is the CRC of byte `b` alone; `CRC_TABLES[k][b]` is that
/// pushed through `k` further zero bytes, which lets eight bytes fold at once.
const CRC_TABLES: [[u32; 256]; 8] = {
    let mut t = [[0u32; 256]; 8];
    let mut b = 0;
    while b < 256 {
        let mut crc = b as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
            bit += 1;
        }
        t[0][b] = crc;
        b += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut b = 0;
        while b < 256 {
            let prev = t[k - 1][b];
            t[k][b] = (prev >> 8) ^ t[0][(prev & 0xff) as usize];
            b += 1;
        }
        k += 1;
    }
    t
};

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn recognises_a_real_gzip_header() {
        // gzip magic, deflate method, no flags.
        assert_eq!(
            sniff(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0]),
            Some(Container::Gzip)
        );
    }

    #[test]
    fn recognises_the_common_zlib_headers() {
        // 0x78 0x01 / 0x9c / 0xda are what the usual compression levels emit.
        for second in [0x01, 0x5e, 0x9c, 0xda] {
            assert_eq!(
                sniff(&[0x78, second, 0, 0]),
                Some(Container::Zlib),
                "0x78 {second:#04x} should read as zlib"
            );
        }
    }

    #[test]
    fn sniff_needs_both_gzip_magic_bytes() {
        // Two bytes, both required. Either one on its own belongs to plenty of
        // things that are not gzip.
        assert_eq!(sniff(&[0x1f, 0x8b, 0x08, 0x00]), Some(Container::Gzip));
        assert_ne!(sniff(&[0x1f, 0x99, 0x08, 0x00]), Some(Container::Gzip));
        assert_ne!(sniff(&[0x00, 0x8b, 0x08, 0x00]), Some(Container::Gzip));
    }

    #[test]
    fn sniff_needs_both_the_pack_magic_and_a_supported_version() {
        // `PACK` alone is not enough — the version word decides whether we could
        // do anything with it — and a version word alone is just four bytes that
        // happen to read as 2. Neither half identifies a packfile by itself.
        let pack = |magic: &[u8], version: u32| {
            let mut v = magic.to_vec();
            v.extend_from_slice(&version.to_be_bytes());
            v.extend_from_slice(&1u32.to_be_bytes()); // object count
            v
        };
        assert_eq!(sniff(&pack(GIT_PACK_SIG, 2)), Some(Container::GitPack));
        assert_eq!(sniff(&pack(GIT_PACK_SIG, 3)), Some(Container::GitPack));
        assert_ne!(
            sniff(&pack(GIT_PACK_SIG, 5)),
            Some(Container::GitPack),
            "the magic with a version we do not support is not a pack we can name"
        );
        assert_ne!(
            sniff(&pack(b"NOPE", 2)),
            Some(Container::GitPack),
            "a supported version word without the magic is not a pack"
        );
    }

    #[test]
    fn sniff_recognises_both_tiff_byte_orders() {
        // "II" little-endian and "MM" big-endian are alternatives: a file is one
        // or the other, and requiring both at once would recognise no TIFF at all.
        assert_eq!(sniff(b"II\x2a\x00\x08\x00\x00\x00"), Some(Container::Tiff));
        assert_eq!(sniff(b"MM\x00\x2a\x00\x00\x00\x08"), Some(Container::Tiff));
    }

    #[test]
    fn sniff_zlib_needs_both_the_method_and_the_check_value() {
        // zlib has no magic; it is inferred from two independent facts about the
        // first two bytes. Each has to be tested on its own account, and the
        // check value only means anything if the two bytes are combined into one
        // 16-bit number first.
        assert_eq!(sniff(&[0x78, 0x9c]), Some(Container::Zlib));
        assert_ne!(
            sniff(&[0x78, 0x00]),
            Some(Container::Zlib),
            "deflate method, but 0x7800 is not a multiple of 31"
        );
        assert_ne!(
            sniff(&[0x00, 0x00]),
            Some(Container::Zlib),
            "a multiple of 31, but the low nibble is not the deflate method"
        );
    }

    #[test]
    fn recognises_a_png_signature() {
        assert_eq!(sniff(&PNG_SIGNATURE), Some(Container::Png));
        // One byte off the signature is not a PNG.
        let mut not_png = PNG_SIGNATURE;
        not_png[3] = b'X';
        assert_ne!(sniff(&not_png), Some(Container::Png));
    }

    #[test]
    fn leaves_ordinary_deflate_alone() {
        // A final fixed-Huffman block: BFINAL=1, BTYPE=01 -> low bits 0b011.
        assert_eq!(sniff(&[0xcb, 0x48, 0xcd, 0xc9]), None);
        // A final stored block: BFINAL=1, BTYPE=00.
        assert_eq!(sniff(&[0x01, 0x05, 0x00, 0xfa, 0xff]), None);
    }

    #[test]
    fn too_short_to_tell_is_not_a_guess() {
        assert_eq!(sniff(&[]), None);
        assert_eq!(sniff(&[0x1f]), None);
    }

    #[test]
    fn every_container_says_what_to_do_about_it() {
        for container in [Container::Gzip, Container::Zlib, Container::Png] {
            let advice = container.advice();
            assert!(!advice.is_empty());
            assert!(
                advice.contains("wrap"),
                "advice should name the problem: {advice}"
            );
        }
    }

    /// A zlib stream whose FLG byte is bumped so the two header bytes no longer
    /// form a multiple of 31, leaving the compression method, the FDICT bit and
    /// the DEFLATE body alone (test helper). The result fails to be zlib for
    /// exactly one reason, which is what makes it worth testing: the body still
    /// inflates, so nothing downstream would notice on its own.
    fn zlib_with_a_broken_check_value(payload: &[u8]) -> Vec<u8> {
        let mut z = zlib_compress(payload);
        z[1] = z[1].wrapping_add(1);
        assert_eq!(z[0] & 0x0f, 8, "premise: still the deflate method");
        assert_ne!(
            (u16::from(z[0]) << 8 | u16::from(z[1])) % 31,
            0,
            "premise: the check value now fails"
        );
        assert_eq!(z[1] & 0x20, 0, "premise: FDICT is still clear");
        z
    }

    #[test]
    fn read_uint_measures_the_digit_run_it_consumed() {
        assert_eq!(read_uint(b"123 x", 0), Some((123, 3)));
        assert_eq!(
            read_uint(b"ab123", 2),
            Some((123, 5)),
            "the width is the run's own length, not its distance from the start"
        );
        assert_eq!(
            read_uint(b"12345", 0),
            Some((12345, 5)),
            "a run reaching the end of the buffer stops there, and is not read past"
        );
        assert_eq!(read_uint(b"x", 0), None, "no digits at all");
    }

    #[test]
    fn parse_startxref_scans_to_the_end_of_the_buffer() {
        // Nothing has to follow the offset, so its digits can run to the last
        // byte of the file. Both scans read the byte they are testing, which
        // makes overrunning the end a read out of bounds rather than a wrong
        // answer — and the fixture always has `%%EOF` after, so neither scan has
        // ever reached the end.
        assert_eq!(
            parse_startxref(b"startxref\n491\n%%EOF\n", 0).unwrap(),
            (491, 10, 3)
        );
        assert_eq!(
            parse_startxref(b"startxref 12345", 0).unwrap(),
            (12345, 10, 5),
            "digits running to the very end of the buffer"
        );
        assert!(
            parse_startxref(b"startxref   ", 0).is_err(),
            "whitespace running to the end leaves no digits to parse"
        );
    }

    #[test]
    fn parse_xref_shifts_reports_in_use_entries_past_the_carrier() {
        let mut xref = b"xref\n0 3\n".to_vec();
        xref.extend_from_slice(b"0000000000 65535 f \n"); // free: never reported
        xref.extend_from_slice(b"0000000010 00000 n \n"); // in use, before the carrier
        xref.extend_from_slice(b"0000000200 00000 n \n"); // in use, past the carrier
        xref.extend_from_slice(b"trailer");

        // Only the third entry's object starts at or after the carrier's end, and
        // the position reported is relative to it.
        assert_eq!(parse_xref_shifts(&xref, 0, 20).unwrap(), vec![9 + 40 - 20]);
    }

    #[test]
    fn parse_xref_shifts_refuses_an_entry_cut_short() {
        // Entries are fixed 20-byte lines, and the in-use flag sits at byte 17.
        // A table that stops part-way through one has to be refused before any
        // field is taken from it: at 12 bytes in there are enough for the offset
        // to parse but not for the flag, so a bound that lets this through reads
        // past the end of the buffer.
        let mut xref = b"xref\n0 2\n".to_vec();
        xref.extend_from_slice(b"0000000000 65535 f \n"); // complete
        xref.extend_from_slice(b"000000012345"); // 12 bytes, cut short
        assert!(matches!(
            parse_xref_shifts(&xref, 0, 0),
            Err(DeflateError::MalformedContainer)
        ));
    }

    #[test]
    fn zlib_split_needs_the_method_and_the_check_value_together() {
        // Both halves of the header test have to be applied on their own account,
        // and the check value only exists once the two bytes are combined into a
        // single 16-bit number — fold them together any other way and every
        // stream with the deflate method looks like zlib.
        let good = zlib_compress(b"a body worth bracketing");
        assert!(matches!(zlib_split(&good), Ok(Some(_))));

        let bad = zlib_with_a_broken_check_value(b"a body worth bracketing");
        assert!(
            matches!(zlib_split(&bad), Ok(None)),
            "the check value is the only thing marking this as not-zlib"
        );
    }

    #[test]
    fn zlib_stream_len_needs_the_method_and_the_check_value_together() {
        let good = zlib_compress(b"a body worth measuring");
        assert_eq!(
            zlib_stream_len(&good).unwrap(),
            Some(good.len()),
            "a bare zlib stream measures as exactly its own length"
        );

        let bad = zlib_with_a_broken_check_value(b"a body worth measuring");
        assert!(
            matches!(zlib_stream_len(&bad), Ok(None)),
            "the check value is the only thing marking this as not-zlib"
        );
    }

    #[test]
    fn skip_ws_stops_at_the_end_of_the_buffer() {
        // When everything from `p` on is whitespace the scan runs to the end, and
        // the bound has to stop it *at* the end rather than one byte past — the
        // loop reads the byte it is testing, so an off-by-one here is a read out
        // of bounds, not a wrong answer.
        assert_eq!(skip_ws(b"   ", 0), 3);
        assert_eq!(skip_ws(b"", 0), 0);
        assert_eq!(skip_ws(b"  x  ", 0), 2);
        assert_eq!(
            skip_ws(b"  x  ", 2),
            2,
            "already on a non-space, so it does not move"
        );
        assert_eq!(
            skip_ws(b"\t\r\n x", 0),
            4,
            "tab, CR, LF and space all count"
        );
    }

    #[test]
    fn find_locates_the_first_match_at_or_after_the_start() {
        assert_eq!(find(b"abcabc", b"abc", 0), Some(0));
        assert_eq!(
            find(b"abcabc", b"abc", 1),
            Some(3),
            "the search begins at `from`, and the result is absolute"
        );
        assert_eq!(find(b"abc", b"z", 0), None);
        // An empty needle matches at every position, which is no answer at all.
        assert_eq!(find(b"abcabc", b"", 0), None);
        // A start beyond the end has nothing to search; taking the slice first
        // would be out of range.
        assert_eq!(find(b"abc", b"b", 10), None);
        assert_eq!(find(b"abc", b"b", 3), None, "starting exactly at the end");
    }

    #[test]
    fn rfind_locates_the_last_match() {
        assert_eq!(
            rfind(b"abcabc", b"abc"),
            Some(3),
            "the last one, not the first"
        );
        assert_eq!(
            rfind(b"abc", b"abc"),
            Some(0),
            "a needle exactly as long as the haystack still matches"
        );
        assert_eq!(rfind(b"abc", b"z"), None);
        // Empty needle, as for `find`.
        assert_eq!(rfind(b"abcabc", b""), None);
        // A needle longer than the haystack cannot match, and the span that would
        // be searched cannot even be computed.
        assert_eq!(rfind(b"ab", b"abc"), None);
    }

    #[test]
    fn read_u24_be_keeps_all_three_octets_distinct() {
        // Three bytes, most significant first. Everything that reads one of these
        // in anger is an Anvil sector offset, and every region file in these
        // tests is small enough that the top two octets are zero — which makes a
        // shift in the wrong direction, or two octets folded together, produce
        // the right answer anyway. A value with three different non-zero bytes
        // is what separates them.
        assert_eq!(read_u24_be(&[0x12, 0x34, 0x56], 0), Some(0x0012_3456));
        assert_eq!(read_u24_be(&[0xff, 0xff, 0xff], 0), Some(0x00ff_ffff));
        assert_eq!(read_u24_be(&[0x00, 0x00, 0x00], 0), Some(0));
        // Read from an offset, not just the start.
        assert_eq!(
            read_u24_be(&[0xde, 0xad, 0x12, 0x34, 0x56, 0xbe], 2),
            Some(0x0012_3456)
        );
        // All three bytes have to be there.
        assert_eq!(read_u24_be(&[0x12, 0x34], 0), None);
        assert_eq!(read_u24_be(&[0x12, 0x34, 0x56], 1), None);
    }

    #[test]
    fn write_u24_be_round_trips_across_every_octet_boundary() {
        // The write is the read's inverse, so pairing them checks the shifts line
        // up. Values are chosen to sit either side of each octet boundary, where
        // a shift of the wrong size or direction stops being invisible.
        let mut buf = [0xaau8; 6];
        write_u24_be(&mut buf, 1, 0x0012_3456).unwrap();
        assert_eq!(
            buf,
            [0xaa, 0x12, 0x34, 0x56, 0xaa, 0xaa],
            "exactly three bytes, most significant first, and nothing either side"
        );

        for v in [
            0u32, 1, 0xff, 0x100, 0x1234, 0xffff, 0x1_0000, 0x12_3456, 0xff_ffff,
        ] {
            let mut b = [0u8; 3];
            write_u24_be(&mut b, 0, v).unwrap();
            assert_eq!(
                read_u24_be(&b, 0),
                Some(v),
                "{v:#08x} did not survive a round trip"
            );
        }

        // No room for three bytes is an error, not a truncated write.
        let mut small = [0u8; 2];
        assert!(write_u24_be(&mut small, 0, 1).is_err());
        let mut exact = [0u8; 3];
        assert!(write_u24_be(&mut exact, 1, 1).is_err());
    }

    /// The bit-at-a-time CRC-32 — the definition, slow and obviously right.
    fn crc32_reference(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    proptest! {
        /// Slicing-by-8 agrees with the bit-at-a-time definition on any data,
        /// any split into parts (so the 8-byte steps straddle part boundaries
        /// and remainders of every length).
        #[test]
        fn fast_crc32_matches_the_reference(
            data in prop::collection::vec(any::<u8>(), 0..600),
            cut in 0usize..600,
        ) {
            let cut = cut.min(data.len());
            prop_assert_eq!(crc32(&[&data]), crc32_reference(&data));
            prop_assert_eq!(crc32(&[&data[..cut], &data[cut..]]), crc32_reference(&data));
        }
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        // The canonical CRC-32 test vector.
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
        // Folding across slices matches folding the concatenation.
        assert_eq!(crc32(&[b"12345", b"6789"]), crc32(&[b"123456789"]));
    }

    // --- test-only, independent PNG builder (uses flate2, not the code above) ---

    fn zlib_compress(raw: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(raw).unwrap();
        e.finish().unwrap()
    }

    fn zlib_decompress(stream: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(stream)
            .read_to_end(&mut out)
            .expect("valid zlib");
        out
    }

    /// Build a chunk with a flate2-computed CRC — a different implementation than
    /// the module's `crc32`, so tests that round-trip through both are honest.
    fn test_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        let mut crc = flate2::Crc::new();
        crc.update(ctype);
        crc.update(data);
        out.extend_from_slice(&crc.sum().to_be_bytes());
    }

    /// A minimal valid PNG carrying `raw` as its (zlib-compressed) pixel stream,
    /// split into `idat_chunks` consecutive IDATs.
    fn make_png(raw: &[u8], idat_chunks: usize) -> Vec<u8> {
        let z = zlib_compress(raw);
        let mut png = PNG_SIGNATURE.to_vec();
        // IHDR content is opaque to us — it rides in the verbatim prefix.
        test_chunk(&mut png, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        let per = z.len().div_ceil(idat_chunks.max(1)).max(1);
        for part in z.chunks(per) {
            test_chunk(&mut png, b"IDAT", part);
        }
        test_chunk(&mut png, b"IEND", &[]);
        png
    }

    /// The concatenated IDAT payload of a PNG — walked independently of `unwrap`.
    fn concat_idat(png: &[u8]) -> Vec<u8> {
        let mut pos = 8;
        let mut out = Vec::new();
        while pos + 8 <= png.len() {
            let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
            if &png[pos + 4..pos + 8] == b"IDAT" {
                out.extend_from_slice(&png[pos + 8..pos + 8 + len]);
            }
            pos += 12 + len;
        }
        out
    }

    #[test]
    fn unwraps_a_real_png_to_its_deflate_core() {
        let raw = b"pixels pixels pixels, plenty repetition to compress".repeat(3);
        let png = make_png(&raw, 1);
        let (framing, core) = unwrap(&png).unwrap();
        assert_eq!(framing.container(), Some(Container::Png));
        // The exposed core is the raw DEFLATE inside the IDAT zlib stream.
        let idat = concat_idat(&png);
        assert_eq!(core, &idat[2..idat.len() - 4]);
    }

    /// A compressed SWF (`CWS`): the 8-byte header (sig, version, FileLength) then
    /// a zlib stream of `body`. FileLength is the uncompressed total.
    fn make_cws(body: &[u8]) -> Vec<u8> {
        let mut swf = SWF_CWS_SIGNATURE.to_vec();
        swf.push(6); // version
        swf.extend_from_slice(&((body.len() as u32 + 8).to_le_bytes()));
        swf.extend_from_slice(&zlib_compress(body));
        swf
    }

    #[test]
    fn unwraps_a_real_swf() {
        const SWF: &[u8] = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/sample.swf"
        ));
        let (framing, core) = unwrap(SWF).unwrap();
        assert_eq!(framing.container(), Some(Container::Swf));
        // Linear wrapper: re-sealing the untouched core reproduces the file exactly.
        assert_eq!(rewrap(&framing, &core).unwrap(), SWF);
        // The core inflates to the SWF body (the fixture's is a real SWF body).
        assert!(!core.is_empty());
    }

    const SAMPLE_WOFF: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.woff"
    ));

    #[test]
    fn unwraps_a_real_woff() {
        let (framing, core) = unwrap(SAMPLE_WOFF).unwrap();
        assert_eq!(framing.container(), Some(Container::Woff));
        // Same core → delta 0, no offset moves, same padding: byte-identical.
        assert_eq!(rewrap(&framing, &core).unwrap(), SAMPLE_WOFF);
        assert!(!core.is_empty());
    }

    #[test]
    fn woff_growth_keeps_the_font_self_consistent() {
        // Grow the carrier table with a larger (valid) core, then re-parse: finding
        // it intact proves the compLength, following offsets, header length, and
        // 4-byte re-padding all agree.
        let (framing, _core) = unwrap(SAMPLE_WOFF).unwrap();
        let filler: Vec<u8> = (0..200u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let grown = deflate_compress(&filler); // ~incompressible → the table grows

        let rewrapped = rewrap(&framing, &grown).unwrap();
        let (framing2, core2) = unwrap(&rewrapped).unwrap();
        assert_eq!(framing2.container(), Some(Container::Woff));
        assert_eq!(core2, grown, "re-parse must recover the grown carrier core");
    }

    /// `n` bytes DEFLATE cannot shrink (xorshift), for growing a carrier by a
    /// predictable amount (test helper).
    fn incompressible(n: usize) -> Vec<u8> {
        let mut x: u32 = 0x1234_5678;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    /// A table to place in a built font (test helper).
    struct WoffTable {
        tag: [u8; 4],
        payload: Vec<u8>,
        compress: bool,
    }

    /// Assemble a WOFF (test helper): header, table directory, 4-byte-aligned
    /// table data, then the optional metadata and private blocks.
    ///
    /// `sample.woff` has neither optional block — both offsets are zero, and zero
    /// never compares greater than a carrier offset, so every rule about them is
    /// dead from that fixture.
    fn build_woff(
        tables: &[WoffTable],
        metadata: Option<&[u8]>,
        private: Option<&[u8]>,
    ) -> Vec<u8> {
        let comps: Vec<Vec<u8>> = tables
            .iter()
            .map(|t| {
                if t.compress {
                    zlib_compress(&t.payload)
                } else {
                    t.payload.clone()
                }
            })
            .collect();

        let mut pos = WOFF_HEADER_LEN + tables.len() * WOFF_ENTRY_LEN;
        let dir_end = pos;
        let mut offsets = Vec::new();
        for c in &comps {
            offsets.push(pos);
            pos += align4(c.len());
        }
        let meta_off = match metadata {
            Some(m) => {
                let at = pos;
                pos += align4(m.len());
                at
            }
            None => 0,
        };
        let priv_off = match private {
            Some(p) => {
                let at = pos;
                pos += align4(p.len());
                at
            }
            None => 0,
        };
        let total = pos;

        let mut out = Vec::new();
        out.extend_from_slice(WOFF_SIGNATURE);
        out.extend_from_slice(&0x0001_0000u32.to_be_bytes()); // flavor
        out.extend_from_slice(&(total as u32).to_be_bytes()); // length
        out.extend_from_slice(&(tables.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // reserved
        out.extend_from_slice(&0u32.to_be_bytes()); // totalSfntSize
        out.extend_from_slice(&1u16.to_be_bytes()); // majorVersion
        out.extend_from_slice(&0u16.to_be_bytes()); // minorVersion
        out.extend_from_slice(&(meta_off as u32).to_be_bytes());
        let meta_len = metadata.map_or(0, <[u8]>::len) as u32;
        out.extend_from_slice(&meta_len.to_be_bytes());
        out.extend_from_slice(&meta_len.to_be_bytes()); // metaOrigLength
        out.extend_from_slice(&(priv_off as u32).to_be_bytes());
        out.extend_from_slice(&(private.map_or(0, <[u8]>::len) as u32).to_be_bytes());
        assert_eq!(out.len(), WOFF_HEADER_LEN);

        for (i, t) in tables.iter().enumerate() {
            out.extend_from_slice(&t.tag);
            out.extend_from_slice(&(offsets[i] as u32).to_be_bytes());
            out.extend_from_slice(&(comps[i].len() as u32).to_be_bytes());
            out.extend_from_slice(&(t.payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes()); // origChecksum
        }
        assert_eq!(out.len(), dir_end);

        for c in &comps {
            out.extend_from_slice(c);
            out.resize(align4(out.len()), 0);
        }
        for block in [metadata, private].into_iter().flatten() {
            out.extend_from_slice(block);
            out.resize(align4(out.len()), 0);
        }
        assert_eq!(out.len(), total);
        out
    }

    /// A WOFF's table directory as (tag, offset, compLength) (test helper).
    fn woff_tables(woff: &[u8]) -> Vec<([u8; 4], usize, usize)> {
        let n = read_u16_be(woff, 12).unwrap() as usize;
        (0..n)
            .map(|i| {
                let e = WOFF_HEADER_LEN + i * WOFF_ENTRY_LEN;
                let mut tag = [0u8; 4];
                tag.copy_from_slice(&woff[e..e + 4]);
                (
                    tag,
                    read_u32_be(woff, e + 4).unwrap() as usize,
                    read_u32_be(woff, e + 8).unwrap() as usize,
                )
            })
            .collect()
    }

    #[test]
    fn woff_growth_leaves_every_other_table_readable() {
        // Growing the carrier moves every byte after it, so each later table's
        // offset field has to move by the same amount. Re-parsing and recovering
        // the core does not check this: the carrier is precisely the table that
        // does *not* move, so the bystanders have to be looked at directly.
        let (framing, _core) = unwrap(SAMPLE_WOFF).unwrap();
        let before = woff_tables(SAMPLE_WOFF);
        let grown = rewrap(&framing, &deflate_compress(&incompressible(200))).unwrap();
        let after = woff_tables(&grown);

        assert_eq!(before.len(), after.len(), "table count changed");
        for (i, ((tag, off0, len0), (tag2, off1, len1))) in
            before.iter().zip(after.iter()).enumerate()
        {
            assert_eq!(tag, tag2, "table {i} changed identity");
            if i == 0 {
                continue; // the carrier, whose length and bytes are meant to change
            }
            assert_eq!(len0, len1, "table {i} compLength changed");
            assert_eq!(
                &SAMPLE_WOFF[*off0..*off0 + *len0],
                &grown[*off1..*off1 + *len1],
                "table {i} ({}) is not intact at the offset the directory records",
                String::from_utf8_lossy(tag)
            );
        }
    }

    #[test]
    fn woff_growth_slides_the_metadata_and_private_blocks() {
        // Both optional blocks sit after the table data, so a grown carrier moves
        // them and their header offsets must follow. They are ordinary offsets
        // into the file, and nothing else notices if they are left behind.
        let tables = vec![
            WoffTable {
                tag: *b"cmap",
                payload: b"a compressible table body ".repeat(8),
                compress: true,
            },
            WoffTable {
                tag: *b"glyf",
                payload: b"another compressible body ".repeat(8),
                compress: true,
            },
        ];
        let meta = b"<metadata>a woff metadata block</metadata>";
        let secret = b"a private block";
        let woff = build_woff(&tables, Some(meta), Some(secret));

        let (framing, _core) = unwrap(&woff).unwrap();
        let grown = rewrap(&framing, &deflate_compress(&incompressible(300))).unwrap();

        let meta_off = read_u32_be(&grown, 24).unwrap() as usize;
        let priv_off = read_u32_be(&grown, 36).unwrap() as usize;
        assert_eq!(
            &grown[meta_off..meta_off + meta.len()],
            meta,
            "the metadata block is not at the offset the header records"
        );
        assert_eq!(
            &grown[priv_off..priv_off + secret.len()],
            secret,
            "the private block is not at the offset the header records"
        );
    }

    #[test]
    fn woff_offsets_at_the_carriers_own_start_do_not_move() {
        // The rule is "strictly after the carrier", and the boundary is load
        // bearing: the carrier's data still begins at the same place after it
        // grows, so an offset pointing *at* that start is still correct and must
        // be left alone. It is how the carrier's own directory entry survives the
        // same filter. Both optional offsets get the treatment: they are separate
        // comparisons, and one of them being right says nothing about the other.
        let tables = vec![WoffTable {
            tag: *b"cmap",
            payload: b"a compressible table body ".repeat(8),
            compress: true,
        }];
        let mut woff = build_woff(&tables, Some(b"metadata"), Some(b"private"));
        let carrier_offset = woff_tables(&woff)[0].1;
        woff[24..28].copy_from_slice(&(carrier_offset as u32).to_be_bytes()); // metaOffset
        woff[36..40].copy_from_slice(&(carrier_offset as u32).to_be_bytes()); // privOffset

        let (framing, _core) = unwrap(&woff).unwrap();
        let grown = rewrap(&framing, &deflate_compress(&incompressible(300))).unwrap();
        for (field, at) in [("metadata", 24), ("private", 36)] {
            assert_eq!(
                read_u32_be(&grown, at).unwrap() as usize,
                carrier_offset,
                "the {field} offset equals the carrier's start, still points at it, \
                 and must not slide"
            );
        }
    }

    #[test]
    fn woff_padding_fills_to_the_next_four_byte_boundary() {
        // The WOFF header's `length` is the total file size, and the offsets after
        // the carrier were slid by the change in *padded* length - so if the
        // padding actually written is not the padding that arithmetic assumed,
        // the header stops describing the file. Sweep core lengths so every
        // residue mod 4 comes up: a pad that is wrong only for some residues
        // (say, always one byte) is right often enough to slip a single case.
        let (framing, _core) = unwrap(SAMPLE_WOFF).unwrap();
        for n in 0..8usize {
            let grown = deflate_compress(&incompressible(200 + n));
            let rewrapped = rewrap(&framing, &grown).unwrap();
            assert_eq!(
                read_u32_be(&rewrapped, 8).unwrap() as usize,
                rewrapped.len(),
                "WOFF header length must match the file it describes (core +{n})"
            );
            let (framing2, core2) = unwrap(&rewrapped).unwrap();
            assert_eq!(framing2.container(), Some(Container::Woff));
            assert_eq!(core2, grown, "re-parse must recover the core (core +{n})");
        }
    }

    #[test]
    fn woff_whose_header_length_disagrees_with_the_file_is_rejected() {
        // Found by the container fuzzer, which wedged a WOFF claiming 256 bytes
        // while being 161 and got back a font that would not re-parse. Accepting
        // the lie is what makes that possible: the delta gets applied to the
        // declared size, so a wrong starting number stays wrong, and we hand the
        // user output we cannot read back ourselves.
        for delta in [40i64, -40] {
            let mut woff = SAMPLE_WOFF.to_vec();
            let lie = (SAMPLE_WOFF.len() as i64 + delta) as u32;
            woff[8..12].copy_from_slice(&lie.to_be_bytes());
            assert!(
                matches!(unwrap(&woff), Err(DeflateError::MalformedContainer)),
                "a WOFF header claiming {lie} bytes for a {} byte file must be refused",
                SAMPLE_WOFF.len()
            );
        }
    }

    const SAMPLE_TIFF: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.tif"
    ));
    const SAMPLE_TIFF_MULTISTRIP: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample_multistrip.tif"
    ));

    #[test]
    fn unwraps_a_real_tiff() {
        let (framing, core) = unwrap(SAMPLE_TIFF).unwrap();
        assert_eq!(framing.container(), Some(Container::Tiff));
        // Same core → delta 0, no offsets move: byte-identical re-seal.
        assert_eq!(rewrap(&framing, &core).unwrap(), SAMPLE_TIFF);
        assert!(!core.is_empty());
    }

    #[test]
    fn tiff_multistrip_carrier_is_strip_zero() {
        let (framing, core) = unwrap(SAMPLE_TIFF_MULTISTRIP).unwrap();
        assert_eq!(framing.container(), Some(Container::Tiff));
        // Delta 0 with a multi-strip layout still re-seals byte-for-byte: the
        // strip-offset array, byte-count array, and IFD offset all stayed put.
        assert_eq!(rewrap(&framing, &core).unwrap(), SAMPLE_TIFF_MULTISTRIP);
    }

    #[test]
    fn tiff_growth_keeps_the_image_readable() {
        // Grow strip 0's carrier with a larger core, then re-parse: recovering it
        // proves the carrier's StripByteCount, the later strip offsets, and the IFD
        // offset were all slid by the same delta.
        for fixture in [SAMPLE_TIFF, SAMPLE_TIFF_MULTISTRIP] {
            let (framing, _core) = unwrap(fixture).unwrap();
            let filler: Vec<u8> = (0..300u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
                .collect();
            let grown = deflate_compress(&filler); // incompressible → carrier grows

            let rewrapped = rewrap(&framing, &grown).unwrap();
            let (framing2, core2) = unwrap(&rewrapped).unwrap();
            assert_eq!(framing2.container(), Some(Container::Tiff));
            assert_eq!(core2, grown, "re-parse must recover the grown carrier core");
        }
    }

    #[test]
    fn tiff_uncompressed_is_rejected() {
        // Flip the Compression tag (259) value from Deflate to 1 (none).
        let mut tif = SAMPLE_TIFF.to_vec();
        let is_le = &tif[0..2] == b"II";
        let first_ifd = read_u32e(&tif, 4, is_le).unwrap() as usize;
        let num = read_u16e(&tif, first_ifd, is_le).unwrap() as usize;
        for i in 0..num {
            let entry = first_ifd + 2 + i * 12;
            if read_u16e(&tif, entry, is_le) == Some(TIFF_TAG_COMPRESSION) {
                let one: u16 = 1;
                let b = if is_le {
                    one.to_le_bytes()
                } else {
                    one.to_be_bytes()
                };
                tif[entry + 8..entry + 10].copy_from_slice(&b);
            }
        }
        assert!(matches!(
            unwrap(&tif),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    /// One IFD entry for `build_tiff` (test helper).
    #[derive(Clone, Copy)]
    struct TiffEntry {
        tag: u16,
        typ: u16,
        count: u32,
        value: u32,
    }

    /// Assemble a minimal single-strip TIFF (test helper). Both fixtures on disk
    /// are little-endian with their strip data at offset 8 and their IFD last,
    /// which leaves the byte-order arm, the IFD-first layout, and every
    /// malformed-directory path unreachable from them.
    ///
    /// `ifd_first` puts the directory immediately after the header, so the strip
    /// data lands past offset 8 — the ordinary layout for a TIFF written in one
    /// pass. `tweak` sees the entries before they are serialised, for tests that
    /// need a directory that is wrong in one specific way.
    /// An IFD entry whose value is too big for the 4-byte value field, so the
    /// entry holds an offset to it instead (test helper). Which side of that line
    /// an entry falls on is decided purely by its type's size times its count.
    struct TiffOutOfLine {
        tag: u16,
        typ: u16,
        count: u32,
        bytes: Vec<u8>,
    }

    fn build_tiff(
        is_le: bool,
        ifd_first: bool,
        data: &[u8],
        tweak: impl Fn(&mut Vec<TiffEntry>),
    ) -> Vec<u8> {
        build_tiff_with_outline(is_le, ifd_first, data, &[], tweak)
    }

    /// `build_tiff`, plus entries whose values are stored after the strip data
    /// and referred to by offset.
    fn build_tiff_with_outline(
        is_le: bool,
        ifd_first: bool,
        data: &[u8],
        outline: &[TiffOutOfLine],
        tweak: impl Fn(&mut Vec<TiffEntry>),
    ) -> Vec<u8> {
        let w16 = |v: u16| {
            if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };
        let w32 = |v: u32| {
            if is_le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };

        // Three required entries plus one per out-of-line value, which fixes the
        // directory's size and so lets the whole layout be computed up front.
        let ifd_len = 2 + (3 + outline.len()) * 12 + 4;
        let data_at = if ifd_first { 8 + ifd_len } else { 8 };
        // Out-of-line values sit immediately after the strip data, so they are
        // past the carrier and have to slide when it grows.
        let mut blob_at = Vec::new();
        let mut cursor = data_at + data.len();
        for o in outline {
            blob_at.push(cursor);
            cursor += o.bytes.len();
        }
        let ifd_at = if ifd_first { 8 } else { cursor };

        let mut entries = vec![
            TiffEntry {
                tag: TIFF_TAG_COMPRESSION,
                typ: 3,
                count: 1,
                value: 8, // Deflate
            },
            TiffEntry {
                tag: TIFF_TAG_STRIP_OFFSETS,
                typ: 4,
                count: 1,
                value: data_at as u32,
            },
            TiffEntry {
                tag: TIFF_TAG_STRIP_BYTE_COUNTS,
                typ: 4,
                count: 1,
                value: data.len() as u32,
            },
        ];
        for (o, &at) in outline.iter().zip(&blob_at) {
            entries.push(TiffEntry {
                tag: o.tag,
                typ: o.typ,
                count: o.count,
                value: at as u32,
            });
        }
        tweak(&mut entries);

        let mut ifd = w16(entries.len() as u16).to_vec();
        for e in &entries {
            ifd.extend_from_slice(&w16(e.tag));
            ifd.extend_from_slice(&w16(e.typ));
            ifd.extend_from_slice(&w32(e.count));
            // A SHORT sits in the first two bytes of the value field, left-
            // justified, in both byte orders.
            if e.typ == 3 && e.count == 1 {
                ifd.extend_from_slice(&w16(e.value as u16));
                ifd.extend_from_slice(&[0, 0]);
            } else {
                ifd.extend_from_slice(&w32(e.value));
            }
        }
        ifd.extend_from_slice(&w32(0)); // no next IFD

        let mut out = Vec::new();
        out.extend_from_slice(if is_le { b"II\x2a\x00" } else { b"MM\x00\x2a" });
        out.extend_from_slice(&w32(ifd_at as u32));
        if ifd_first {
            out.extend_from_slice(&ifd);
            out.extend_from_slice(data);
            for o in outline {
                out.extend_from_slice(&o.bytes);
            }
        } else {
            out.extend_from_slice(data);
            for o in outline {
                out.extend_from_slice(&o.bytes);
            }
            out.extend_from_slice(&ifd);
        }
        out
    }

    #[test]
    fn unwraps_a_big_endian_tiff() {
        // "MM" is as valid a TIFF as "II" and every multi-byte field in it reads
        // the other way round. Both fixtures are little-endian, so nothing else
        // here would notice the big-endian arm disappearing.
        let text = b"a motorola-order tiff, every field byte-swapped";
        let tif = build_tiff(false, false, &zlib_compress(text), |_| {});

        let (framing, core) = unwrap(&tif).unwrap();
        assert_eq!(framing.container(), Some(Container::Tiff));
        assert_eq!(deflate_decompress(&core), text);
        assert_eq!(rewrap(&framing, &core).unwrap(), tif);
    }

    #[test]
    fn unwraps_a_tiff_whose_directory_precedes_the_strip() {
        // A TIFF written in a single pass puts its IFD right after the header and
        // the strip data after that, so the carrier starts well past offset 8 and
        // the first directory entry sits at 10. Both fixtures have it the other
        // way round, which leaves the offset-8 floor and the entry-bounds
        // arithmetic looking equally right whatever they compute.
        let text = b"strip data living after the directory, not before it";
        let tif = build_tiff(true, true, &zlib_compress(text), |_| {});

        let (framing, core) = unwrap(&tif).unwrap();
        assert_eq!(framing.container(), Some(Container::Tiff));
        assert_eq!(deflate_decompress(&core), text);
        assert_eq!(rewrap(&framing, &core).unwrap(), tif);
    }

    #[test]
    fn tiff_growth_slides_an_out_of_line_rational_value() {
        // A RATIONAL is eight bytes — a numerator and a denominator — so it
        // cannot fit the four-byte value field and the entry carries a pointer
        // instead. That pointer sits past the carrier, so growing the strip has
        // to move it with everything else.
        //
        // Whether an entry is a pointer at all is decided solely by its type's
        // size times its count. Get RATIONAL's size wrong and the entry reads as
        // holding its value inline: it is never collected as an offset, never
        // slid, and afterwards addresses whatever the growth pushed into its
        // place. Every entry in both fixtures is SHORT or LONG, so nothing else
        // here depends on the larger sizes being right.
        let text = b"a strip with a rational-valued tag stored after it";
        let rational = vec![0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let tif = build_tiff_with_outline(
            true,
            false,
            &zlib_compress(text),
            &[TiffOutOfLine {
                tag: 282, // XResolution
                typ: 5,   // RATIONAL
                count: 1,
                bytes: rational.clone(),
            }],
            |_| {},
        );

        let (framing, _core) = unwrap(&tif).unwrap();
        let grown = rewrap(&framing, &deflate_compress(&incompressible(300))).unwrap();

        let ifd = read_u32e(&grown, 4, true).unwrap() as usize;
        let n = read_u16e(&grown, ifd, true).unwrap() as usize;
        let at = (0..n)
            .map(|i| ifd + 2 + i * 12)
            .find(|&e| read_u16e(&grown, e, true) == Some(282))
            .and_then(|e| read_u32e(&grown, e + 8, true))
            .expect("the rational entry is still in the directory") as usize;

        assert_eq!(
            &grown[at..at + 8],
            &rational[..],
            "the entry's pointer must still address its own value"
        );
    }

    #[test]
    fn tiff_strip_offset_inside_the_header_is_rejected() {
        // The first 8 bytes are the header; a strip claiming to start inside them
        // is malformed, and the floor is what keeps the splice from cutting into
        // the byte-order mark.
        let tif = build_tiff(true, true, &zlib_compress(b"anything"), |e| e[1].value = 4);
        assert!(matches!(
            unwrap(&tif),
            Err(DeflateError::MalformedContainer)
        ));
    }

    #[test]
    fn tiff_with_an_empty_strip_array_is_rejected() {
        // Count zero on both arrays. Rejecting it is not merely tidy: strip 0 is
        // read as the carrier straight afterwards, so a directory that declares
        // no strips at all has to be stopped before that indexes into nothing.
        let tif = build_tiff(true, false, &zlib_compress(b"anything"), |e| {
            e[1].count = 0;
            e[2].count = 0;
        });
        assert!(matches!(
            unwrap(&tif),
            Err(DeflateError::MalformedContainer)
        ));
    }

    #[test]
    fn tiff_strip_offsets_of_the_wrong_type_are_rejected() {
        // Strip arrays are SHORT or LONG. This one says RATIONAL for the offsets
        // while the byte counts stay LONG, so only one of the two is wrong - the
        // check has to refuse on either, not just on both. The error must be the
        // unsupported-shape one, not whatever malformed-read happens downstream.
        let tif = build_tiff(true, false, &zlib_compress(b"anything"), |e| e[1].typ = 5);
        assert!(matches!(
            unwrap(&tif),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    const SAMPLE_MCA: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.mca"
    ));

    /// The stored record bytes of every present chunk of an Anvil region, keyed by
    /// index. Comparing these across a rewrap proves a bystander chunk was carried
    /// through untouched, wherever its sectors ended up (byte identity, so it does
    /// not depend on the carrier's synthetic core having a matching zlib checksum).
    fn mca_chunk_records(raw: &[u8]) -> std::collections::BTreeMap<usize, Vec<u8>> {
        let mut out = std::collections::BTreeMap::new();
        for i in 0..MCA_ENTRIES {
            let e = i * 4;
            let off = read_u24_be(raw, e).unwrap() as usize;
            let count = raw[e + 3];
            if off == 0 && count == 0 {
                continue;
            }
            let p = off * MCA_SECTOR;
            let length = read_u32_be(raw, p).unwrap() as usize;
            out.insert(i, raw[p..p + 4 + length].to_vec());
        }
        out
    }

    #[test]
    fn unwraps_a_real_mca() {
        let (framing, core) = unwrap(SAMPLE_MCA).unwrap();
        assert_eq!(framing.container(), Some(Container::Mca));
        // Same core → fits in place, padding re-zeroed identically: byte-for-byte.
        assert_eq!(rewrap(&framing, &core).unwrap(), SAMPLE_MCA);
        assert!(!core.is_empty());
    }

    #[test]
    fn mca_small_growth_stays_in_place() {
        // A modest grown core still fits the carrier's sector, so the file size and
        // every location entry are unchanged — only the carrier record is rewritten.
        let (framing, _core) = unwrap(SAMPLE_MCA).unwrap();
        let filler: Vec<u8> = (0..64u32)
            .map(|i| (i.wrapping_mul(97) >> 3) as u8)
            .collect();
        let grown = deflate_compress(&filler);

        let rewrapped = rewrap(&framing, &grown).unwrap();
        assert_eq!(
            rewrapped.len(),
            SAMPLE_MCA.len(),
            "in-place growth must not resize"
        );
        assert_eq!(
            &rewrapped[..4],
            &SAMPLE_MCA[..4],
            "carrier location entry unmoved"
        );

        let (framing2, core2) = unwrap(&rewrapped).unwrap();
        assert_eq!(framing2.container(), Some(Container::Mca));
        assert_eq!(core2, grown, "re-parse must recover the grown carrier core");
    }

    #[test]
    fn mca_large_growth_relocates_and_preserves_bystanders() {
        // A grown core larger than the carrier's one-sector allocation forces a
        // relocation: the carrier is appended at EOF, its old sectors zeroed, and its
        // location entry repointed. Every other chunk's content must survive.
        let before = mca_chunk_records(SAMPLE_MCA);
        let (framing, _core) = unwrap(SAMPLE_MCA).unwrap();
        // High-entropy (xorshift) bytes so DEFLATE cannot shrink them — the core then
        // exceeds the carrier's one 4 KiB sector and forces a relocation.
        let mut x: u32 = 0x1234_5678;
        let filler: Vec<u8> = (0..8192)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect();
        let grown = deflate_compress(&filler); // ~incompressible, > 4 KiB → cannot fit one sector
        assert!(
            grown.len() > MCA_SECTOR,
            "test needs a core larger than one sector"
        );

        let rewrapped = rewrap(&framing, &grown).unwrap();
        assert!(
            rewrapped.len() > SAMPLE_MCA.len(),
            "relocation must append sectors"
        );
        assert!(
            rewrapped.len().is_multiple_of(MCA_SECTOR),
            "still whole sectors"
        );

        let (framing2, core2) = unwrap(&rewrapped).unwrap();
        assert_eq!(framing2.container(), Some(Container::Mca));
        assert_eq!(
            core2, grown,
            "re-parse must recover the relocated carrier core"
        );

        // Exactly the sectors the record needs, no more: the appended allocation
        // is sized from the record total (length field + type byte + stream), and
        // an over-estimate would still round-trip while wasting whole sectors.
        assert_eq!(
            rewrapped.len(),
            SAMPLE_MCA.len() + (5 + grown.len()).div_ceil(MCA_SECTOR) * MCA_SECTOR,
            "the appended allocation must be exactly the sectors the record needs"
        );

        let after = mca_chunk_records(&rewrapped);
        for (idx, record) in &before {
            if *idx == 0 {
                continue; // the carrier itself changed
            }
            assert_eq!(
                after.get(idx),
                Some(record),
                "bystander chunk {idx} changed"
            );
        }
    }

    /// The carrier chunk's allocation in a region file: (record offset, sector
    /// count) read from location-table entry 0 (test helper).
    fn mca_carrier_allocation(raw: &[u8]) -> (usize, usize) {
        (
            read_u24_be(raw, 0).unwrap() as usize * MCA_SECTOR,
            raw[3] as usize,
        )
    }

    #[test]
    fn mca_shrinking_a_record_zeroes_the_rest_of_its_allocation() {
        // Grow the carrier past one sector, then shrink it back. It keeps the
        // larger allocation, so the bytes of the old record are still sitting
        // there and have to be cleared - the sector count says they are part of
        // this chunk, so stale zlib in the tail is not dead space, it is garbage
        // attributed to a live record.
        let (framing, _core) = unwrap(SAMPLE_MCA).unwrap();
        let grown_file = rewrap(&framing, &deflate_compress(&incompressible(8192))).unwrap();

        let (framing2, _) = unwrap(&grown_file).unwrap();
        let (_, sectors) = mca_carrier_allocation(&grown_file);
        assert!(
            sectors >= 2,
            "test needs a multi-sector allocation to shrink"
        );

        let shrunk = rewrap(&framing2, &deflate_compress(b"tiny")).unwrap();
        let (off, sectors) = mca_carrier_allocation(&shrunk);
        let record_end = off + 4 + read_u32_be(&shrunk, off).unwrap() as usize;
        let alloc_end = off + sectors * MCA_SECTOR;
        assert!(record_end <= alloc_end, "record must fit its allocation");
        assert!(
            shrunk[record_end..alloc_end].iter().all(|&b| b == 0),
            "the tail of a shrunk record's allocation must be zeroed, not left stale"
        );
    }

    #[test]
    fn mca_relocating_clears_the_whole_previous_allocation() {
        // Relocate twice. The second one is the interesting one: it vacates a
        // multi-sector allocation, so it distinguishes clearing the whole thing
        // from clearing just its first sector. Leftovers there would be read as
        // a live record by anything scanning sectors.
        let (framing, _core) = unwrap(SAMPLE_MCA).unwrap();
        let first = rewrap(&framing, &deflate_compress(&incompressible(8192))).unwrap();

        let (framing2, _) = unwrap(&first).unwrap();
        let (old_off, old_sectors) = mca_carrier_allocation(&first);
        assert!(
            old_sectors >= 2,
            "test needs a multi-sector allocation to free"
        );

        let second = rewrap(&framing2, &deflate_compress(&incompressible(24576))).unwrap();
        let (new_off, _) = mca_carrier_allocation(&second);
        assert_ne!(new_off, old_off, "the carrier should have relocated again");
        assert!(
            second[old_off..old_off + old_sectors * MCA_SECTOR]
                .iter()
                .all(|&b| b == 0),
            "every sector of the vacated allocation must be zeroed"
        );
    }

    /// An object to place in a built packfile (test helper).
    struct PackObject {
        /// 1 commit, 2 tree, 3 blob, 4 tag, 6 OFS_DELTA, 7 REF_DELTA — and 0 or 5,
        /// which are undefined and must be refused.
        typ: u8,
        /// The uncompressed payload. Its length drives the header varint, so a
        /// payload under 16 bytes yields a *single-byte* object header — which is
        /// the shape `sample.pack` never has and several rules turn on.
        payload: Vec<u8>,
        /// Raw base-distance varint bytes for an OFS_DELTA, written before the
        /// stream. Given raw so a test can choose one byte or several; the last
        /// must have its top bit clear.
        ofs_varint: Option<Vec<u8>>,
        /// 20-byte base name for a REF_DELTA.
        ref_base: Option<[u8; 20]>,
    }

    impl PackObject {
        fn plain(typ: u8, payload: &[u8]) -> Self {
            PackObject {
                typ,
                payload: payload.to_vec(),
                ofs_varint: None,
                ref_base: None,
            }
        }
    }

    /// Assemble a git packfile (test helper): `PACK`, version 2, the object
    /// count, each object's header varint and optional delta base followed by its
    /// zlib stream, then a real SHA-1 trailer over everything preceding.
    ///
    /// `sample.pack` is six commit/tree/blob objects with two-byte headers, so
    /// nothing in it reaches the delta arms, the base-distance varint loop, or
    /// the undefined-type rejection.
    fn build_pack(objects: &[PackObject]) -> Vec<u8> {
        let mut out = GIT_PACK_SIG.to_vec();
        out.extend_from_slice(&2u32.to_be_bytes());
        out.extend_from_slice(&(objects.len() as u32).to_be_bytes());

        for o in objects {
            // Header varint: the first byte carries the type in bits 4..6 and the
            // low four size bits, with the top bit marking continuation.
            let size = o.payload.len() as u64;
            let mut rest = size >> 4;
            let mut first = ((o.typ & 7) << 4) | (size & 0x0f) as u8;
            if rest != 0 {
                first |= 0x80;
            }
            out.push(first);
            while rest != 0 {
                let mut b = (rest & 0x7f) as u8;
                rest >>= 7;
                if rest != 0 {
                    b |= 0x80;
                }
                out.push(b);
            }

            if let Some(v) = &o.ofs_varint {
                out.extend_from_slice(v);
            }
            if let Some(name) = &o.ref_base {
                out.extend_from_slice(name);
            }
            out.extend_from_slice(&zlib_compress(&o.payload));
        }

        let digest = sha1(&out);
        out.extend_from_slice(&digest);
        out
    }

    /// A chunk to place in a built region file (test helper).
    struct McaChunk {
        /// Which of the 1024 location-table slots this chunk claims.
        index: usize,
        comptype: u8,
        data: Vec<u8>,
        /// Override the record's declared length; `None` writes the true one.
        declared_length: Option<u32>,
    }

    impl McaChunk {
        fn zlib(index: usize, payload: &[u8]) -> Self {
            McaChunk {
                index,
                comptype: MCA_COMP_ZLIB,
                data: zlib_compress(payload),
                declared_length: None,
            }
        }
    }

    /// Assemble an Anvil region (test helper): the location-table sector, the
    /// timestamp sector, then one sector-aligned record per chunk, in the order
    /// given. `sample.mca` is a single zlib chunk in slot 0 occupying one sector,
    /// so anything about slot ordering, record sizing, or a malformed table has
    /// to be built here.
    fn build_mca(chunks: &[McaChunk]) -> Vec<u8> {
        let mut out = vec![0u8; MCA_SECTOR * MCA_HEADER_SECTORS];
        for c in chunks {
            let start = out.len() / MCA_SECTOR;
            let length = c.declared_length.unwrap_or((c.data.len() + 1) as u32);
            out.extend_from_slice(&length.to_be_bytes());
            out.push(c.comptype);
            out.extend_from_slice(&c.data);
            let pad = (MCA_SECTOR - out.len() % MCA_SECTOR) % MCA_SECTOR;
            out.resize(out.len() + pad, 0);
            let sectors = out.len() / MCA_SECTOR - start;
            let e = c.index * 4;
            out[e..e + 3].copy_from_slice(&(start as u32).to_be_bytes()[1..]);
            out[e + 3] = sectors as u8;
        }
        out
    }

    /// A zlib stream of exactly `target` bytes (test helper). Sized by search:
    /// how far DEFLATE gets on a given input is not worth predicting, and the
    /// boundary being tested needs the length hit exactly.
    fn zlib_of_exact_len(target: usize) -> Vec<u8> {
        for n in target.saturating_sub(64)..target + 64 {
            let z = zlib_compress(&incompressible(n));
            if z.len() == target {
                return z;
            }
        }
        panic!("could not build a zlib stream of exactly {target} bytes");
    }

    #[test]
    fn a_single_sector_file_is_not_a_region() {
        // A region is at least its two header sectors. One sector cannot hold
        // even the location table, and every sector count derived below assumes
        // the header is there to be skipped over.
        let one = vec![0u8; MCA_SECTOR];
        assert_eq!(unwrap(&one).unwrap().0.container(), None);
    }

    #[test]
    fn region_with_a_chunk_past_the_end_is_not_detected() {
        // Detection is structural — there is no magic number to fall back on — so
        // a single entry pointing outside the file disqualifies the whole thing.
        // A file that is only partly self-consistent is not a region.
        let mut mca = build_mca(&[McaChunk::zlib(0, b"a chunk"), McaChunk::zlib(2, b"another")]);
        mca[4..7].copy_from_slice(&100u32.to_be_bytes()[1..]); // slot 1: far past EOF
        mca[7] = 2;
        assert_eq!(unwrap(&mca).unwrap().0.container(), None);
    }

    #[test]
    fn region_with_a_half_absent_entry_is_not_detected() {
        // "Absent" means offset *and* count are zero. An entry with one of them
        // set is not an absent chunk, it is a broken one — and reading it as
        // absent waves through a table that claims a chunk inside the header, or
        // one occupying no sectors at all.
        for (offset, count) in [(0u32, 3u8), (3, 0)] {
            let mut mca =
                build_mca(&[McaChunk::zlib(0, b"a chunk"), McaChunk::zlib(2, b"another")]);
            mca[4..7].copy_from_slice(&offset.to_be_bytes()[1..]);
            mca[7] = count;
            assert_eq!(
                unwrap(&mca).unwrap().0.container(),
                None,
                "offset {offset} with count {count} is a malformed entry, not an absent one"
            );
        }
    }

    #[test]
    fn region_skips_a_record_declaring_no_payload() {
        // The length field counts the compression-type byte, so 1 is the smallest
        // meaningful value and 0 would underflow the payload length. Such a
        // record is skipped and the next chunk becomes the carrier.
        let mut empty = McaChunk::zlib(0, b"never reached");
        empty.declared_length = Some(0);
        let mca = build_mca(&[empty, McaChunk::zlib(1, b"the carrier")]);

        let (framing, core) = unwrap(&mca).unwrap();
        assert_eq!(framing.container(), Some(Container::Mca));
        assert_eq!(deflate_decompress(&core), b"the carrier");
    }

    #[test]
    fn region_skips_a_record_overrunning_its_allocation() {
        // A length larger than the sectors reserved for it cannot be trusted —
        // following it reads past the allocation into whatever comes next. Skip
        // that chunk and carry on; the file is not thereby broken.
        let mut over = McaChunk::zlib(0, b"never reached");
        over.declared_length = Some((MCA_SECTOR * 2) as u32); // but only one sector allocated
        let mca = build_mca(&[over, McaChunk::zlib(1, b"the carrier")]);

        let (framing, core) = unwrap(&mca).unwrap();
        assert_eq!(framing.container(), Some(Container::Mca));
        assert_eq!(deflate_decompress(&core), b"the carrier");
    }

    #[test]
    fn region_accepts_a_record_that_exactly_fills_its_allocation() {
        // Ending flush with the sector boundary is a full allocation, not an
        // overrun: the 4-byte length plus the record is allowed to come to
        // exactly the sectors reserved. Refusing it would drop a chunk that is
        // merely packed tightly.
        let data = zlib_of_exact_len(MCA_SECTOR - 5);
        let mca = build_mca(&[McaChunk {
            index: 0,
            comptype: MCA_COMP_ZLIB,
            data,
            declared_length: None,
        }]);
        assert_eq!(
            mca.len(),
            MCA_SECTOR * 3,
            "premise: the record fills exactly one sector past the header"
        );

        let (framing, core) = unwrap(&mca).unwrap();
        assert_eq!(framing.container(), Some(Container::Mca));
        assert_eq!(rewrap(&framing, &core).unwrap(), mca);
    }

    #[test]
    fn relocating_repoints_only_the_carriers_own_location_entry() {
        // The carrier is slot 7, not slot 0, so an entry position that is derived
        // wrongly from the slot index stops coinciding with the right answer.
        // Growing it past its allocation forces a relocation, and exactly one
        // entry — its own — may change.
        let mca = build_mca(&[McaChunk::zlib(7, b"the carrier")]);
        let (framing, _core) = unwrap(&mca).unwrap();

        let grown = rewrap(&framing, &deflate_compress(&incompressible(8192))).unwrap();
        assert!(grown.len() > mca.len(), "premise: the record relocated");
        assert_ne!(
            grown[28..32],
            mca[28..32],
            "the carrier's own entry must be repointed"
        );
        for i in 0..MCA_ENTRIES {
            if i == 7 {
                continue;
            }
            assert_eq!(
                grown[i * 4..i * 4 + 4],
                mca[i * 4..i * 4 + 4],
                "entry {i} belongs to another chunk and must not move"
            );
        }
    }

    #[test]
    fn mca_overlapping_chunks_are_not_detected() {
        // Point two location entries at the same sector: a real region never does,
        // so the structural detector must decline (it falls through to a bare stream).
        let mut mca = SAMPLE_MCA.to_vec();
        let off0 = read_u24_be(&mca, 0).unwrap();
        let cnt0 = mca[3];
        write_u24_be(&mut mca, 4, off0).unwrap(); // entry 1 now overlaps entry 0
        mca[7] = cnt0;
        assert_ne!(unwrap(&mca).unwrap().0.container(), Some(Container::Mca));
    }

    const SAMPLE_PACK: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.pack"
    ));

    #[test]
    fn sha1_matches_known_answers() {
        // FIPS 180-4 / RFC 3174 test vectors.
        assert_eq!(sha1(b""), hex20("da39a3ee5e6b4b0d3255bfef95601890afd80709"),);
        assert_eq!(
            sha1(b"abc"),
            hex20("a9993e364706816aba3e25717850c26c9cd0d89d"),
        );
        assert_eq!(
            sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            hex20("84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
        );
    }

    fn hex20(s: &str) -> [u8; 20] {
        let mut out = [0u8; 20];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn unwraps_a_pack_whose_object_header_is_a_single_byte() {
        // An object smaller than 16 bytes needs no continuation byte, so its
        // whole header is one byte and the type nibble occupies the low bits of
        // `c >> 4`. Every object in the fixture has a two-byte header, where the
        // continuation flag sits above the type bits and pads them out — which
        // makes several different ways of extracting the type agree, and hides
        // an advance past the header that never happens.
        //
        // Type 1 specifically: it is the value whose neighbours under a bad mask
        // are the delta types, so getting the extraction wrong lands somewhere
        // that behaves differently rather than on the default arm.
        let pack = build_pack(&[
            PackObject::plain(1, b"tiny"),
            PackObject::plain(3, b"the carrier"),
        ]);

        let (framing, core) = unwrap(&pack).unwrap();
        assert_eq!(framing.container(), Some(Container::GitPack));
        assert_eq!(deflate_decompress(&core), b"the carrier");
        assert_eq!(rewrap(&framing, &core).unwrap(), pack);
    }

    #[test]
    fn unwraps_a_pack_containing_an_ofs_delta_object() {
        // OFS_DELTA writes a base-distance varint between the header and the
        // stream, which has to be walked before the stream can be measured. The
        // varint here is deliberately two bytes: with one byte the continuation
        // loop runs a single time and its break condition never has to be right.
        let mut delta = PackObject::plain(6, b"a delta payload");
        delta.ofs_varint = Some(vec![0x81, 0x02]);
        let pack = build_pack(&[
            PackObject::plain(3, b"a base object"),
            delta,
            PackObject::plain(3, b"the carrier"),
        ]);

        let (framing, core) = unwrap(&pack).unwrap();
        assert_eq!(framing.container(), Some(Container::GitPack));
        assert_eq!(deflate_decompress(&core), b"the carrier");
        assert_eq!(rewrap(&framing, &core).unwrap(), pack);
    }

    #[test]
    fn unwraps_a_pack_containing_a_ref_delta_object() {
        // REF_DELTA names its base with 20 raw bytes instead of a varint. Those
        // bytes are arbitrary and will not parse as anything, so skipping
        // precisely them is the only way the walk stays aligned.
        let mut delta = PackObject::plain(7, b"another delta payload");
        delta.ref_base = Some([0xab; 20]);
        let pack = build_pack(&[delta, PackObject::plain(3, b"the carrier")]);

        let (framing, core) = unwrap(&pack).unwrap();
        assert_eq!(framing.container(), Some(Container::GitPack));
        assert_eq!(deflate_decompress(&core), b"the carrier");
        assert_eq!(rewrap(&framing, &core).unwrap(), pack);
    }

    #[test]
    fn pack_with_an_undefined_object_type_is_rejected() {
        // Types 0 and 5 are not assigned. Nothing else marks them out: these
        // objects carry no delta base, so their streams sit exactly where a
        // plain object's would and the walk would sail through to the trailer.
        // Refusing them is a decision about the type, not a parse failure.
        for typ in [0u8, 5] {
            let pack = build_pack(&[
                PackObject::plain(typ, b"an object of no known type"),
                PackObject::plain(3, b"the carrier"),
            ]);
            assert!(
                matches!(unwrap(&pack), Err(DeflateError::MalformedContainer)),
                "object type {typ} is undefined and must be refused"
            );
        }
    }

    #[test]
    fn unwraps_a_real_git_pack() {
        let (framing, core) = unwrap(SAMPLE_PACK).unwrap();
        assert_eq!(framing.container(), Some(Container::GitPack));
        // Same core → prefix and zlib bracket unchanged, and the recomputed SHA-1
        // equals the original trailer: byte-for-byte.
        assert_eq!(rewrap(&framing, &core).unwrap(), SAMPLE_PACK);
        assert!(!core.is_empty());
    }

    #[test]
    fn git_pack_growth_recomputes_a_valid_trailer() {
        // Grow the last object; the re-parse must recover the grown core, and the
        // 20-byte trailer must be the SHA-1 of everything before it.
        let (framing, _core) = unwrap(SAMPLE_PACK).unwrap();
        let filler: Vec<u8> = (0..200u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
            .collect();
        let grown = deflate_compress(&filler);

        let rewrapped = rewrap(&framing, &grown).unwrap();
        let split = rewrapped.len() - GIT_PACK_TRAILER;
        assert_eq!(
            &rewrapped[split..],
            &sha1(&rewrapped[..split]),
            "trailer must be the SHA-1 of the new pack body",
        );
        let (framing2, core2) = unwrap(&rewrapped).unwrap();
        assert_eq!(framing2.container(), Some(Container::GitPack));
        assert_eq!(core2, grown, "re-parse must recover the grown carrier core");
    }

    #[test]
    fn git_pack_unsupported_version_is_rejected() {
        let mut pack = SAMPLE_PACK.to_vec();
        pack[4..8].copy_from_slice(&4u32.to_be_bytes()); // version 4
        assert!(matches!(
            unwrap(&pack),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn woff_with_no_compressed_table_is_rejected() {
        // Mark every table stored (compLength == origLength): nothing to wedge.
        let mut woff = SAMPLE_WOFF.to_vec();
        let n = u16::from_be_bytes([woff[12], woff[13]]) as usize;
        for i in 0..n {
            let entry = 44 + i * 20;
            let orig = woff[entry + 12..entry + 16].to_vec();
            woff[entry + 8..entry + 12].copy_from_slice(&orig);
        }
        assert!(matches!(
            unwrap(&woff),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn unwrap_gathers_a_multi_idat_run() {
        let raw = b"a longer image so the pixel stream spans several IDAT chunks".repeat(4);
        let png = make_png(&raw, 4);
        let (framing, core) = unwrap(&png).unwrap();
        assert_eq!(framing.container(), Some(Container::Png));
        // Re-sealing the untouched core reproduces the same pixels.
        let rebuilt = rewrap(&framing, &core).unwrap();
        assert_eq!(zlib_decompress(&concat_idat(&rebuilt)), raw);
    }

    #[test]
    fn png_with_no_idat_is_rejected() {
        let mut png = PNG_SIGNATURE.to_vec();
        test_chunk(&mut png, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        test_chunk(&mut png, b"IEND", &[]);
        assert!(matches!(
            unwrap(&png),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn a_bare_png_signature_is_a_png_with_no_image_data() {
        // Eight bytes is exactly the signature and no chunks. That is a PNG — it
        // says so — and the right answer is that it carries no IDAT, not that it
        // is some other kind of file. The length guard has to admit it so the
        // chunk walk can reach that conclusion.
        assert!(
            matches!(
                unwrap(&PNG_SIGNATURE),
                Err(DeflateError::UnsupportedContainer(_))
            ),
            "a signature with no chunks is a PNG we cannot wedge, not a non-PNG"
        );
    }

    #[test]
    fn png_with_non_contiguous_idat_is_rejected() {
        let z = zlib_compress(b"some pixels");
        let (a, b) = z.split_at(z.len() / 2);
        let mut png = PNG_SIGNATURE.to_vec();
        test_chunk(&mut png, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]);
        test_chunk(&mut png, b"IDAT", a);
        test_chunk(&mut png, b"tEXt", b"an interloper between IDATs");
        test_chunk(&mut png, b"IDAT", b);
        test_chunk(&mut png, b"IEND", &[]);
        assert!(matches!(
            unwrap(&png),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    const MULTI_ZIP: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/multi.zip"
    ));
    const STORED_ONLY_ZIP: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/stored_only.zip"
    ));
    const STREAMED_ZIP: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/streamed.zip"
    ));

    fn deflate_decompress(raw_deflate: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(raw_deflate)
            .read_to_end(&mut out)
            .expect("valid raw deflate");
        out
    }

    #[test]
    fn unwraps_the_first_deflate_entry_as_the_carrier() {
        let (framing, core) = unwrap(MULTI_ZIP).unwrap();
        assert_eq!(framing.container(), Some(Container::Zip));
        // The carrier is a.txt (first DEFLATE entry); its core inflates to it.
        assert_eq!(deflate_decompress(&core), b"aaaa".repeat(200));
    }

    #[test]
    fn zip_rewrap_with_the_same_core_is_byte_identical() {
        // A wedge that changes nothing (delta 0) writes back every field unchanged,
        // so the archive is reproduced exactly.
        for zip in [MULTI_ZIP, STREAMED_ZIP] {
            let (framing, core) = unwrap(zip).unwrap();
            assert_eq!(rewrap(&framing, &core).unwrap(), zip);
        }
    }

    #[test]
    fn zip_growth_keeps_the_archive_self_consistent() {
        // Grow the carrier and re-parse: finding the (grown) carrier data intact
        // proves the compressed-size and following-offset fixups agree.
        for zip in [MULTI_ZIP, STREAMED_ZIP] {
            let (framing, core) = unwrap(zip).unwrap();
            let mut grown = core.clone();
            grown.extend_from_slice(&[0x41; 64]); // benign filler, no ZIP signatures
            let rewrapped = rewrap(&framing, &grown).unwrap();

            let (framing2, core2) = unwrap(&rewrapped).unwrap();
            assert_eq!(framing2.container(), Some(Container::Zip));
            assert_eq!(core2, grown, "re-parse must recover the grown carrier data");
        }
    }

    #[test]
    fn zip_with_no_deflate_entry_is_rejected() {
        assert!(matches!(
            unwrap(STORED_ONLY_ZIP),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn zip_with_an_encrypted_carrier_is_rejected() {
        // Set the encryption bit (general-purpose flag bit 0) in the first central
        // directory header's flag field, then confirm the carrier is refused.
        let mut zip = MULTI_ZIP.to_vec();
        let cd = find_subslice(&zip, &ZIP_CD_SIG).expect("central directory present");
        zip[cd + 8] |= 0x01;
        assert!(matches!(
            unwrap(&zip),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn zip_with_carrier_data_overrunning_the_directory_is_rejected() {
        // A carrier whose declared compressed size runs past the central directory
        // is malformed. unwrap must reject it, not underflow when converting the
        // directory field positions to suffix-relative ones (a fuzzer-found crash).
        let mut zip = MULTI_ZIP.to_vec();
        let cd = find_subslice(&zip, &ZIP_CD_SIG).expect("central directory present");
        // Large, but not the ZIP64 sentinel (which has its own rejection path).
        zip[cd + 20..cd + 24].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        assert!(matches!(
            unwrap(&zip),
            Err(DeflateError::MalformedContainer)
        ));
    }

    #[test]
    fn zip_with_a_zip64_sentinel_size_is_rejected() {
        // A 0xFFFFFFFF compressed size, uncompressed size, or local-header offset
        // in the central directory means the real value lives in a ZIP64 extra
        // field we do not rewrite. Any one of the three on its own is enough to
        // disqualify the archive, so each is checked separately - a parser that
        // only rejected the combination would pass a one-field test.
        for (field, offset) in [
            ("compressed size", 20),
            ("uncompressed size", 24),
            ("local header offset", 42),
        ] {
            let mut zip = MULTI_ZIP.to_vec();
            let cd = find_subslice(&zip, &ZIP_CD_SIG).expect("central directory present");
            zip[cd + offset..cd + offset + 4].copy_from_slice(&ZIP64_SENTINEL.to_le_bytes());
            assert!(
                matches!(unwrap(&zip), Err(DeflateError::UnsupportedContainer(_))),
                "a ZIP64 sentinel in the {field} should be refused as unsupported"
            );
        }
    }

    #[test]
    fn zip_with_a_zip64_locator_is_rejected() {
        // A ZIP64 end-of-central-directory locator sits in the 20 bytes directly
        // before the EOCD. Splice one in: the archive is otherwise untouched (the
        // insert is after the central directory, so no offset in it moves), but
        // its presence means 64-bit fields we do not synthesize.
        let mut zip = MULTI_ZIP.to_vec();
        let eocd = find_subslice(&zip, &ZIP_EOCD_SIG).expect("EOCD present");
        let mut locator = ZIP_ZIP64_LOCATOR_SIG.to_vec();
        locator.extend_from_slice(&0u32.to_le_bytes()); // disk with the ZIP64 EOCD
        locator.extend_from_slice(&0u64.to_le_bytes()); // its relative offset
        locator.extend_from_slice(&1u32.to_le_bytes()); // total disks
        assert_eq!(locator.len(), 20);
        zip.splice(eocd..eocd, locator);
        assert!(matches!(
            unwrap(&zip),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    /// Assemble a ZIP from scratch (test helper). Stock zip tools leave the extra
    /// and comment fields empty and put the carrier first, which leaves the
    /// parser's header arithmetic and its `data_end == cd_offset` boundary
    /// unexercised - this builder is how those get filled in.
    struct TestEntry {
        name: &'static [u8],
        method: u16,
        data: Vec<u8>,
        uncompressed: Vec<u8>,
        local_extra: Vec<u8>,
        cd_extra: Vec<u8>,
        cd_comment: Vec<u8>,
    }

    impl TestEntry {
        /// A DEFLATE entry, i.e. a candidate carrier.
        fn deflated(name: &'static [u8], uncompressed: &[u8]) -> Self {
            TestEntry {
                name,
                method: ZIP_METHOD_DEFLATE,
                data: deflate_compress(uncompressed),
                uncompressed: uncompressed.to_vec(),
                local_extra: Vec::new(),
                cd_extra: Vec::new(),
                cd_comment: Vec::new(),
            }
        }

        /// A stored entry, which `unwrap_zip` walks past without taking as carrier.
        fn stored(name: &'static [u8], uncompressed: &[u8]) -> Self {
            TestEntry {
                name,
                method: 0,
                data: uncompressed.to_vec(),
                uncompressed: uncompressed.to_vec(),
                local_extra: Vec::new(),
                cd_extra: Vec::new(),
                cd_comment: Vec::new(),
            }
        }
    }

    fn build_zip(entries: &[TestEntry]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut local_offsets = Vec::new();

        for e in entries {
            local_offsets.push(out.len());
            out.extend_from_slice(&ZIP_LOCAL_SIG);
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&e.method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc32(&[&e.uncompressed]).to_le_bytes());
            out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.uncompressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(e.local_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(e.name);
            out.extend_from_slice(&e.local_extra);
            out.extend_from_slice(&e.data);
        }

        let cd_offset = out.len();
        for (e, &local_offset) in entries.iter().zip(&local_offsets) {
            out.extend_from_slice(&ZIP_CD_SIG);
            out.extend_from_slice(&20u16.to_le_bytes()); // version made by
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&e.method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc32(&[&e.uncompressed]).to_le_bytes());
            out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.uncompressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&(e.cd_extra.len() as u16).to_le_bytes());
            out.extend_from_slice(&(e.cd_comment.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            out.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
            out.extend_from_slice(&0u32.to_le_bytes()); // external attributes
            out.extend_from_slice(&(local_offset as u32).to_le_bytes());
            out.extend_from_slice(e.name);
            out.extend_from_slice(&e.cd_extra);
            out.extend_from_slice(&e.cd_comment);
        }
        let cd_size = out.len() - cd_offset;

        out.extend_from_slice(&ZIP_EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes()); // this disk
        out.extend_from_slice(&0u16.to_le_bytes()); // disk with the CD
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd_size as u32).to_le_bytes());
        out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // archive comment length
        out
    }

    /// Append an archive comment to a ZIP that has none (test helper), fixing up
    /// the EOCD's comment-length field so the record still describes the file.
    fn zip_with_archive_comment(zip: &[u8], comment: &[u8]) -> Vec<u8> {
        let mut out = zip.to_vec();
        let eocd = out.len() - 22; // no comment yet, so the EOCD is the last 22 bytes
        out[eocd + 20..eocd + 22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        out.extend_from_slice(comment);
        out
    }

    #[test]
    fn zip_with_a_trailing_archive_comment_is_still_found() {
        // A comment pushes the EOCD off the end of the file, so it has to be
        // scanned for rather than read at a fixed offset. Every ZIP here and in
        // the fixtures has an empty comment, which puts the EOCD at exactly
        // `len - 22` — found on the first look, so the scan loop has never run a
        // second iteration and the comment-length term has always been zero.
        let payload = b"the carrier of a commented archive".repeat(4);
        let base = build_zip(&[TestEntry::deflated(b"only.txt", &payload)]);
        let zip = zip_with_archive_comment(&base, b"a trailing archive comment");

        let (framing, core) = unwrap(&zip).unwrap();
        assert_eq!(framing.container(), Some(Container::Zip));
        assert_eq!(deflate_decompress(&core), payload);
        assert_eq!(rewrap(&framing, &core).unwrap(), zip);
    }

    #[test]
    fn zip_whose_comment_length_disagrees_with_the_trailing_bytes_is_refused() {
        // The record is only the real EOCD if its declared comment length
        // accounts for exactly the bytes that follow it. That test is what stops
        // a `PK\x05\x06` occurring inside a comment — or inside compressed data —
        // from being taken for the record; without it the scan stops at the first
        // signature it sees.
        let payload = b"a carrier".repeat(4);
        let base = build_zip(&[TestEntry::deflated(b"only.txt", &payload)]);
        let mut zip = zip_with_archive_comment(&base, b"a trailing archive comment");
        let eocd = zip.len() - 22 - "a trailing archive comment".len();
        zip[eocd + 20..eocd + 22].copy_from_slice(&7u16.to_le_bytes()); // not the real length

        assert!(
            matches!(unwrap(&zip), Err(DeflateError::MalformedContainer)),
            "a record whose comment length does not reach the end of the file is not the EOCD"
        );
    }

    #[test]
    fn zip_whose_carrier_data_ends_exactly_at_the_directory_is_accepted() {
        // The single-entry case, which is also the most common ZIP there is: the
        // one entry's data runs right up to the central directory, so
        // `data_end == cd_offset`. That is well-formed, not an overrun - the
        // bound is `>`, and tightening it to `>=` would reject ordinary archives.
        let payload = b"the only entry in the archive".repeat(4);
        let zip = build_zip(&[TestEntry::deflated(b"only.txt", &payload)]);

        let cd_offset = read_u32_le(&zip, find_eocd(&zip).unwrap() + 16).unwrap() as usize;
        let (framing, core) = unwrap(&zip).unwrap();
        assert_eq!(framing.container(), Some(Container::Zip));
        assert_eq!(deflate_decompress(&core), payload);
        // The premise of the test: the carrier really does abut the directory.
        let Kind::Zip { ref prefix, .. } = framing.kind else {
            panic!("expected ZIP framing");
        };
        assert_eq!(prefix.len() + core.len(), cd_offset);
        assert_eq!(rewrap(&framing, &core).unwrap(), zip);
    }

    #[test]
    fn zip_whose_directory_walk_reaches_the_end_is_rejected() {
        // Each step of the central-directory walk is sized by the record's own
        // declared field lengths, so a record can claim to run to or past EOF.
        // Both are corrupt, and the boundary between them is not the interesting
        // line: `find_eocd` only matched an EOCD in the last 22 bytes, so a
        // record reaching the end at all has swallowed it. Stopping exactly on
        // the end is not "just fits", which is why the bound is `>=`.
        let payload = b"the only entry in the archive".repeat(4);
        let zip = build_zip(&[TestEntry::deflated(b"only.txt", &payload)]);
        let cd = read_u32_le(&zip, find_eocd(&zip).unwrap() + 16).unwrap() as usize;

        // Untouched, the walk steps off the record onto the EOCD, short of the end.
        assert!(unwrap(&zip).is_ok(), "the unmodified archive should parse");

        // With no extra and no comment the stride is just `46 + name_len`, so this
        // is exactly the length that lands the next step on `bytes.len()`.
        let lands_on_end = zip.len() - cd - 46;
        for (case, name_len) in [("exactly at", lands_on_end), ("past", lands_on_end + 40)] {
            let mut z = zip.clone();
            z[cd + 28..cd + 30].copy_from_slice(&(name_len as u16).to_le_bytes());
            assert!(
                matches!(unwrap(&z), Err(DeflateError::MalformedContainer)),
                "a directory record ending {case} the end of the archive should be refused"
            );
        }
    }

    #[test]
    fn zip_with_padded_headers_is_walked_field_by_field() {
        // Every variable-length header field non-zero and all distinct, so any
        // mis-summed stride lands somewhere wrong. The stored entry comes first
        // and the carrier second: if the walk mis-steps over entry one's central
        // directory record it never reaches the DEFLATE entry, and unwrap fails
        // outright rather than quietly picking up the wrong bytes.
        let payload = b"carrier payload, second entry".repeat(4);
        let mut stored = TestEntry::stored(b"first", b"not deflated");
        stored.cd_extra = vec![0xaa; 4];
        stored.cd_comment = vec![b'#'; 3];
        let mut carrier = TestEntry::deflated(b"second.txt", &payload);
        carrier.local_extra = vec![0xbb; 6];
        carrier.cd_extra = vec![0xcc; 5];
        carrier.cd_comment = vec![b'!'; 7];
        let zip = build_zip(&[stored, carrier]);

        let (framing, core) = unwrap(&zip).unwrap();
        assert_eq!(framing.container(), Some(Container::Zip));
        assert_eq!(
            deflate_decompress(&core),
            payload,
            "the carrier's data must be located past its local extra field"
        );
        assert_eq!(rewrap(&framing, &core).unwrap(), zip);
    }

    /// Assemble a gzip container by hand (test helper), returning it alongside the
    /// DEFLATE core it should peel down to. `header_extras` is whatever the FLG
    /// bits call for, appended after the 10-byte fixed header. The OS byte is
    /// 0xff rather than 0 so that a read which slips one byte backwards off a
    /// header field lands on a distinguishable value.
    fn build_gzip(flg: u8, header_extras: &[u8], uncompressed: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let core = deflate_compress(uncompressed);
        let mut out = vec![0x1f, 0x8b, 0x08, flg, 0, 0, 0, 0, 0, 0xff];
        out.extend_from_slice(header_extras);
        out.extend_from_slice(&core);
        out.extend_from_slice(&crc32(&[uncompressed]).to_le_bytes());
        out.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
        (out, core)
    }

    #[test]
    fn gzip_with_an_extra_field_skips_exactly_xlen_bytes() {
        // FEXTRA's XLEN is little-endian across two bytes. Both bytes are
        // non-zero and different, and XLEN exceeds 255, so a misread of either
        // half - wrong byte, wrong shift direction, wrong combining operator -
        // gives a different length and the core comes out wrong or out of range.
        let extra_len = 0x0102usize; // low byte 0x02, high byte 0x01
        let mut extras = vec![0x02, 0x01];
        extras.extend(std::iter::repeat_n(0x5a, extra_len));
        let (gz, expected_core) = build_gzip(0x04, &extras, b"gzip with an extra field");

        let (framing, core) = unwrap(&gz).unwrap();
        assert_eq!(framing.container(), Some(Container::Gzip));
        assert_eq!(core, expected_core);
        let Kind::Linear { ref header, .. } = framing.kind else {
            panic!("expected linear framing");
        };
        assert_eq!(
            header.len(),
            10 + 2 + extra_len,
            "header is the fixed 10 bytes, the 2-byte XLEN, then XLEN bytes"
        );
        assert_eq!(rewrap(&framing, &core).unwrap(), gz);
    }

    #[test]
    fn gzip_with_a_header_crc_skips_exactly_two_bytes() {
        // FHCRC appends a 2-byte CRC-16 of the header. Skipping any other amount
        // leaves header bytes in the core or eats into the DEFLATE stream.
        let (gz, expected_core) = build_gzip(0x02, &[0xab, 0xcd], b"gzip with a header crc");

        let (framing, core) = unwrap(&gz).unwrap();
        assert_eq!(framing.container(), Some(Container::Gzip));
        assert_eq!(core, expected_core);
        let Kind::Linear { ref header, .. } = framing.kind else {
            panic!("expected linear framing");
        };
        assert_eq!(header.len(), 12);
        assert_eq!(rewrap(&framing, &core).unwrap(), gz);
    }

    #[test]
    fn gzip_with_a_name_and_comment_skips_both_nul_terminated_fields() {
        // FNAME and FCOMMENT are NUL-terminated strings with no declared length,
        // so the only way past them is to find the terminator and step over it.
        // Every other gzip test here uses fixed-width header fields, which leaves
        // that scan reachable only by a property test wandering into a file that
        // happens to set these flags — caught by luck on some runs and not on
        // others. Both fields at once, and both long enough that a scan running
        // backwards from the wrong base underflows rather than quietly landing
        // somewhere plausible.
        let name = b"a-long-original-file-name.txt\0";
        let comment = b"a comment describing the file\0";
        let mut extras = name.to_vec();
        extras.extend_from_slice(comment);
        let (gz, expected_core) =
            build_gzip(0x08 | 0x10, &extras, b"gzip carrying a name and a comment");

        let (framing, core) = unwrap(&gz).unwrap();
        assert_eq!(framing.container(), Some(Container::Gzip));
        assert_eq!(core, expected_core);
        let Kind::Linear { ref header, .. } = framing.kind else {
            panic!("expected linear framing");
        };
        assert_eq!(
            header.len(),
            10 + name.len() + comment.len(),
            "header is the fixed 10 bytes plus both NUL-terminated fields, terminators included"
        );
        assert_eq!(rewrap(&framing, &core).unwrap(), gz);
    }

    #[test]
    fn gzip_with_an_unterminated_name_is_rejected() {
        // A NUL-terminated field with no NUL runs off the end of the file. There
        // is no length to fall back on, so this is malformed — not a field that
        // is empty, and not one that ends wherever the header happens to stop.
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 0xff];
        gz.extend_from_slice(&[b'x'; 40]); // FNAME, and not a zero byte anywhere
        assert!(matches!(unwrap(&gz), Err(DeflateError::MalformedContainer)));
    }

    #[test]
    fn a_lone_gzip_first_magic_byte_is_not_a_gzip() {
        // Both magic bytes have to match. 0x1f followed by something other than
        // 0x8b is not a gzip at all, so it falls through to bare - it is not a
        // gzip to be validated, which would mean judging it by its third byte.
        let not_gzip = [
            0x1f, 0x99, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let (framing, core) = unwrap(&not_gzip).unwrap();
        assert_eq!(framing.container(), None);
        assert_eq!(core, not_gzip);
    }

    /// First index where `needle` occurs in `haystack` (test helper).
    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    const SAMPLE_PDF: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/sample.pdf"
    ));

    /// Raw-DEFLATE-compress `data` with stock zlib — a valid, differently-sized
    /// core to stand in for a wedge in the growth test.
    fn deflate_compress(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn unwraps_the_first_flate_stream_of_a_pdf() {
        let (framing, core) = unwrap(SAMPLE_PDF).unwrap();
        assert_eq!(framing.container(), Some(Container::Pdf));
        // The carrier is object 4's content stream.
        let expected = b"BT /F1 12 Tf 20 100 Td (Hello wedge) Tj ET\n".repeat(3);
        assert_eq!(deflate_decompress(&core), expected);
    }

    #[test]
    fn pdf_rewrap_with_the_same_core_is_byte_identical() {
        let (framing, core) = unwrap(SAMPLE_PDF).unwrap();
        assert_eq!(rewrap(&framing, &core).unwrap(), SAMPLE_PDF);
    }

    /// Assemble a PDF from object bodies (test helper), numbering them from 1 and
    /// emitting a correct classic xref table and `startxref`. The fixture on disk
    /// is one fixed shape; the parser's stream-scanning rules need documents that
    /// vary — an unusable first stream, a CRLF keyword, a lone CR.
    fn build_pdf(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_at = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// The three structural objects every `build_pdf` document opens with.
    fn pdf_preamble() -> Vec<Vec<u8>> {
        vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>".to_vec(),
        ]
    }

    /// A `/FlateDecode` stream object body. `length` is written into the dict
    /// verbatim so a test can give an indirect reference instead of an integer,
    /// and `eol` is what follows the `stream` keyword.
    fn pdf_stream_object(length: &str, eol: &[u8], data: &[u8]) -> Vec<u8> {
        let mut o = format!("<< /Length {length} /Filter /FlateDecode >>\nstream").into_bytes();
        o.extend_from_slice(eol);
        o.extend_from_slice(data);
        o.extend_from_slice(b"\nendstream");
        o
    }

    #[test]
    fn pdf_with_an_indirect_length_falls_through_to_the_next_stream() {
        // `/Length <n> 0 R` points at object <n> for its value, which we do not
        // follow — so that stream cannot be measured and is not a candidate. The
        // scan has to carry on to the next one rather than stop at the first
        // `/FlateDecode` it sees, and it has to tell an indirect reference from a
        // direct integer: both start with digits, and only the trailing `0 R`
        // says which it is.
        //
        // The object number is deliberately the stream's own byte length. Give it
        // any other value and this document stops discriminating: a parser that
        // misreads the reference as a direct length gets a wrong byte count, the
        // zlib check rejects the slice, and the stream is passed over anyway —
        // the right outcome for the wrong reason. Matching the two means a
        // misread produces a *valid* stream, so adopting the wrong carrier is the
        // only way to be wrong here.
        let skipped = zlib_compress(b"reached only by following an indirect /Length");
        let carried = zlib_compress(b"the carrier: a direct /Length names its own bytes");
        let mut objects = pdf_preamble();
        objects.push(pdf_stream_object(
            &format!("{} 0 R", skipped.len()),
            b"\n",
            &skipped,
        ));
        objects.push(pdf_stream_object(
            &carried.len().to_string(),
            b"\n",
            &carried,
        ));
        let pdf = build_pdf(&objects);

        let (framing, core) = unwrap(&pdf).unwrap();
        assert_eq!(framing.container(), Some(Container::Pdf));
        assert_eq!(
            deflate_decompress(&core),
            b"the carrier: a direct /Length names its own bytes",
            "the indirect-length stream must be passed over, not adopted"
        );
        assert_eq!(rewrap(&framing, &core).unwrap(), pdf);
    }

    #[test]
    fn pdf_carrier_whose_stream_keyword_ends_crlf_is_found() {
        // `stream` may be followed by CRLF as well as a bare LF, and the data
        // begins after whichever one it is. A byte either way and the zlib check
        // fails, which reads not as a bad offset but as the document having no
        // wedgeable stream at all.
        let data = zlib_compress(b"a carrier whose stream keyword ends with CRLF");
        let mut objects = pdf_preamble();
        objects.push(pdf_stream_object(&data.len().to_string(), b"\r\n", &data));
        let pdf = build_pdf(&objects);

        let (framing, core) = unwrap(&pdf).unwrap();
        assert_eq!(framing.container(), Some(Container::Pdf));
        assert_eq!(
            deflate_decompress(&core),
            b"a carrier whose stream keyword ends with CRLF"
        );
        assert_eq!(rewrap(&framing, &core).unwrap(), pdf);
    }

    #[test]
    fn pdf_stream_keyword_followed_by_a_lone_cr_is_not_a_carrier() {
        // PDF permits LF or CRLF after `stream`, never a lone CR. This document
        // is built so that being lax about it actually costs something: one
        // filler byte sits where the LF would be, so the CRLF data offset lands
        // exactly on a valid zlib stream of the declared length. A parser that
        // stops checking for the LF finds a carrier here; there is not one.
        let data = zlib_compress(b"not reachable through a bare CR");
        let mut body = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\r",
            data.len()
        )
        .into_bytes();
        body.push(b'!');
        body.extend_from_slice(&data);
        body.extend_from_slice(b"\nendstream");
        let mut objects = pdf_preamble();
        objects.push(body);
        let pdf = build_pdf(&objects);

        assert!(
            matches!(unwrap(&pdf), Err(DeflateError::UnsupportedContainer(_))),
            "a lone CR is not a stream end-of-line, so this PDF has no carrier"
        );
    }

    /// Walk a classic cross-reference table and check every in-use entry still
    /// points at the object it claims, and that `startxref` still points at the
    /// table (test helper).
    ///
    /// Re-parsing a rewrapped PDF does not depend on any of this - `unwrap` finds
    /// the carrier by scanning for the stream - so without an explicit check the
    /// xref fixups can be wrong in every entry and nothing notices.
    fn pdf_xref_points_at_its_objects(pdf: &[u8]) -> bool {
        // `?` bails to None on anything unparseable, which `== Some(true)` then
        // reports as "not consistent" - a shift wrong enough to wreck the table's
        // structure fails the same as one that merely mis-aims every entry.
        fn check(pdf: &[u8]) -> Option<bool> {
            let sx = find_subslice(pdf, b"startxref")?;
            let digits: Vec<u8> = pdf[sx + "startxref".len()..]
                .iter()
                .copied()
                .skip_while(u8::is_ascii_whitespace)
                .take_while(u8::is_ascii_digit)
                .collect();
            let xref_at: usize = std::str::from_utf8(&digits).ok()?.parse().ok()?;
            if pdf.get(xref_at..xref_at + 4) != Some(b"xref".as_slice()) {
                return Some(false);
            }

            // "xref\n", then a "<first> <count>" subsection header, then 20-byte
            // entries of "%010d %05d %c \n".
            let header = xref_at + 5;
            let header_end = header + pdf[header..].iter().position(|&b| b == b'\n')?;
            let head = std::str::from_utf8(&pdf[header..header_end]).ok()?;
            let (first, count) = head.split_once(' ')?;
            let first: usize = first.trim().parse().ok()?;
            let count: usize = count.trim().parse().ok()?;

            for i in 0..count {
                let entry = pdf.get(header_end + 1 + i * 20..header_end + 21 + i * 20)?;
                if entry[17] != b'n' {
                    continue; // a free entry points nowhere
                }
                let off: usize = std::str::from_utf8(&entry[..10]).ok()?.parse().ok()?;
                let expected = format!("{} 0 obj", first + i).into_bytes();
                if pdf.get(off..off + expected.len()) != Some(expected.as_slice()) {
                    return Some(false);
                }
            }
            Some(true)
        }
        check(pdf) == Some(true)
    }

    #[test]
    fn pdf_growth_keeps_the_document_self_consistent() {
        // Re-seal with a larger core, then re-parse: recovering it proves the
        // /Length, xref, and startxref fixups all agree.
        //
        // The core has to be incompressible to actually grow the stream. A
        // repetitive one deflates to *less* than the 54 bytes already there, so
        // the /Length keeps its two digits and the ASCII-width term stays zero -
        // which silently retires half of what this test is here to check.
        let (framing, _core) = unwrap(SAMPLE_PDF).unwrap();
        let grown = deflate_compress(&incompressible(200));
        let rewrapped = rewrap(&framing, &grown).unwrap();

        let Kind::Pdf {
            old_length_width,
            zlib_header,
            zlib_trailer,
            ..
        } = &framing.kind
        else {
            panic!("expected PDF framing");
        };
        let new_len = zlib_header.len() + grown.len() + zlib_trailer.len();
        assert_ne!(
            new_len.to_string().len(),
            *old_length_width,
            "premise: the wedge must change the /Length digit count, or the \
             ASCII-width term is zero and half of this test is inert"
        );

        let (framing2, core2) = unwrap(&rewrapped).unwrap();
        assert_eq!(framing2.container(), Some(Container::Pdf));
        assert_eq!(core2, grown, "re-parse must recover the grown carrier core");

        // The document has to stay navigable, not merely re-openable by us. Every
        // object past the carrier moved by the stream's growth *and* by the digits
        // its /Length gained; get either term wrong and these offsets miss.
        assert!(
            pdf_xref_points_at_its_objects(&rewrapped),
            "every xref offset must still land on its object after the wedge"
        );
        assert!(
            pdf_xref_points_at_its_objects(SAMPLE_PDF),
            "sanity: the fixture's own xref is consistent to begin with"
        );
    }

    #[test]
    fn pdf_whose_xref_would_pass_ten_digits_is_rejected() {
        // Classic xref entries are fixed 10-digit fields, so the ceiling is the
        // field width and not the file size: a document already sitting near
        // 9_999_999_999 hits it on a tiny wedge. 10_000_000_000 exactly is over
        // the line, since it needs an eleventh digit to write.
        let (framing, _core) = unwrap(SAMPLE_PDF).unwrap();
        let grown = deflate_compress(&incompressible(200));
        let Kind::Pdf {
            old_comp_len,
            old_length_width,
            zlib_header,
            zlib_trailer,
            ..
        } = &framing.kind
        else {
            panic!("expected PDF framing");
        };
        let new_len = zlib_header.len() + grown.len() + zlib_trailer.len();
        let shift = (new_len as i64 - *old_comp_len as i64)
            + (new_len.to_string().len() as i64 - *old_length_width as i64);
        assert!(shift > 0, "premise: the wedge has to push offsets upwards");

        // Aim the one shifted entry so it lands on exactly 10_000_000_000. The
        // replacement is the same ten digits wide, so nothing else moves and the
        // shift computed above still holds.
        let mut pdf = SAMPLE_PDF.to_vec();
        let xref_at = find_subslice(&pdf, b"xref\n0 6\n").expect("classic xref table");
        let entry = xref_at + "xref\n0 6\n".len() + 5 * 20;
        let aimed = 10_000_000_000u64 - shift as u64;
        pdf[entry..entry + 10].copy_from_slice(format!("{aimed:010}").as_bytes());

        let (framing2, _) = unwrap(&pdf).unwrap();
        assert!(
            matches!(
                rewrap(&framing2, &grown),
                Err(DeflateError::UnsupportedContainer(_))
            ),
            "an xref offset reaching 10_000_000_000 has no room to be written"
        );

        // One less, and it still fits: the rejection is the ceiling, not the wedge.
        let mut ok = SAMPLE_PDF.to_vec();
        ok[entry..entry + 10].copy_from_slice(format!("{:010}", aimed - 1).as_bytes());
        let (framing3, _) = unwrap(&ok).unwrap();
        assert!(rewrap(&framing3, &grown).is_ok());
    }

    #[test]
    fn mca_chunk_needing_more_than_255_sectors_is_rejected() {
        // A location entry records a chunk's size in one byte, so 255 sectors is
        // the hard ceiling - and it bounds the whole record, stream plus its
        // length field and type byte, not just the stream.
        let (framing, _core) = unwrap(SAMPLE_MCA).unwrap();

        let fits = mca_core_for_sectors(&framing, 255);
        let out = rewrap(&framing, &fits).expect("255 sectors is within the field");
        assert_eq!(
            mca_carrier_allocation(&out).1,
            255,
            "the largest allocation that fits must be recorded as 255"
        );

        let overflows = mca_core_for_sectors(&framing, 256);
        assert!(
            matches!(
                rewrap(&framing, &overflows),
                Err(DeflateError::UnsupportedContainer(_))
            ),
            "256 sectors cannot be recorded in a byte and must be refused, not wrapped to 0"
        );
    }

    /// A carrier core whose Anvil record occupies exactly `sectors` sectors (test
    /// helper). Sized by measurement rather than arithmetic, since how far
    /// DEFLATE gets on incompressible input is not something to predict.
    fn mca_core_for_sectors(framing: &Framing, sectors: usize) -> Vec<u8> {
        let Kind::Mca {
            zlib_header,
            zlib_trailer,
            ..
        } = &framing.kind
        else {
            panic!("expected MCA framing");
        };
        let record_sectors = |core: &Vec<u8>| {
            // record = 4-byte length + type byte + zlib stream
            (zlib_header.len() + core.len() + zlib_trailer.len() + 5).div_ceil(MCA_SECTOR)
        };

        let mut n = (sectors - 1) * MCA_SECTOR;
        for _ in 0..64 {
            let core = deflate_compress(&incompressible(n));
            match record_sectors(&core).cmp(&sectors) {
                std::cmp::Ordering::Equal => return core,
                std::cmp::Ordering::Less => n += MCA_SECTOR / 2,
                std::cmp::Ordering::Greater => n -= MCA_SECTOR / 2,
            }
        }
        panic!("could not size a core to exactly {sectors} sectors");
    }

    #[test]
    fn pdf_with_an_astronomical_startxref_is_rejected_not_overflowed() {
        // Found by the container fuzzer. `startxref` is ASCII digits taken
        // straight from the file, so it can name an offset anywhere in u64.
        // Bounds-checking it by reading `offset..offset + 4` overflowed on the
        // addition before the check it was meant to feed could reject anything.
        let pdf = b"%PDF-1.4\nstartxref\n18446744073709551614\n%%EOF\n";
        assert!(
            unwrap(pdf).is_err(),
            "an out-of-range startxref is malformed input, not a panic"
        );
    }

    /// A 20-byte classic xref entry for an in-use object at `offset`.
    fn pdf_xref_entry(offset: usize) -> Vec<u8> {
        format!("{offset:010} 00000 n \n").into_bytes()
    }

    #[test]
    fn pdf_whose_xref_precedes_the_carrier_is_rejected() {
        // Everything the wedge patches after the carrier is addressed relative to
        // the carrier's end, so an xref table sitting *before* it has no position
        // in the tail to slide. A linearized PDF is laid out exactly this way, so
        // this is a shape that turns up rather than one that has to be invented.
        let payload = b"a carrier that comes after its own cross-reference table";
        let zlib = zlib_compress(payload);

        let mut pdf = b"%PDF-1.4\n".to_vec();
        let obj1_at = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        let xref_at = pdf.len();
        pdf.extend_from_slice(b"xref\n0 3\n");
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        pdf.extend_from_slice(&pdf_xref_entry(obj1_at));
        let entry_slot = pdf.len();
        pdf.extend_from_slice(&pdf_xref_entry(0)); // patched below, once known
        pdf.extend_from_slice(b"trailer\n<< /Size 3 /Root 1 0 R >>\n");
        let obj4_at = pdf.len();
        pdf[entry_slot..entry_slot + 20].copy_from_slice(&pdf_xref_entry(obj4_at));
        pdf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
                zlib.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&zlib);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        pdf.extend_from_slice(format!("startxref\n{xref_at}\n%%EOF\n").as_bytes());

        let carrier = find_pdf_carrier(&pdf)
            .unwrap()
            .expect("a carrier is present");
        assert!(
            xref_at < carrier.data.end,
            "premise: the table really does precede the carrier"
        );
        assert!(matches!(
            unwrap(&pdf),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn pdf_whose_xref_begins_exactly_where_the_carrier_ends_is_accepted() {
        // The boundary of the rule above. The tail we patch starts at the
        // carrier's end, so a table beginning at exactly that byte is inside it
        // and perfectly patchable — "before the carrier" has to mean strictly
        // before. Built by letting the stream's declared length run right up to
        // the `xref` keyword, which is the only way the two coincide.
        let payload = b"a carrier whose stream runs right up to the xref";
        let zlib = zlib_compress(payload);

        let mut pdf = b"%PDF-1.4\n".to_vec();
        let obj1_at = pdf.len();
        pdf.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        let obj4_at = pdf.len();
        pdf.extend_from_slice(
            format!(
                "4 0 obj\n<< /Length {} /Filter /FlateDecode >>\nstream\n",
                zlib.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&zlib);
        let xref_at = pdf.len(); // the stream ends here, and the table starts here
        pdf.extend_from_slice(b"xref\n0 3\n");
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        pdf.extend_from_slice(&pdf_xref_entry(obj1_at));
        pdf.extend_from_slice(&pdf_xref_entry(obj4_at));
        pdf.extend_from_slice(b"trailer\n<< /Size 3 /Root 1 0 R >>\n");
        pdf.extend_from_slice(format!("startxref\n{xref_at}\n%%EOF\n").as_bytes());

        let carrier = find_pdf_carrier(&pdf)
            .unwrap()
            .expect("a carrier is present");
        assert_eq!(
            carrier.data.end, xref_at,
            "premise: the table begins on the carrier's very last byte boundary"
        );

        let (framing, core) = unwrap(&pdf).unwrap();
        assert_eq!(framing.container(), Some(Container::Pdf));
        assert_eq!(deflate_decompress(&core), payload);
        assert_eq!(rewrap(&framing, &core).unwrap(), pdf);
    }

    #[test]
    fn pdf_cross_reference_stream_is_rejected() {
        // Overwrite the `xref` keyword the startxref points at, as a cross-
        // reference-stream PDF would have an object there instead.
        let mut pdf = SAMPLE_PDF.to_vec();
        let xref = find_subslice(&pdf, b"xref\n0 ").expect("classic xref table");
        pdf[xref..xref + 4].copy_from_slice(b"9 0 ");
        assert!(matches!(
            unwrap(&pdf),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn encrypted_pdf_is_rejected() {
        let mut pdf = SAMPLE_PDF.to_vec();
        pdf.extend_from_slice(b"\n/Encrypt 9 0 R\n");
        assert!(matches!(
            unwrap(&pdf),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    #[test]
    fn pdf_with_incremental_updates_is_rejected() {
        // A second startxref is the tell-tale of an appended update section.
        let mut pdf = SAMPLE_PDF.to_vec();
        pdf.extend_from_slice(b"\nstartxref\n0\n%%EOF\n");
        assert!(matches!(
            unwrap(&pdf),
            Err(DeflateError::UnsupportedContainer(_))
        ));
    }

    proptest! {
        // The header parsers read attacker-controlled fields (gzip FEXTRA lengths
        // and names, PNG chunk lengths, ZIP directory offsets, the zlib trailer
        // split). On the CLI's untrusted-input path, arbitrary bytes must yield Ok
        // or Err — never a panic.
        #[test]
        fn unwrap_never_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = unwrap(&data);
        }

        // Arbitrary bytes behind a ZIP local-header signature must not panic — the
        // EOCD scan and directory walk are all offset arithmetic on hostile input.
        #[test]
        fn unwrap_never_panics_on_arbitrary_zip_bodies(body in prop::collection::vec(any::<u8>(), 0..512)) {
            let mut data = ZIP_LOCAL_SIG.to_vec();
            data.extend_from_slice(&body);
            let _ = unwrap(&data);
        }

        // Arbitrary bytes behind a PDF signature must not panic — the stream/xref
        // scanning is all offset arithmetic over attacker-shaped text.
        #[test]
        fn unwrap_never_panics_on_arbitrary_pdf_bodies(body in prop::collection::vec(any::<u8>(), 0..512)) {
            let mut data = PDF_SIGNATURE.to_vec();
            data.extend_from_slice(&body);
            let _ = unwrap(&data);
        }

        // Real PDF text mutated at random: keep the parser honest on inputs that
        // still look PDF-shaped (valid signature, plausible keywords, broken offsets).
        #[test]
        fn unwrap_never_panics_on_mutated_pdf(idx in 0usize..674, byte in any::<u8>()) {
            let mut data = SAMPLE_PDF.to_vec();
            let at = idx % data.len();
            data[at] = byte;
            let _ = unwrap(&data);
        }

        // Arbitrary bytes behind a PNG signature must not panic either — the chunk
        // walker is the most arithmetic-heavy parser here.
        #[test]
        fn unwrap_never_panics_on_arbitrary_png_bodies(body in prop::collection::vec(any::<u8>(), 0..512)) {
            let mut data = PNG_SIGNATURE.to_vec();
            data.extend_from_slice(&body);
            let _ = unwrap(&data);
        }

        // Arbitrary bytes behind a CWS signature must not panic.
        #[test]
        fn unwrap_never_panics_on_arbitrary_swf_bodies(body in prop::collection::vec(any::<u8>(), 0..512)) {
            let mut data = SWF_CWS_SIGNATURE.to_vec();
            data.extend_from_slice(&body);
            let _ = unwrap(&data);
        }

        // Arbitrary bytes behind a wOFF signature must not panic — the directory
        // walk is all big-endian offset arithmetic over hostile input.
        #[test]
        fn unwrap_never_panics_on_arbitrary_woff_bodies(body in prop::collection::vec(any::<u8>(), 0..512)) {
            let mut data = WOFF_SIGNATURE.to_vec();
            data.extend_from_slice(&body);
            let _ = unwrap(&data);
        }

        // Arbitrary bytes behind a TIFF byte-order mark must not panic — the IFD
        // walk is all endian-aware offset arithmetic over hostile input.
        #[test]
        fn unwrap_never_panics_on_arbitrary_tiff_bodies(
            body in prop::collection::vec(any::<u8>(), 0..512),
            le in any::<bool>(),
        ) {
            let mut data = if le { b"II\x2a\x00".to_vec() } else { b"MM\x00\x2a".to_vec() };
            data.extend_from_slice(&body);
            let _ = unwrap(&data);
        }

        // Arbitrary bytes behind a `PACK` header must not panic — the object walk
        // inflates attacker-controlled zlib streams to measure them.
        #[test]
        fn unwrap_never_panics_on_arbitrary_pack_bodies(
            body in prop::collection::vec(any::<u8>(), 0..512),
            count in 0u32..8,
        ) {
            let mut data = GIT_PACK_SIG.to_vec();
            data.extend_from_slice(&2u32.to_be_bytes());     // version 2
            data.extend_from_slice(&count.to_be_bytes());    // object count
            data.extend_from_slice(&body);
            let _ = unwrap(&data);
        }

        // Arbitrary 4 KiB-aligned bytes must not panic the region detector — the
        // location-table walk is all offset arithmetic over hostile input.
        #[test]
        fn unwrap_never_panics_on_arbitrary_mca_bodies(
            sectors in prop::collection::vec(any::<u8>(), 8192..16384),
        ) {
            let mut data = sectors;
            data.truncate(data.len() - data.len() % 4096); // whole sectors
            let _ = unwrap(&data);
        }

        // A real CWS is a linear wrapper: unwrap→rewrap restores it byte-for-byte.
        #[test]
        fn swf_unwrap_rewrap_restores_a_real_cws(body in prop::collection::vec(any::<u8>(), 0..1024)) {
            let cws = make_cws(&body);
            let (framing, core) = unwrap(&cws).unwrap();
            prop_assert_eq!(framing.container(), Some(Container::Swf));
            prop_assert_eq!(rewrap(&framing, &core).unwrap(), cws);
        }

        // A real gzip container peels into (framing, core) that re-seal to the
        // exact original, with the container correctly identified.
        #[test]
        fn unwrap_then_rewrap_restores_a_real_gzip(data in prop::collection::vec(any::<u8>(), 0..1024)) {
            let bytes = {
                use std::io::Write;
                let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(&data).unwrap();
                e.finish().unwrap()
            };
            let (framing, core) = unwrap(&bytes).unwrap();
            prop_assert_eq!(framing.container(), Some(Container::Gzip));
            prop_assert_eq!(rewrap(&framing, &core).unwrap(), bytes);
        }

        // Likewise for a real zlib stream, which unwrap confirms by inflating the
        // core it would expose.
        #[test]
        fn unwrap_then_rewrap_restores_a_real_zlib(data in prop::collection::vec(any::<u8>(), 0..1024)) {
            let bytes = zlib_compress(&data);
            let (framing, core) = unwrap(&bytes).unwrap();
            prop_assert_eq!(framing.container(), Some(Container::Zlib));
            prop_assert_eq!(rewrap(&framing, &core).unwrap(), bytes);
        }

        // PNG round-trips the *image*, not the bytes: re-chunking and fresh CRCs
        // mean rewrap need not be byte-identical, but the pixels must survive.
        #[test]
        fn png_unwrap_rewrap_preserves_the_image(raw in prop::collection::vec(any::<u8>(), 0..2048)) {
            let png = make_png(&raw, 2);
            let (framing, core) = unwrap(&png).unwrap();
            prop_assert_eq!(framing.container(), Some(Container::Png));
            let rebuilt = rewrap(&framing, &core).unwrap();
            prop_assert_eq!(zlib_decompress(&concat_idat(&rebuilt)), raw);
        }
    }
}
