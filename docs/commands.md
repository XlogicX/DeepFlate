# Commands

There are five commands. Three of them hide a message (`wedge`, `cover` and
`bare`), and the other two make copies of a file that only differ in how
they're encoded (`variants` and `fancy`). All of the examples on this page are
real runs, using the same few files: a 135-byte PNG, an 833-byte ZIP with three
files in it, the first 2,000 bytes of the GPL saved as `page.txt`, and this
message:

```
$ cat secret.txt
meet at the usual place, 0300
```

Output goes to stdout unless you give it `-o FILE`, and `deepflate --help` will
show you the full usage.

## wedge

This is the one you will probably use the most. You give it a file that is
already compressed, and it hides your message inside of it.

```
$ deepflate wedge cover.png secret.txt -o out.png
$ wc -c cover.png out.png
135 cover.png
265 out.png
400 total
$ file out.png
out.png: PNG image data, 64 x 48, 8-bit/color RGB, non-interlaced
```

Both of these PNGs decompress to the same 9,264 bytes of pixel data. The CRCs
on the PNG chunks get recomputed, so image viewers open `out.png` without
complaining.

A 4,096-byte message (4,103 bytes with its header) made `out.png` 7,950 bytes.
That's 129 huffman tables, one per 32 bytes, at about 60.6 bytes each; the
cover's LZ77 matches are all kept.

ZIPs work pretty much the same way. The first deflate entry carries the
message, the other entries are left alone, and all of the offsets and sizes in
the archive get fixed up:

```
$ deepflate wedge cover.zip secret.txt -o out.zip
$ unzip -t out.zip
...
No errors detected in compressed data of out.zip.
```

The [Formats](#formats) table has every file type `wedge` can take.

## cover

You can also start with a raw (uncompressed) file. `cover` compresses it and
hides the message in the stream it builds.

```
$ deepflate cover page.txt secret.txt -o carrier.bin
$ wc -c page.txt carrier.bin
2000 page.txt
1188 carrier.bin
3188 total
```

Keep in mind that `carrier.bin` is raw deflate (RFC 1951), with no container
around it. It decompresses to `page.txt` exactly. For comparison, zlib at level
9 gets `page.txt` down to 884 bytes. For a `.zip` at the end, zip `page.txt`
first and `wedge` the zip:

```
$ zip -q page.zip page.txt
$ deepflate wedge page.zip secret.txt -o page-out.zip
$ unzip -t page-out.zip | tail -1
No errors detected in compressed data of page-out.zip.
```

## bare

`bare` makes the smallest deflate stream that can carry the message, and it
decompresses to nothing at all.

```
$ deepflate bare secret.txt -o bare.bin
$ wc -c bare.bin
82 bare.bin
```

The size grows with the message, at 1.90 bytes of carrier for each byte
of message once you get up to 4 KiB:

| message | `bare` carrier | `cover page.txt` carrier |
|---:|---:|---:|
| 32 B | 85 B | 1,191 B |
| 1,024 B | 1,987 B | 3,092 B |
| 4,096 B | 7,802 B | 8,899 B |

## Getting the message back

DeepFlate doesn't extract. That's `--rip` in [DeflateDefector](https://github.com/XlogicX/DeflateDefector),
and 18 of the tests run the real `--rip` on every container type.

```
$ deflatedefector --rip --rip-out got.txt --deframe --data out.png
Wrote 30 bytes to got.txt -- deframed a DeepFlate v1 payload of 30 byte(s) (dropped a 7-byte header and 27 pad byte(s))
$ cmp got.txt secret.txt && echo same
same
```

The channel `--rip` reads out of `out.png`:

```
44 46          ; "DF"
01             ; version 1
00 00 00 1e    ; length, 30, big-endian
6d 65 65 74 .. ; "meet at the usual place, 0300\n"
00 x 27        ; pad to 64 bytes (two blocks)
               ; --deframe writes only the 30 message bytes; without it you get all 64
```

## variants

`variants` makes N copies of a file with different bytes and the same
content, for watermarking:

```
$ deepflate variants cover.zip 4 -o mark
wrote 4 variant(s): mark.0 .. mark.3
$ md5sum mark.*
9a359644e942c8ef901e7003e57d7653  mark.0
0eaf24b4f5b70afddec72c540cf4c792  mark.1
4e6493a32030533281205bae95801b39  mark.2
3756c42e70394e0c1a5d185d25f42547  mark.3
$ for f in mark.*; do unzip -p $f | md5sum; done | sort | uniq -c
      4 2ca2c94a812a2029bec801713de57068  -
```

That's four archives with four different MD5s, and one set of contents. `-o`
is required for this command, because it's used as the prefix for the file
names (`PREFIX.0`, `PREFIX.1` and so on).

You can't always get N though. The copies come from re-splitting repeated
strings, and `abcabc` only has one way to be encoded, so asking it for 50
gets you this:

```
wrote 1 variant(s): tv.0 .. tv.0
```

The variants don't carry a message. If you want each person to get a hidden
message too, you can `wedge` each variant.

## fancy

This one gets the most screen space in the GUI. `fancy` re-encodes a file over
and over until the checksum has your hex in it.

```
$ deepflate fancy cover.zip c0 --at suffix -o fancy.zip
grinding MD5 for 1 target(s) [c0] (Suffix), up to 10000000 tries on 16 thread(s)…
found `c0` after 26 tries: a61135700135952c5912624cf23223c0
$ md5sum fancy.zip
a61135700135952c5912624cf23223c0  fancy.zip
```

That MD5 is of the whole output file (the thing you'd actually hand out). If
you give it a few targets with commas between them, it stops at whichever one
shows up first:

```
$ deepflate fancy cover.zip 'beef,cafe' --hash crc32 --at prefix -o crc.zip
grinding CRC-32 for 2 target(s) [beef, cafe] (Prefix), up to 10000000 tries on 16 thread(s)…
found `beef` after 34916 tries: beefd09f
$ cksum -a crc32b --raw crc.zip | xxd -p
beefd09f
```

Each hex digit you add is 16 times the work; [Fancy checksums](fancy.md) has
the numbers.

I wedged a message into a ZIP and then ran `fancy` on it for `DEC0DE`. That
worked great for the hash, and it also destroyed my message. `fancy` rebuilds
the whole stream on every try, so the tables holding the message don't survive.
If you want both, start from the original cover and hand `fancy` the message
with `--wedge`:

```
$ deepflate fancy cover.zip c0d --wedge secret.txt -o both.zip
grinding MD5 for 1 target(s) [c0d] (Anywhere), up to 10000000 tries on 16 thread(s)…
wedging secret.txt (30 bytes) into every variant
found `c0d` after 46 tries: 908cc0de3bb57735d8d09a7125f99a53
the winner carries the 30-byte message; `deflatedefector --rip` recovers it
$ deflatedefector --rip --rip-out got.txt --deframe --data both.zip
...
Wrote 30 bytes to got.txt -- deframed a DeepFlate v1 payload of 30 byte(s) (dropped a 7-byte header and 27 pad byte(s))
$ cmp got.txt secret.txt && echo same
same
```

### fancy options

```
--hash md5|sha256|crc32         ; default md5; crc32 is gzip/PNG/ZIP's, 8 digits max
--at anywhere|prefix|suffix     ; default anywhere; a 4-digit target fits 29 spots in an MD5
--max-tries N                   ; default 10,000,000
--threads N                     ; default every core; 1 = same file every run
--wedge FILE                    ; hide FILE in every try
```

`anywhere` hits 28.9 times as often as a fixed end for a 4-digit MD5 target
(29 spots, minus a little for overlap). With more than one thread, whichever
thread hits first wins: six 16-thread runs of `fancy cover.zip c0 --at prefix`
wrote two different files, five `c0ce8598…` and one `c02a38e8…`, both valid.
`--threads 1` stopped at try 40 on `c02a38e8…` both times I ran it.

## Options for every command

```
-o FILE, --output FILE          ; stdout otherwise; for variants, the file prefix
--max-decompressed SIZE         ; default 256M; takes K, M and G
-h, --help
```

`--max-decompressed` is there because `wedge`, `variants` and `fancy` have to
decompress what you give them, and deflate can expand 1,032 to 1. A 30 MB file
can legitimately want 30 GB of memory, and a malicious one definitely will. For
a big file you trust, raise it (`--max-decompressed 4G`). `cover` and `bare`
only compress, so it doesn't matter for those.

## Formats

`wedge`, `variants` and `fancy` figure out the file type from its contents, and
give you back the same type of file. Here's where the deflate stream lives in
each one, and what has to be patched after it changes size:

```
raw deflate   ; the whole file (RFC 1951)
gzip          ; after the header; FEXTRA/FNAME/FCOMMENT kept; trailer unchanged
zlib          ; after the 2-byte header; Adler-32 unchanged (same content)
PNG           ; IDAT chunks joined, then re-chunked with new CRCs
ZIP           ; first deflate entry; sizes + offsets (.docx .xlsx .pptx .odt .epub .jar .apk .ipa .whl .nupkg .kmz .cbz .3mf)
PDF           ; first /FlateDecode stream; /Length + xref table
TIFF          ; one Deflate strip; strip offsets + byte counts (DNG, GeoTIFF too)
WOFF 1.0      ; first compressed table; table directory offsets
SWF           ; body of a CWS file; header length is of the uncompressed body
.mca / .mcr   ; one chunk; chunk table (chunks move if the carrier outgrows its sectors)
.pack         ; one object; SHA-1 trailer recomputed; git index-pack rebuilds the .idx; SHA-256 packs refused
```

Anything that's stored as a single gzip or zlib stream works too, which covers
things like git loose objects, Minecraft `.nbt` and `.dat` files, and `.svgz`.
When a file has a bunch of deflate streams in it, one of them carries the whole
message and the rest are left alone. DeflateDefector knows to rip the one that
has it.
