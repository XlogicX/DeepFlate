# How it works

`cover.gz` is the first 4 KiB of this project's README, gzipped (the same
cover as in [Fancy checksums](fancy.md)). `infgen -d` on it, tables left out:

```
gzip
last
dynamic
literal '<p align="center">
literal 10 '  <img src="assets/deepflate-hero.png"
match 3 55
literal 't="D
match 3 25
...
```

That's one DEFLATE (RFC 1951) block. It's dynamic, so it brings its own Huffman
tables, one for literals and match lengths (symbols 0-285) and one for
distances, and then 1,164 literal bytes and 535 matches; `match 3 55` copies 3
bytes from 55 back.

`deepflate variants cover.gz 1000` writes 1,000 different files; `gzip -t`
passes all of them and each one decompresses to the same 4,096 bytes.
Splitting those 535 matches alone allows about 10^503 of them. DeepFlate picks
encodings on purpose: tables that spell a message, or token streams that only
differ in where the matches got split.

## Where the message hides

Each of the 256 literal symbols in a dynamic block's literal/length table
either has a code or has length 0. That's 256 yes/no answers per block, i.e.
32 bytes. I make the answers the message: symbol p gets a code exactly when
bit p of the block's 32-byte chunk is set (bits counted from the top of each
byte down).

Take `bare.bin` from [Commands](commands.md#bare), the 30-byte `secret.txt`
with no cover. Framed:

```
offset  bytes
0       44 46          ; "DF", the magic
2       01             ; version 1
3       00 00 00 1e    ; length, 30, big-endian
7       6d 65 65 74 .. ; "meet at the usual place, 0300\n"
37      00 x 27        ; pad to the end of block 2
```

37 bytes is two chunks. Running `infgen -dd` on `bare.bin` and counting
nonzero code lengths among symbols 0-255:

```
block  coded  bits set in its chunk
1      93     93
2      12     12
```

![block 1](images/channel.png)

The first coded symbols in block 1 are 1, 5, 9, 13, 14 and 23. The chunk's
first byte is `D`, 0x44, `01000100`; bits 1 and 5 are set, so symbols 1 and 5
get codes, and so on down the line. Symbol 257 (a length-3 match) always gets
a code too, because an all-zero chunk would otherwise leave an empty table.

DeflateDefector's `--rip` reads those coded sets back out, one block at a time.

### Carrying a cover

`wedge` and `cover` put real content in those same blocks, and the rules for
what a block may emit are short:

```
any match            ; symbols 257-285 and distances; the channel never reads them
a literal byte       ; only if that byte's symbol is coded in this block
                     ; (coding one more would add a 1 bit the message doesn't have)
next block           ; once the next literal's symbol isn't coded
after the last chunk ; one final block, no message: fixed Huffman, or stored
                     ; when the tail is all literals and that comes out smaller;
                     ; never dynamic, since that table would read as one more chunk
```

```
$ deepflate wedge cover.gz msg.txt -o w.gz    ; msg.txt is "meet at dawn"
$ infgen -d w.gz
gzip
dynamic        ; one chunk (19 bytes framed), 51 literal symbols coded
literal '<     ; 0x3c is coded
end            ; 'p' (0x70) isn't, so block 1 ends after one byte
last
fixed          ; the other 4,095 bytes and all 535 matches, no message
...
```

The cover starts `<p`, and only the `<` fit in the message block.

```
$ python3 deflatedefector.py --data cover.gz
Compression: gzip, level=best/slowest (XFL=2)
Nothing Found
$ python3 deflatedefector.py --data w.gz
Compression: gzip, level=best/slowest (XFL=2)
Suspicious
Overhead: 20% redundant vs an honest recompression (Huffman table) -- extraordinarily wasteful compression
```

The tables are loud on purpose. DeflateDefector calls `w.gz` 20% redundant,
since 51 symbols coded to emit one `<` is a stupid waste by any compressor's
standard, and its `--rip` only reads blocks it flagged; a quiet, efficient
table would hide the message from the one tool built to read it. Undetectable was never a goal here (not at all).

## The watermark: splitting matches

A match `(L, D)` copies L bytes from D back. `infgen -d` on a 24-byte cover
(`ABCDEFGH` three times) and two of its variants:

```
cover (12 bytes)        variant 1 (22 bytes)    variant 5 (23 bytes)
literal 'ABCDEFGHA      literal 'ABCDEFGHA      literal 'ABCDEFGHA
match 15 8              match 14 8              match 11 8
                        literal 'H              match 4 8
```

![tokens](images/watermark.png)

```
variant 5   ; match 15 8 split 11 + 4, same distance; pieces of 3+ (the minimum)
variant 1   ; its last byte as a literal 'H', the byte the match would make
match 15 8  ; longer than its distance: the copy reads bytes it already wrote
```

Same 24 bytes out of all three. The variants are bigger because every variant
gets re-encoded as a dynamic block, and the cover was a fixed block.

```
L     encodings   ; ways to cover L bytes with matches of 3+ and literal runs
3     2           ; the match, or 3 literals
4     4
8     37
15    1,897       ; the match 15 8 above
51+   2^40        ; capped there
```

Neighbouring matches with the same distance get merged first (258 bytes max),
since a longer match has more ways to split; `cover.gz` has none to merge. Its
535 matches are the digits of an odometer (a mixed-radix counter, least
significant match first), about 2^1672 settings in all, and setting 0 is every
match whole.

`variants` writes the first N settings. `fancy` hashes setting after setting
until a checksum carries the target. With n threads, thread i takes settings i,
i + n, i + 2n and so on, and skipping a setting is one odometer step with no
compression.

## Containers

```
$ tail -c 8 cover.gz | xxd -p
c55d038900100000
$ tail -c 8 w.gz | xxd -p
c55d038900100000
```

That's the gzip trailer: CRC-32 `89035dc5` and length 4,096 of the decompressed
content, which a wedge leaves alone, so `w.gz` keeps the trailer and the 10-byte
header of `cover.gz`. zlib is the same. Zipped:

```
$ unzip -v c.zip | sed -n 4p
    4096  Defl:X     1977  52% 2026-12-08 12:28 89035dc5  README-4k.txt
$ deepflate wedge c.zip msg.txt -o wz.zip
$ unzip -v wz.zip | sed -n 4p
    4096  Defl:X     2465  40% 2026-12-08 12:28 89035dc5  README-4k.txt
$ unzip -tq wz.zip
No errors detected in compressed data of wz.zip.
```

```
       ; repaired when the stream changes length:
ZIP    ; local headers + central directory: sizes and offsets
PNG    ; one zlib stream across IDAT chunks: join, wedge, re-chunk at 64 KiB, new chunk CRCs
PDF    ; /Length and the xref table
TIFF   ; strip offsets and byte counts
WOFF   ; table directory offsets
.mca   ; the chunk table (chunks get moved if the carrier outgrows its sectors)
.pack  ; SHA-1 trailer over everything before it, recomputed
```

A container with many streams has one carrier; the rest go through byte for
byte.

## What the tests hold it to

```
                    ; every carrier has to pass all three:
1  cover fidelity   ; decompresses to the cover, byte for byte
2  message back     ; DeflateDefector's --rip returns the exact message
3  valid stream     ; stock zlib (flate2) decompresses it too, and agrees
```

```
$ cargo test --release --workspace     ; 2026-12-08
lib           257 passed    ; units and property tests, all three checks
bin             2 passed
cli            31 passed
rip_interop    18 passed    ; check 2 against the real DeflateDefector, every
                            ; container type, none skipped (it runs whenever
                            ; DeflateDefector is installed)
gui            73 passed, 1 ignored (the screenshot generator)
```

The fuzzers check 1 and 3 on arbitrary input. Their first runs, about two
minutes on each of four targets and 1.1 million inputs in all, found one real
bug: `wedge` took a stream with a match that reached back before the start of
the output, and wrote an invalid carrier. It now replays the cover before it
embeds anything. [Building and testing](building.md)
has how to run all of it.
