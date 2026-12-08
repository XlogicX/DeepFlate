# Fancy checksums

This is a cool feature that allows you to handpick what some 'text' of
your hash will be. You can have it have the hex '1337' in the start, end
or anywhere in the hash. The larger hash piece that you choose, the longer
it will take to compute (due to brute force math). Choosing anywhere in
the hash is faster than start or end. And you can choose a list of fancy
hashes and have it finish when it finds any of them in your list (also
faster than just picking one).

Options are in [Commands](commands.md#fancy); the GUI panel is in
[The GUI](gui.md#fancy-checksum).

## How many tries

`cover.gz` here is the first 4 KiB of this project's README, gzipped to 2,003
bytes:

```
$ deepflate fancy cover.gz c0de --at prefix --threads 1 -o out.gz
grinding MD5 for 1 target(s) [c0de] (Prefix), up to 10000000 tries on 1 thread(s)…
found `c0de` after 216495 tries: c0decd97530682fe0981255314528ed4
$ deepflate fancy cover.gz c0de --at anywhere -o out.gz
grinding MD5 for 1 target(s) [c0de] (Anywhere), up to 10000000 tries on 16 thread(s)…
found `c0de` after 2052 tries: d9e71428777b4cec0de2ad2200ce9134
```

Both outputs decompress to the same 4,096 bytes as the cover.
`deepflate variants cover.gz 65536` writes the first 65,536 encodings that
`fancy --threads 1` tries, in the same order, and they have 65,536 different
MD5s:

```
c0de at the front  ; 0 files, 1 expected (16^4 = 65,536 tries per hit)
c0de anywhere      ; 22 files, 29 expected (29 offsets for 4 digits in 32)
```

The prefix grind went past all of them and hit on try 216,495, which is the
last file of `deepflate variants cover.gz 216495`. The anywhere grind took
2,052 tries against a mean of 65,536 / 29 = 2,260 and put `c0de` at digit 16. A
SHA-256 is 64 digits long (61 offsets for 4 digits), so `anywhere` goes more
than twice as fast there.

Expected tries for three targets, and the time at 161,540 tries a second (16
threads on a 4 KiB cover, measured):

| target | checksum | `prefix` or `suffix` | `anywhere` |
|---|---|---:|---:|
| `c0de` | MD5 | 65,536 (0.4 s) | 2,260 (0.01 s) |
| `c0ffee` | MD5 | 16,777,216 (1.7 min) | 621,379 (3.8 s) |
| `c0ffee` | SHA-256 | 16,777,216 (1.7 min) | 284,360 (1.8 s) |
| `deadbeef` | MD5 | 4,294,967,296 (7.4 h) | 171,798,692 (17.7 min) |
| `deadbeef` | SHA-256 | 4,294,967,296 (7.4 h) | 75,350,304 (7.8 min) |

Several targets add their chances, so `'c0de,beef'` takes half the tries of
either one alone. Overlaps get counted once: as prefixes, `be` and `beef` are
just `be` (anything starting with `beef` already starts with `be`).

`fancy` does not grind for collisions, two variants with one MD5:

```
50% chance   ; 1.18 × 2^64 = 2.2 × 10^19 hashes (the birthday bound)
at 18,000/s  ; fancy's speed then: 1.2 × 10^15 s, 38.2 million years
```

A real MD5 collision gets constructed (the chosen-prefix attack) and works on
the hash itself. DeepFlate stays inside valid deflate.

### Luck

The `c0de` prefix grind above was unlucky: no hit in its first 65,536 tries,
and the first one at 216,495, 3.3 times the mean. With p the chance per try
(1/65,536 here):

```
mean               1/p       ; the table above; 65,536 for c0de
median             0.69/p    ; half of all grinds finish by here; 45,426
past the mean      37%       ; of grinds, still no hit at 1/p
past 3x the mean   5%
past 3.3x the mean 3.7%      ; the 216,495-try c0de run
try 216,495        1/65,536  ; the same chance as try 1
```

## Coverage: the progress measure

With 30,000 of a 4-digit prefix's 65,536 values seen, the GUI's bar reads
`45.8% of the 4-digit space` and the line under it starts
`4-digit: 30,000 of 65,536 seen`. That share is coverage: the k-digit values
seen so far, at the positions the target may take. Here is the prefix coverage
of the `cover.gz` variants, counted from their MD5s:

```
tries     distinct prefixes  coverage  1 - e^(-tries/65,536)
1,000           990            1.5%       1.5%
10,000        9,260           14.1%      14.2%
40,040       30,000           45.8%      45.7%
65,536       41,442           63.2%      63.2%
320,000      65,052           99.3%      99.2%   ; 484 never turned up
```

Each unseen prefix was as likely as any other to come next, so with one
target, coverage is the chance the grind has hit by now. `c0de` was not among
the 41,442 at try 65,536. New prefixes came slower as coverage rose: 7,688 in
the first 8,192 tries, 3,188 in tries 57,345 to 65,536. With w windows checked
per second and N values in the space:

```
new/s    = w * (1 - coverage)                   ; falls in a straight line
coverage = 1 - e^(-w*t/N)                       ; after t seconds
t        = N/w * ln((1 - now) / (1 - goal))     ; seconds from now to goal
```

![coverage](images/coverage.png)

The GUI gives ETAs for 50%, 90% and 99%, and none for 100% (the last few
values can take forever). On the variants, 50% came at try 45,355, 90% at
151,046 and 99% at 301,415; the formula says 45,426, 150,902 and 301,804. At
161,540 tries a second that is 0.28 s, 0.93 s and 1.87 s.

```
0%  -> 50%     ; T
50% -> 75%     ; T again, each halving of what's left costs the same
75% -> 87.5%   ; T again

up to 7 digits ; exact, one bit per value (7 digits = 2^28 bits, 32 MiB)
8+ digits      ; 512 MiB+ as a bitmap, so it counts hits per heatmap cell
               ; and estimates the distinct ones, shown with a ≈
```

## Threads

```
thread i of n  ; encodings i, i + n, i + 2n, ...; nothing is tried twice
tries          ; numbered from one shared counter, so --max-tries is exact
```

Measured on a Ryzen 7 7840U (8 cores, 16 threads), tries a second:

| cover | 1 thread | 4 | 8 | 16 |
|---|---:|---:|---:|---:|
| 4 KiB | 21,484 | 82,533 | 148,907 | 161,540 |
| 64 KiB | 2,052 | 7,640 | 13,800 | 17,606 |
| 512 KiB | 256 | 1,058 | 1,885 | 2,426 |

![threads](images/threads.png)

Close to linear up to the 8 physical cores; the 8 hyperthreads add another 8%
to 29%. On one thread the `c0de` prefix grind on `cover.gz` ran 216,495 tries
in 10.56 s, 20,494 a second, and on 16 threads it took 1.35 s. The 64 KiB
cover manages 2,052 a second on one thread and the 512 KiB one 256: 8 times the
cover, 8.0 times slower, as each try re-encodes all of it.

```
c0de, --threads 1, 2 runs  ; 216,495 tries both times, c0decd97...
c0de, 16 threads, 2 runs   ; 227,551 and 210,532 tries, c0decd97... both times
c0, --threads 1, 2 runs    ; 425 tries both times, c024033d...
c0, 16 threads, 6 runs     ; 357 to 502 tries; 4 x c024033d..., 2 x c0692127...
                           ; both files valid
```

## Hiding a message in the same pass

```
w.gz   ; cover.gz with msg.txt ("meet at dawn") wedged in;
       ; deflatedefector --rip gives it back
f.gz   ; w.gz ground to c0de anywhere, 1,985 tries; --rip finds nothing
fw.gz  ; cover.gz ground to c0de anywhere with --wedge msg.txt, 320 tries;
       ; --rip gives the message back
```

Grinding `w.gz` wiped the message; every try rebuilds the stream, and the
message lived in the old stream's tables (all three files still decompress to
the cover). I found that out on a ZIP and a `DEC0DE` target. `--wedge` (or
`Also wedge a message` in the GUI) wedges the message into every try, so each try is a different encoding of
the cover with the message already in it, and the winner has both.

The wedge takes the place of the normal compression step, so a short message
costs nothing extra. A long one costs 350 µs per KiB, per try, per thread
(5,596 µs for 16 KiB on the 4 KiB cover); every 32 bytes of message is its own
Huffman table to build. Microseconds per try, one thread:

| cover | vary | MD5 | compress (no message) | wedge, 32 B | 1 KiB | 16 KiB |
|---|---:|---:|---:|---:|---:|---:|
| 4 KiB | 2 | 2.3 | 47 | 40 | 411 | 5,636 |
| 64 KiB | 19 | 25 | 498 | 308 | 767 | 6,143 |
| 512 KiB | 422 | 193 | 3,699 | 2,208 | 2,637 | 8,791 |

("vary" picks the next encoding, "MD5" hashes the finished file; next to
building the stream they're noise.)

## CRC-32

`--hash crc32` grinds the CRC-32 that gzip, PNG and ZIP use, the value
`cksum -a crc32b` prints.

```
digits         ; 8, so a target is 8 digits at most
8-digit target ; the whole checksum, 4,294,967,296 tries whatever --at says
speed          ; same as MD5, the hash was never the slow part

$ cksum -a crc32b --raw crc.zip | xxd -p
beefd09f
```

```
$ printf '\xcc\x4f\xbb\x6a' > fix.bin
$ cksum -a crc32b --raw fix.bin | xxd -p
cc4fbb6a
```

That file's CRC-32 is its own 4 bytes. CRC-32 is linear, so on 4-byte inputs
it is an affine map, and solving it gives exactly two such files: `ff ff ff ff`
(boring; it zeroes the register) and `cc 4f bb 6a`. A brute force over all
2^32 inputs finds the same two. Nothing to do with DeepFlate; I just liked
it.

## When the encodings run out

`fancy` stops when it has tried every encoding of the cover. Encodings come
from repeated strings that can be split different ways, so a short or random
cover has few. `abcabc` has one:

```
$ deepflate fancy tiny.raw 0123456789abcdef -o x.raw
grinding MD5 for 1 target(s) [0123456789abcdef] (Anywhere), up to 10000000 tries on 16 thread(s)…
deepflate: exhausted 1 distinct variant(s) without a match: this cover has too little variability for these targets (a more compressible cover, or shorter targets, gives more)
```

A longer or more repetitive cover gives more encodings. A shorter target,
`--at anywhere` or more targets need fewer.
