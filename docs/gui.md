# The GUI

The GUI functionally does everything the cli can do, but without having
to memorize a bunch of arguments. Additionally, it has some cool statistical
views for the fancy hash generation including a heatmap of unique hash coverage.

```
$ cargo build --release --workspace
$ target/release/deepflate-gui
```

To get it into your application menu, see
[Building and testing](building.md#desktop-launcher).

There are two tabs, `Embed message` and `Watermark`. You can drag and drop a
file onto any of the file fields (it goes to whichever field is under the
pointer when you let go), or use `Browse…` to get your desktop's file chooser.

## Embed message

![embed tab](images/gui-embed.png)

This tab covers `wedge`, `cover` and `bare`. Which one you get depends on what
you pick under `Cover`:

```
None — carrier decompresses to nothing                                ; bare
Raw file                                                              ; cover
Compressed file (gzip, zlib, PNG, ZIP, PDF, TIFF, …) or raw DEFLATE   ; wedge
```

Once you fill in `Message` and `Output`, the `Embed` button lights up. After it
runs, you get the file it wrote and some numbers. For someone that intends to
use the CLI but finds it intimidating initially, it also tells you what the CLI
equivalent would be (`deepflate wedge` here).

```
message           30 B  → framed 37 B → 2 block(s), 64 B of channel (27 B padding)
cover          9.0 KiB  → carrier 265 B
plain            125 B  → stego cost 140 B (+112.0%)
carrier              3  blocks, 48 match(es) kept
```

I like to compare the before and after and see how much it grew, in context to
how much data is in the embedded message; here that's the 30-byte `secret.txt`
from the screenshot going into a PNG. The stego cost in `plain` quickly
summarizes this. You obviously can't embed arbitrary data for free, there's
going to be data used in the overhead of embedding it, and the stego cost is
the exact metric of that cost: `plain` is the same PNG without a message in it,
so the message cost 140 bytes here.

There is also an `Advanced` section with a `Max decompressed`
setting (256 MiB by default), which is the same thing as `--max-decompressed`
on the command line. It only shows up when the cover is a compressed file.

## Watermark

This tab has two modes, `Variants` and `Fancy checksum`, and you switch between
them at the top.

### Variants

![variants panel](images/gui-variants.png)

This feature allows you to generate many 'versions' of the same data. The
uncompressed data still results as bit identical (proven with `verified  all 
decompress to identical bytes`), but the compressed form of it is enumerated
in various different ways (and gets different hashes). You pick your `Cover 
(compressed)` file and state how many `Variants` you want it to attempt and 
then an `Output prefix` (so it would be `PREFIX.0`, `PREFIX.1`, etc), and 
then just click `Write variants`. Know that small files will provide less
variation/redundancy material to enumerate through, so if you pick a large(r)
`Variants` number, you'll just get the `fewer than requested: the stream 
offers no further distinct forms` message.

### Fancy checksum

![fancy setup](images/gui-fancy-setup.png)

```
                       ; the fields, top to bottom
Cover (compressed)     ; the file to re-encode
Fragments              ; hex targets, comma-separated; first one found wins
Checksum               ; MD5, SHA-256 or CRC-32
Position               ; anywhere, prefix or suffix
Max tries              ; the limit; tick Uncapped to go until a hit or Stop
Threads                ; 1 to your core count; 1 = same result every run
Also wedge a message   ; hide a Message file in every try
Output                 ; where the winner goes
```

A fragment longer than the checksum gets this red line as you type:

```
`c0ffee1234` is 10 digits, but a CRC-32 is only 8 — it can never match
```

For CRC-32 you should pick a fancy hash that is 8 hex characters or
less.

You can't wedge and then grind; grinding 'erases' what the wedge did, so you
need a way of doing both at once. That's the `Also wedge a message` box, and the
`This will:` line above the button tells you which one you're about to get. In
the screenshot it says `hide secret.txt in cover.zip, and grind until its
checksum shows c0de — one output file with both`, and the button says
`Wedge + Grind`. With the wedge unticked it ends with `no message is hidden`,
and the button just says `Grind`.

Grinding fancy hashes can potentially take a lot of time and a lot of your
compute while you're doing it. `Pause` is a useful way to temporarily get your
cores back while you need them (all of the threads go idle), and then you can
`Resume` when ready; the time spent paused doesn't count toward any of the
rates or ETAs. `Stop` ends the grind.

#### The readout

There is a bar for each target length with a line under it, and then one line
for the whole grind:

```
K-digit: SEEN of SPACE seen · RATE new/s · 50.0% in ETA · 90.0% in ETA · 99.0% in ETA
TRIES tries · RATE/s · expected ≈ MEAN · active TIME
```

The bar is the unique hash coverage, meaning how much of the K-digit space has
shown up where the target is allowed to be. Reading this naively can be misleading.
I wanted to give some sense of progress with a progress bar, but this is measuring
coin-flip statistics; so even if there's a 0-100% progress bar, that's not
exactly what's happening (but roughly it is). Say you have 1 fancy hash that's 8
hex nibbles. That would be about 4 billion combinations to try. But it's not like
we are trying them in order; we just keep on randomly firing away at the space, 
sometimes even getting the same result. We can track how many attempts we've made
so far, and this number can easily exceed 4 billion tries if we are unlucky. We
also track unique hashes found, which is a better approximator for how close we are
to 100% (hitting every unique hash in the section we want it). But the time-journey
from 0-100% is not linear; progress gets slower and slower as we reach 100%. The
closer we get to 100%, the infinitely longer it might take.

There are ETAs, but these are just for milestones of progress (50%, 90%, 99%). 
Putting your machine in hibernate ignores the time not processing.

#### The heatmap

<img src="images/gui-fancy-running.png" alt="heatmap" width="560">

The heatmap is under the readout (click `Heatmap` to open it). It's the whole
value space for the target, laid out row by row. Up to 4 digits, every value
gets its own cell, and past that each cell is a run of values that start with
the same 4 digits. Grey means nothing has shown up in a cell yet. Otherwise the
color is how much of the cell has shown up, on the Turbo scale (dark blue
through green and yellow to red), stretched so red is the busiest cell; the
legend under the map tells you what that is. You can hover over a cell
to see its range and coverage. The screenshot is a real grind for an MD5 that
starts with `c0ffee`, paused a few seconds in.

The target has a white ring with a black edge around it. If you click on the
ring, a zoomed in map of that cell opens up underneath it, with two lines
connecting it back to the ring. The zoomed map has its own ring, so you can
keep clicking down until every cell is a single fragment. Each level has a
heading (like `c0ff… — each cell is one fragment`) and a `close` button that
closes it and everything under it. If you have targets of more than one length,
there are buttons above the map to switch between them.
