#!/usr/bin/env python3
"""Draw the figures in docs/images/ that are not GUI screenshots.

    scripts/docs-figures.py [path/to/deepflate]

The two DEFLATE figures are read out of real files: the script runs the
release `deepflate` binary (default target/release/deepflate), decodes the
output with the small token-level inflater below, and draws what it finds.
The coverage figure is the model from docs/fancy.md. The thread figure plots
the throughput measured on 2026-11-10 (Ryzen 7 7840U, 16 threads).

Needs Python 3 and matplotlib. The GUI screenshots come from a separate
generator: cargo test -p deepflate-gui docs_screenshots -- --ignored
"""

import math
import os
import subprocess
import sys
import tempfile
import zlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
OUT = os.path.join(REPO, "docs", "images")
BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "target", "release", "deepflate")

INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
    "axes.edgecolor": MUTED, "axes.labelcolor": INK, "xtick.color": MUTED,
    "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "figure.facecolor": "white", "axes.facecolor": "white", "savefig.dpi": 160,
})


# --- a token-level inflater: enough to read tables and tokens back ---------

class Bits:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def bit(self):
        b = (self.data[self.pos >> 3] >> (self.pos & 7)) & 1
        self.pos += 1
        return b

    def bits(self, n):
        v = 0
        for i in range(n):
            v |= self.bit() << i
        return v


def huffman(lengths):
    """Canonical code (RFC 1951 3.2.2) as {(length, code): symbol}."""
    table, code = {}, 0
    for n in range(1, 16):
        for sym, ln in enumerate(lengths):
            if ln == n:
                table[(n, code)] = sym
                code += 1
        code <<= 1
    return table


def decode(br, table):
    code = n = 0
    while True:
        code = (code << 1) | br.bit()
        n += 1
        if (n, code) in table:
            return table[(n, code)]


LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51,
            59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
LEN_EXTRA = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4 + [0]
DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385,
             513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]
DIST_EXTRA = [0, 0, 0, 0] + [i // 2 for i in range(2, 28)]
CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


def blocks(data):
    """Yield (kind, litlen_lengths or None, tokens) for each block."""
    br, last = Bits(data), 0
    while not last:
        last, kind = br.bit(), br.bits(2)
        if kind == 0:
            br.pos = (br.pos + 7) & ~7
            n = br.bits(16)
            br.bits(16)
            raw = data[br.pos >> 3:(br.pos >> 3) + n]
            br.pos += 8 * n
            yield "stored", None, [("lit", b) for b in raw]
            continue
        if kind == 1:
            ll = [8] * 144 + [9] * 112 + [7] * 24 + [8] * 8
            dl = [5] * 30
        else:
            hlit, hdist, hclen = br.bits(5) + 257, br.bits(5) + 1, br.bits(4) + 4
            cl = [0] * 19
            for i in range(hclen):
                cl[CL_ORDER[i]] = br.bits(3)
            clt, lens = huffman(cl), []
            while len(lens) < hlit + hdist:
                s = decode(br, clt)
                if s < 16:
                    lens.append(s)
                elif s == 16:
                    lens += [lens[-1]] * (3 + br.bits(2))
                elif s == 17:
                    lens += [0] * (3 + br.bits(3))
                else:
                    lens += [0] * (11 + br.bits(7))
            ll, dl = lens[:hlit], lens[hlit:]
        lt, dt, toks = huffman(ll), huffman(dl), []
        while True:
            s = decode(br, lt)
            if s < 256:
                toks.append(("lit", s))
            elif s == 256:
                break
            else:
                i = s - 257
                length = LEN_BASE[i] + br.bits(LEN_EXTRA[i])
                d = decode(br, dt)
                toks.append(("match", length, DIST_BASE[d] + br.bits(DIST_EXTRA[d])))
        yield ("fixed" if kind == 1 else "dynamic"), ll, toks


def run(*args):
    subprocess.run([BIN, *args], check=True, capture_output=True)


def save(fig, name):
    path = os.path.join(OUT, name)
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)
    print("wrote", os.path.relpath(path, REPO))


# --- figure 1: the message in the table ------------------------------------

def channel(work):
    secret = os.path.join(work, "secret.txt")
    with open(secret, "wb") as f:
        f.write(b"meet at the usual place, 0300\n")
    bare = os.path.join(work, "bare.bin")
    run("bare", secret, "-o", bare)
    first = next(blocks(open(bare, "rb").read()))
    coded = [ln > 0 for ln in first[1][:256]]

    msg = open(secret, "rb").read()
    framed = b"DF\x01" + len(msg).to_bytes(4, "big") + msg
    chunk = (framed + bytes(64))[:32]
    bits = [(chunk[i // 8] >> (7 - i % 8)) & 1 for i in range(256)]
    assert coded == [b == 1 for b in bits], "table does not match the chunk"

    fig, ax = plt.subplots(figsize=(7.2, 4.2))
    for p in range(256):
        r, c = divmod(p, 16)
        ax.add_patch(plt.Rectangle((c, 15 - r), 0.92, 0.92,
                                   color=BLUE if coded[p] else "#eeeeee"))
        if r < 1:
            ax.text(c + 0.46, 15.46, str(bits[p]), ha="center", va="center",
                    fontsize=7, color="white" if coded[p] else MUTED)
    ax.set_xlim(-0.2, 16.2)
    ax.set_ylim(-0.3, 16.6)
    ax.set_aspect("equal")
    ax.axis("off")
    for x, ch in ((4, "D"), (12, "F")):
        ax.annotate(f"'{ch}' = 0x{ord(ch):02x}", (x, 16.05), ha="center",
                    fontsize=9, color=INK)
    ax.set_title(f"bare.bin, block 1: {sum(coded)} of 256 literal symbols have a code\n"
                 "symbol p is coded when bit p of the 32-byte chunk is set",
                 fontsize=10, loc="left")
    ax.text(0, -0.25, "rows of 16 symbols, 0-255; top row = the first two bytes of the chunk",
            fontsize=8, color=MUTED, va="top")
    save(fig, "channel.png")


# --- figure 2: one cover, three encodings -----------------------------------

def watermark(work):
    raw = os.path.join(work, "abc.raw")
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    open(raw, "wb").write(c.compress(b"ABCDEFGH" * 3) + c.flush())
    run("variants", raw, "6", "-o", os.path.join(work, "av"))
    rows = [("cover", raw), ("variant 1", os.path.join(work, "av.1")),
            ("variant 5", os.path.join(work, "av.5"))]

    fig, ax = plt.subplots(figsize=(7.2, 2.6))
    for y, (label, path) in enumerate(reversed(rows)):
        toks = [t for _, _, ts in blocks(open(path, "rb").read()) for t in ts]
        x = 0
        for t in toks:
            if t[0] == "lit":
                ax.add_patch(plt.Rectangle((x, y), 1, 0.7, color="#dddddd", ec="white"))
                ax.text(x + 0.5, y + 0.35, chr(t[1]), ha="center", va="center", fontsize=8)
                x += 1
            else:
                _, length, dist = t
                ax.add_patch(plt.Rectangle((x, y), length, 0.7, color=BLUE, ec="white", lw=2))
                tag = f"match {length}, {dist} back" if length >= 8 else f"{length}, {dist}"
                ax.text(x + length / 2, y + 0.35, tag,
                        ha="center", va="center", fontsize=8, color="white")
                x += length
        size = os.path.getsize(path)
        ax.text(-0.5, y + 0.35, f"{label} ({size} B)", ha="right", va="center", fontsize=9)
    ax.set_xlim(-8.5, 24.5)
    ax.set_ylim(-0.4, 3.0)
    ax.axis("off")
    ax.text(24, -0.3, "grey: literals   blue: matches (length, distance)", ha="right",
            fontsize=8, color=MUTED)
    ax.set_title("ABCDEFGH ×3: the same 24 bytes, three token streams",
                 fontsize=10, loc="left")
    save(fig, "watermark.png")


# --- figure 3: coverage over time (the model) --------------------------------

def coverage():
    t = [i / 100 for i in range(0, 501)]
    cov = [1 - math.exp(-x) for x in t]
    fig, (a, b) = plt.subplots(1, 2, figsize=(8.4, 3.0))
    a.plot(t, [100 * c for c in cov], color=BLUE, lw=2)
    for goal in (0.5, 0.9, 0.99):
        x = -math.log(1 - goal)
        a.plot([x], [100 * goal], "o", ms=6, color=BLUE)
        a.annotate(f"{goal:.0%} at {x:.2f}", (x, 100 * goal),
                   xytext=(-78, 6) if goal > 0.95 else (8, -12),
                   textcoords="offset points", fontsize=8, color=INK)
    a.set_title("coverage", fontsize=10, loc="left")
    a.set_ylabel("% of the space seen")
    a.set_xlabel("time × windows/s ÷ space size")
    a.set_ylim(0, 105)
    b.plot(t, [100] * len(t), color=ORANGE, lw=2)
    b.plot(t, [100 * (1 - c) for c in cov], color=BLUE, lw=2)
    b.text(4.9, 103, "tries/s", color=ORANGE, ha="right", fontsize=9)
    b.text(1.2, 35, "new values/s", color=BLUE, fontsize=9)
    b.set_title("rates, as % of the starting rate", fontsize=10, loc="left")
    b.set_xlabel("time × windows/s ÷ space size")
    b.set_ylim(0, 112)
    for ax in (a, b):
        ax.grid(axis="y", color=GRID, lw=0.8)
        ax.set_xlim(0, 5)
    save(fig, "coverage.png")


# --- figure 4: thread scaling (measured 2026-11-10) -------------------------

def threads():
    n = [1, 4, 8, 16]
    measured = {"4 KiB cover": [21484, 82533, 148907, 161540],
                "64 KiB cover": [2052, 7640, 13800, 17606],
                "512 KiB cover": [256, 1058, 1885, 2426]}
    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    ax.plot(n, n, color=GRID, lw=1.5, ls="--")
    ax.text(15.6, 15.2, "linear", color=MUTED, fontsize=8, ha="right")
    for (label, rate), colour in zip(measured.items(), (BLUE, ORANGE, AQUA)):
        speed = [r / rate[0] for r in rate]
        ax.plot(n, speed, "o-", color=colour, lw=2, ms=5)
        ax.text(16.3, speed[-1], f"{label}: {speed[-1]:.1f}×", color=INK,
                fontsize=8, va="center")
    ax.axvline(8, color=GRID, lw=1)
    ax.text(8.2, 1, "8 physical cores", color=MUTED, fontsize=8)
    ax.set_xticks(n)
    ax.set_xlabel("threads")
    ax.set_ylabel("speed-up over 1 thread")
    ax.set_xlim(0, 16.5)
    ax.set_ylim(0, 17)
    ax.grid(axis="y", color=GRID, lw=0.8)
    ax.set_title("fancy grind, Ryzen 7 7840U", fontsize=10, loc="left")
    save(fig, "threads.png")


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        channel(work)
        watermark(work)
    coverage()
    threads()
