//! Embed a message into a carrier that decompresses to a real HTML cover — the
//! message lives in the Huffman tables — and write the raw-DEFLATE stream to
//! stdout. Two things should hold for the output:
//!
//!   cargo run --example rip_demo > /tmp/stego.bin
//!
//!   # 1. It decompresses to the innocent cover:
//!   python3 -c 'import sys,zlib;sys.stdout.buffer.write(zlib.decompress(open("/tmp/stego.bin","rb").read(),-15))'
//!
//!   # 2. ...while --rip recovers the framed message ("DF" + version + len + bytes):
//!   # (deflatedefector.py is from https://github.com/XlogicX/DeflateDefector)
//!   python3 deflatedefector.py --rip --e \
//!       --rip-out /tmp/ripped.bin --data /tmp/stego.bin

use deepflate::stego::embed_with_cover;
use std::io::Write;

fn main() {
    let cover = b"<html><body>Nothing to see here, just an ordinary page.</body></html>";
    let message = b"But actually, there's something unusual coded into the tables!";
    std::io::stdout()
        .write_all(&embed_with_cover(cover, message))
        .unwrap();
}
