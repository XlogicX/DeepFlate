//! Wedge a message into an ALREADY-COMPRESSED cover (workflow a) and write the
//! result to stdout. The size line on stderr shows matches are preserved: the
//! wedge stays near the original *compressed* size, not the decompressed size.
//!
//!   cargo run --example wedge_demo > /tmp/wedge.bin
//!
//!   # decompresses to the original page:
//!   python3 -c 'import sys,zlib;sys.stdout.buffer.write(zlib.decompress(open("/tmp/wedge.bin","rb").read(),-15))'
//!
//!   # ...while --rip recovers the framed message:
//!   # (deflatedefector.py is from https://github.com/XlogicX/DeflateDefector)
//!   python3 deflatedefector.py --rip --e \
//!       --rip-out /tmp/ripped.bin --data /tmp/wedge.bin

use deepflate::stego::wedge;
use flate2::Compression;
use flate2::write::DeflateEncoder;
use std::io::Write;

fn main() {
    // A repetitive page, then compress it -> "an existing compressed blob".
    let cover =
        b"<html><body><ul><li>item</li><li>item</li><li>item</li></ul></body></html>".repeat(4);
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&cover).unwrap();
    let compressed = encoder.finish().unwrap();

    let message = b"an extra message wedged into a pre-compressed page";
    let stego = wedge(&compressed, message).unwrap();

    eprintln!("cover (decompressed): {} bytes", cover.len());
    eprintln!("compressed input:     {} bytes", compressed.len());
    eprintln!(
        "wedged output:        {} bytes (matches preserved)",
        stego.len()
    );
    std::io::stdout().write_all(&stego).unwrap();
}
