<p align="center">
  <img src="assets/deepflate-hero.png" alt="DeepFlate" width="640">
</p>

<h1 align="center">DeepFlate</h1>
<p align="center"><em>Steganography and watermarking for DEFLATE streams.</em></p>

---

DeepFlate is a tool that abuses ambiguities in deflate compression. You can
embed hidden data in a compressed file by encoding right into a huffman table.
You can also take advantage of the exponential ways to describe data in a
compressed way in LZ77 to have bit identical (uncompressed) variants. Taking
that a step further you can have files with 'fancy' hashes of your choosing
(again, without disrupting the exact uncompressed content). You can stack
tese features into a file with hidden embedded data that also has a fancy
hash. This all can be done by supplying a compressed file and choosing which
manipulations, or you can give uncompressed data and let DeepFlate package
it up for you. DeepFlate supports many different deflate formats (.gz, .png,
.zip, etc...).


```
$ deepflate wedge cover.png secret.txt -o out.png
$ file out.png
out.png: PNG image data, 64 x 48, 8-bit/color RGB, non-interlaced
$ wc -c secret.txt cover.png out.png
 30 secret.txt
135 cover.png
265 out.png
430 total
```

Both PNGs inflate to the same 9,264 bytes of pixels (checked).

## Commands

```
wedge      ; message into a file that's already compressed, same kind of file out
cover      ; raw file in, DEFLATE stream with the message out
bare       ; DEFLATE that inflates to nothing; all message
variants   ; N copies, different bytes, same content (watermarking)
fancy      ; grind until the MD5/SHA-256/CRC-32 has your hex in it
```

```
$ deepflate cover page.txt secret.txt -o carrier.bin
$ deepflate variants report.zip 8 -o mark            # mark.0 .. mark.7
$ deepflate fancy cover.zip c0de --wedge secret.txt -o out.zip   # message + c0de in the MD5
```

## Decoding an Embedded message

[DeflateDefector](https://github.com/XlogicX/DeflateDefector) is the tool that can
extract a DeepFlate embedded message. DeflateDefector is typically used to detect
anomalies in deflate and this surely is one. DeflateDefector knows how to parse
and extract from pretty much the same file formats that DeepFlate can package in.

```
$ deflatedefector --rip --rip-out got.txt --deframe --data out.png
Wrote 30 bytes to got.txt -- deframed a DeepFlate v1 payload of 30 byte(s) (dropped a 7-byte header and 27 pad byte(s))
```

Keep in mind that there is no encryption built in, so if you'd like that extra
layer of protection, be sure to handle that part yourself before embedding the
message.

## Formats

The file type is detected from the file's contents, and the output is the
same type as the input:

```
raw DEFLATE, gzip, zlib
PNG               ; the IDAT chunks
ZIP               ; and its relatives: .docx .xlsx .pptx .odt .epub .jar .apk .ipa .whl .nupkg .kmz .cbz .3mf
PDF               ; /FlateDecode streams
TIFF              ; Deflate strips; DNG and GeoTIFF too
WOFF 1.0
SWF               ; compressed (CWS)
.mca / .mcr       ; Minecraft region files
.pack             ; git packfiles
```

## The GUI

There is also a GUI, `deepflate-gui`, that can do everything the command line
does. I spent a fair amount of time on the heatmap in the fancy checksum panel;
you can click on the target and zoom in until every cell is a single hex value.
This screenshot is grinding for an MD5 that starts with `c0ffee`:

<p align="center">
  <img src="docs/images/gui-fancy-running.png" alt="fancy grind" width="560">
</p>

## Building

```
$ cargo build --release --workspace
```

You will need Rust 1.87 or newer for `deepflate`, and 1.92 or newer for
`deepflate-gui` (egui 0.35 requires it). The binaries are put in
`target/release/`.

## Tested on

So far I have only tested this tool on the platform I've developed it on, which
is Ubuntu 26.04 with Gnome on Wayland. I will likely try this on macOS next.

## Documentation

More detailed documentation is in the docs folder. I would start with
[commands](docs/commands.md), then [the GUI](docs/gui.md),
[fancy checksums](docs/fancy.md), [how it works](docs/internals.md), and
[building and testing](docs/building.md).

## License

GPL-3.0-only ([LICENSE](LICENSE)).

The dependencies are all permissive (MIT/Apache/etc)

`cargo deny --workspace check` makes sure that it's enforced.
