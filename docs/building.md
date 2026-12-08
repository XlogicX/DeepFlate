# Building and testing

If you are using an environment similar to my own Ubuntu 26.04 (Gnome/Wayland),
the below build instructions should get you going. Ideally you shouldn't have 
to make too many modifications on another system, but this has not been tested.

## Build

```
$ cargo build --release --workspace                # both binaries
$ cargo build --release                            # just the deepflate crate (no GUI)
$ cargo build --release --no-default-features      # codec only, no md-5/sha2, fancy compiled out
```

```
target/release/deepflate       ; codec, library, command line   Rust 1.87+
target/release/deepflate-gui   ; the GUI                        Rust 1.92+ (egui 0.35)
```

This was built in Rust 1.97. For the file chooser part of the GUI, it uses the
XDG portal and can follow light and dark mode.

## Desktop launcher

This is Gnome specific and what worked in my environment:

```sh
install -Dm755 target/release/deepflate-gui ~/.local/bin/deepflate-gui   # again after every rebuild
for s in 64 128 256; do
  mkdir -p ~/.local/share/icons/hicolor/${s}x${s}/apps
  magick assets/deepflate-icon-rounded.png -resize ${s}x${s} \
    ~/.local/share/icons/hicolor/${s}x${s}/apps/deepflate.png
done
cat > ~/.local/share/applications/deepflate.desktop <<EOF
[Desktop Entry]
Type=Application
Name=DeepFlate
Comment=Steganography for DEFLATE streams
Exec=$HOME/.local/bin/deepflate-gui
Icon=deepflate
Terminal=false
Categories=Utility;Security;
StartupWMClass=deepflate
EOF
```

If you're using Gnome on Wayland, you'd want to keep the `StartupWMClass=deepflate`
line or else the dock won't represent the icon correctly.

## Tests

```
$ cargo test --workspace
```

```
257  library tests
 31  command-line tests      ; these run the built deepflate binary
 18  DeflateDefector tests   ; the real --rip on every container type
 73  GUI tests               ; egui_kittest draws each panel with no window
```

Those are the counts as of 1.0.0. The DeflateDefector ones need Python 3 and a
copy of [DeflateDefector](https://github.com/XlogicX/DeflateDefector):

```
$ DEEPFLATE_DEFLATEDEFECTOR=/path/to/deflatedefector.py cargo test --test rip_interop
```

Without the variable it looks in `~/code/DeflateDefector/` (where mine lives),
and if it can't find it each test prints `SKIP` and passes.

## The rest of the tooling

```
$ cargo +nightly fuzz run decode -- -max_total_time=120      # 6 targets in fuzz/, all checked against zlib
$ cargo deny --workspace check                               # licenses + advisories (keep --workspace)
$ cargo audit
$ cargo test -p deepflate-gui docs_screenshots -- --ignored  # GUI screenshots in docs/images/ (needs wgpu)
$ scripts/docs-figures.py                                    # the other figures (matplotlib)
$ cat proptest-regressions/variate.txt                       # saved proptest failures, replayed first; one so far: lengths = [58, 64, 137]
$ scripts/run-mutants.sh                                     # cargo mutants under a 6 GB memory cap
```

[fuzz/README.md](../fuzz/README.md) says what each of the 6 fuzz targets
checks. Run cargo-deny without `--workspace` and it checks
the codec's 12 crates and skips the GUI's 351. Property tests (`proptest`) run
as part of `cargo test`.

29 GB: that's what `i *= 2` in place of `i += 2` ate in huffman.rs before
it took my desktop session down (`i` starts at 0, so it never moves). 23 GB:
what `+` in place of `%` ate in sha1's padding loop before it killed the
terminal. Both runs were cargo-mutants with no memory cap, which is why the
mutants script has one.
`MUTANTS_MEMORY_MAX` changes the cap (6 GB by default), and `.cargo/mutants.toml`
has the 22 mutants that are excluded as equivalent, each with a proof.
