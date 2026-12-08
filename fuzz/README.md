# DeepFlate fuzzing

Coverage-guided + differential fuzzing (cargo-fuzz / libFuzzer) — the highest-value
hardening for a codec that parses untrusted compressed data. Requires a nightly toolchain.

## Targets

| Target | Feeds | Asserts |
| --- | --- | --- |
| `decode` | arbitrary bytes → the parser | never panics; when **both** our decoder and stock zlib fully decode, they agree |
| `embed` | `(cover, message)` → `embed_with_cover` | carrier is valid DEFLATE and decompresses to exactly the cover (Invariants 1 + 3) |
| `wedge` | `(compressed, message)` → `wedge` | never panics; a successful wedge is valid DEFLATE preserving the cover |
| `lz_roundtrip` | arbitrary bytes → `lz::compress` | tokens replay to the input, and the emitted stream decompresses (zlib) to it |
| `variants` | arbitrary bytes → the watermark | never panics; every variant is valid DEFLATE (zlib), decompresses to the same bytes, and differs from every other variant |
| `container` | arbitrary bytes → `container::unwrap` / `rewrap` | never panics; rewrap then unwrap gives back the same core; a wedged container's core is DEFLATE zlib accepts, decompressing to the original cover |

## Running

```bash
cargo +nightly fuzz run <target> -- -max_total_time=120 -max_len=8192
cargo +nightly fuzz tmin <target> fuzz/artifacts/<target>/crash-<hash>   # minimize a crash
```
Corpora live in `fuzz/corpus/<target>/` (seeded from `tests/fixtures/*.bin`); the runner grows
them. A crash lands in `fuzz/artifacts/<target>/` — minimize it, add a `tests/` regression, fix,
then delete the artifact.

## Known non-bugs (do not "fix" the decoder for these)

flate2/miniz is **lenient about incomplete input**: it decodes empty input to zero bytes and
returns *partial* output on truncation, both `Ok`. DeepFlate is strict (RFC 1951 requires a
final block), so it returns `Err` there. That difference is expected — the `decode` target only
compares outputs when **both** decoders fully succeed.

## Findings so far

- **`wedge` accepted un-replayable input** (a parsed match whose distance points before the
  output start) and would re-emit an *invalid* carrier. `inflate` parses distances but does not
  validate them; `tokens_to_bytes` does. Fixed by validating the cover replays before embedding.
  Regression: `stego::tests::wedge_rejects_a_stream_that_parses_but_cannot_replay`.
