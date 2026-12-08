#!/usr/bin/env bash
#
# cargo-mutants, wrapped so it cannot run without a memory cap.
#
# Why this script exists instead of a documented command line: on 2026-07-28 a run
# was launched without the cap, `replace % with + in sha1` turned the SHA-1 padding
# loop into an infinite `Vec::push`, and the test binary reached 23 GB. That is a
# *global* OOM on a 30 GB box, so the kernel killed the terminal scope and took the
# whole session with it. A cap you have to remember to type is a cap that gets
# skipped, so every invocation goes through here.
#
# Usage: scripts/run-mutants.sh [any cargo-mutants args]
#
# Env knobs:
#   MUTANTS_MEMORY_MAX  scope memory ceiling (default 6G)
#   MUTANTS_TMPDIR      build-dir location (default ~/.cache/cargo-mutants-deepflate)

set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cap="${MUTANTS_MEMORY_MAX:-6G}"

# cargo-mutants copies the source tree and builds it under TMPDIR, once per -j job.
# On this machine /tmp is a 16 GB tmpfs, i.e. RAM, so the default location makes
# every parallel build compete with the tests for the very thing we are capping.
# Keep the build dirs on real disk - and OUTSIDE the repo, because the copy is of
# the whole tree: a TMPDIR under $repo gets copied into its own build dir, which
# then contains another TMPDIR, until the path blows past PATH_MAX (errno 36).
tmp="${MUTANTS_TMPDIR:-$HOME/.cache/cargo-mutants-deepflate}"

if ! command -v systemd-run >/dev/null 2>&1; then
    echo "run-mutants.sh: systemd-run not found - refusing to run uncapped." >&2
    echo "  A mutant that breaks a loop-advance expression allocates until the" >&2
    echo "  machine dies. Run under an equivalent cgroup limit, or not at all." >&2
    exit 1
fi

case "$(cd "$(dirname "$tmp")" 2>/dev/null && pwd)/$(basename "$tmp")" in
    "$repo"/*)
        echo "run-mutants.sh: TMPDIR ($tmp) is inside the repo." >&2
        echo "  cargo-mutants copies the tree into it, recursively. Pick a path outside." >&2
        exit 1
        ;;
esac

mkdir -p "$tmp"

# OOMPolicy=continue is load-bearing: without it, systemd reacts to an in-cgroup
# kill by stopping the whole unit, which aborts the entire run as "interrupted"
# instead of just recording that one mutant as caught.
# MemorySwapMax=0 stops a runaway from grinding the box into swap first.
exec systemd-run --user --scope --collect \
    -p "MemoryMax=$cap" \
    -p MemorySwapMax=0 \
    -p OOMPolicy=continue \
    env "TMPDIR=$tmp" cargo mutants "$@"
