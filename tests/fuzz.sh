#!/bin/sh
# Feeds every parser with random data for some seconds (60). A crash is printed
# in Base64, and kept in fuzz/artifacts. Needs cargo-fuzz.
set -eu
cd "$(dirname "$0")/.."
seconds=${1:-60}
# The other workflows and the image use stable Rust; only this needs nightly.
toolchain=${FUZZ_TOOLCHAIN:-nightly}
targets="proxy_protocol query response lists"

cargo "+$toolchain" fuzz build
pids=
for target in $targets; do
    mkdir -p "fuzz/corpus/$target" "fuzz/artifacts/$target"
    cargo "+$toolchain" fuzz run "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- \
        -max_total_time="$seconds" -timeout=10 -rss_limit_mb=3000 -max_len=4096 \
        >"fuzz/artifacts/$target.log" 2>&1 &
    pids="$pids $!"
done
failed=0
for pid in $pids; do
    wait "$pid" || failed=1
done
for target in $targets; do
    echo "== $target"
    if [ "$failed" = 0 ]; then
        tail -n 1 "fuzz/artifacts/$target.log"
    else
        tail -n 40 "fuzz/artifacts/$target.log"
    fi
done
exit "$failed"
