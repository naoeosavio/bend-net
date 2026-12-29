#!/usr/bin/env bash
# Runs the H1 client Connection: close bench in one worktree.
# Usage: tests/http1/run_client_close_bench.sh <worktree> [runs]
set -euo pipefail

root="${1:?usage: $0 <worktree> [runs]}"
runs="${2:-1}"
bin_rel=".scratch/task-108-bench.bin"

cd "$root"
mkdir -p .scratch

needs_build=1
if [ -x "$bin_rel" ]; then
  if [ -z "$(find lib examples/http1/bench_client_close.bend -newer "$bin_rel" -print -quit 2>/dev/null)" ]; then
    needs_build=0
  fi
fi

if [ "$needs_build" -eq 1 ]; then
  bend examples/http1/bench_client_close.bend -o "$bin_rel" >/dev/null
fi

i=0
while [ "$i" -lt "$runs" ]; do
  "$bin_rel"
  i=$((i + 1))
done
