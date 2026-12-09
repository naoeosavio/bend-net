#!/usr/bin/env bash
# The three fetch shapes, one entry point: the rope response (fetch_resp),
# the 96 KiB flat body (fetch_bulk) and the chunked framing cases
# (fetch_chunk). Each file keeps its own golden; this runs them in order
# and fails on the first mismatch. e.g. `bash tests/http1/fetch_suite.sh`.
set -u
cd "$(dirname "$0")/../.." || exit 1
fail=0
for f in fetch_response fetch_bulk fetch_chunk; do
  out=$(bend "tests/http1/$f.bend" 2>/dev/null | grep -E '^[0-9]+$' | tail -1)
  want=$(grep -E '^#\|' "tests/http1/$f.bend" | tail -1 | cut -d'|' -f2)
  if [ "$out" = "$want" ]; then
    echo "$f ok ($out)"
  else
    echo "$f FAIL (got $out, want $want)"
    fail=1
  fi
done
exit "$fail"
