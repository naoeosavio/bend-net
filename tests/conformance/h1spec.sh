#!/usr/bin/env bash
# The H1 conformance gate (task-086). It builds the stress server from
# examples/http1/stress_h1.bend, runs the prober
# tests/conformance/h1spec.js against it and compares the failed cases
# with tests/conformance/h1spec.expected. The prober writes the same
# JUnit XML report as h2spec, and the gate reads that report.
#
# Exit codes: 0 no failure outside the expected list, 1 a new failure, 2
# the tool is missing, the port is busy, the server did not start or the
# server stopped mid-run in three attempts. A case of the expected list
# that now passes is printed and does not fail the run.
#
# A fresh-connection probe proves that the server still answers after a
# run, and a run that died in the middle repeats with a new server (the
# h2spec.sh shape).
set -u

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" || exit 1
cd "$root" || exit 1

bend_bin="${BEND:-bend}"
node_bin="${NODE:-$(command -v node || true)}"
port="${H1SPEC_PORT:-18961}"
if [ -z "$node_bin" ]; then
  printf 'node not found: install node or set NODE\n' >&2
  exit 2
fi

work="$(mktemp -d)" || exit 1
srv_pid=""

cleanup() {
  if [ -n "$srv_pid" ]; then
    kill "$srv_pid" 2>/dev/null
    wait "$srv_pid" 2>/dev/null
  fi
  rm -rf "$work"
}
trap cleanup EXIT

bin="$work/stress_h1"
printf 'build %s\n' "$bin"
if ! "$bend_bin" examples/http1/stress_h1.bend -o "$bin" \
  > "$work/build.log" 2>&1; then
  printf 'the build failed:\n' >&2
  tail -20 "$work/build.log" >&2
  exit 2
fi

if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
  printf 'port %s is busy: stop the other server\n' "$port" >&2
  exit 2
fi

printf 'serve 127.0.0.1:%s\n' "$port"

start_server() {
  "$bin" "$port" >> "$work/server.log" 2>&1 &
  srv_pid=$!
  for _ in $(seq 1 100); do
    grep -q LISTEN "$work/server.log" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

stop_server() {
  if [ -n "$srv_pid" ]; then
    kill "$srv_pid" 2>/dev/null
    wait "$srv_pid" 2>/dev/null
    srv_pid=""
  fi
  for _ in $(seq 1 50); do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || return 0
    sleep 0.1
  done
  return 1
}

attempt=1
while : ; do
  : > "$work/server.log"
  if ! start_server; then
    printf 'the server did not start:\n' >&2
    cat "$work/server.log" >&2
    exit 2
  fi

  printf 'run h1spec (attempt %s)\n' "$attempt"
  # The prober exits 1 when a case fails; the report is the result
  # that counts.
  "$node_bin" tests/conformance/h1spec.js \
    -h 127.0.0.1 -p "$port" -o 3 -j "$work/report.xml" \
    > "$work/h1spec.log" 2>&1
  # Liveness probe on a fresh connection while the server is still up:
  # the first case must pass, or the run was not whole. The summary
  # proves that the selector matched one case.
  probe_ok=""
  if "$node_bin" tests/conformance/h1spec.js \
      -h 127.0.0.1 -p "$port" -o 3 http1/1.1/1 \
      > "$work/probe.log" 2>&1; then
    grep -q '1 tests, 1 passed' "$work/probe.log" && probe_ok="1"
  fi
  stop_server

  if [ -z "$probe_ok" ]; then
    attempt=$((attempt + 1))
    if [ "$attempt" -gt 3 ]; then
      printf 'the server stopped after 3 runs:\n' >&2
      tail -5 "$work/probe.log" >&2
      exit 2
    fi
    printf 'the server stopped mid-run: retry with a new server\n'
    continue
  fi
  break
done

if [ ! -s "$work/report.xml" ]; then
  printf 'h1spec wrote no report:\n' >&2
  tail -20 "$work/h1spec.log" >&2
  exit 2
fi

# The failed case of each group: the classname attribute holds the
# spec id, like http1/2.1/3, and the failure element follows its
# testcase line. h2spec writes a failure element for a wrong answer and
# an error element for a broken connection; h1spec writes failure for
# both, and the pattern keeps the two names.
got="$work/failed.txt"
awk '
  /<testcase / {
    id = ""
    if (match($0, /classname="[^"]*"/)) {
      id = substr($0, RSTART + 11, RLENGTH - 12)
    }
  }
  /<failure>|<error>/ {
    print id
  }
' "$work/report.xml" | sort -u > "$got"

want="$work/want.txt"
grep -vE '^[[:space:]]*(#|$)' tests/conformance/h1spec.expected |
  sed 's/[[:space:]]*$//' | sort -u > "$want"

# tests/conformance/h1spec.expected is the list of known failures, not
# a list of runs that must fail again. A known failure that now passes
# is news, and the run continues. A failure that is not listed fails the
# gate, so the list holds every failure this box still shows.
new="$work/new.txt"
fixed="$work/fixed.txt"
if [ -s "$want" ]; then
  grep -Fxv -f "$want" "$got" > "$new" || true
  grep -Fxv -f "$got" "$want" > "$fixed" || true
else
  cp "$got" "$new"
  : > "$fixed"
fi

if [ -s "$fixed" ]; then
  printf 'now passing, remove the line from h1spec.expected:\n'
  sed 's/^/  /' "$fixed"
fi
if [ -s "$new" ]; then
  printf 'new failures:\n' >&2
  sed 's/^/  /' "$new" >&2
  exit 1
fi
printf 'h1spec: no new failure, %s known failure(s)\n' \
  "$(wc -l < "$want" | tr -d ' ')"
exit 0
