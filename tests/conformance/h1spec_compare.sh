#!/usr/bin/env bash
# h1spec_compare: runs h1spec against the Bend fixture
# (examples/http1/stress_h1.bend) and against the node:http reference
# (tests/conformance/stress_h1_node.js), and prints the cases where the
# two runs differ.
#
# A difference is news, not a failure. It shows a server choice: the
# Bend lane or the node server departs from the rule. The two known
# Bend deviations (h1spec.expected) appear here as bend FAIL and node
# PASS. A case that fails on both points at the prober or at the rule.
#
# Exit codes: 0 the table printed, 2 the tool is missing, a port is
# busy, a server did not start or a run wrote no report. The two runs
# are diagnostics: a failed case does not change the exit code.
set -u

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" || exit 1
cd "$root" || exit 1

bend_bin="${BEND:-bend}"
node_bin="${NODE:-$(command -v node || true)}"
bend_port="${H1SPEC_PORT:-18961}"
node_port="${H1SPEC_NODE_PORT:-18962}"
if [ -z "$node_bin" ]; then
  printf 'node not found: install node or set NODE\n' >&2
  exit 2
fi

work="$(mktemp -d)" || exit 1
bend_pid=""
node_pid=""

cleanup() {
  if [ -n "$bend_pid" ]; then
    kill "$bend_pid" 2>/dev/null
    wait "$bend_pid" 2>/dev/null
  fi
  if [ -n "$node_pid" ]; then
    kill "$node_pid" 2>/dev/null
    wait "$node_pid" 2>/dev/null
  fi
  if [ "${H1SPEC_KEEP:-0}" = "1" ]; then
    printf 'kept %s\n' "$work"
  else
    rm -rf "$work"
  fi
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

for port in "$bend_port" "$node_port"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    printf 'port %s is busy: stop the other server\n' "$port" >&2
    exit 2
  fi
done

printf 'serve bend 127.0.0.1:%s\n' "$bend_port"
"$bin" "$bend_port" > "$work/bend.log" 2>&1 &
bend_pid=$!
printf 'serve node 127.0.0.1:%s\n' "$node_port"
"$node_bin" tests/conformance/stress_h1_node.js "$node_port" \
  > "$work/node.log" 2>&1 &
node_pid=$!

wait_listen() {
  for _ in $(seq 1 100); do
    grep -q LISTEN "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

for pair in "bend:$work/bend.log" "node:$work/node.log"; do
  name="${pair%%:*}"
  log="${pair#*:}"
  if ! wait_listen "$log"; then
    printf 'the %s server did not start:\n' "$name" >&2
    cat "$log" >&2
    exit 2
  fi
done

run_prober() {
  "$node_bin" tests/conformance/h1spec.js \
    -h 127.0.0.1 -p "$1" -o 3 -j "$2" > "$3" 2>&1
}

probe() {
  "$node_bin" tests/conformance/h1spec.js \
    -h 127.0.0.1 -p "$1" -o 3 http1/1.1/1 > "$2" 2>&1 &&
    grep -q '1 tests, 1 passed' "$2"
}

printf 'run h1spec vs bend\n'
run_prober "$bend_port" "$work/bend.xml" "$work/bend.run.log"
printf 'run h1spec vs node\n'
run_prober "$node_port" "$work/node.xml" "$work/node.run.log"

# A fresh connection proves that both servers still answer after the
# runs, so a dead server cannot fill the table with false failures.
if ! probe "$bend_port" "$work/bend.probe.log"; then
  printf 'the bend server stopped mid-run:\n' >&2
  tail -5 "$work/bend.probe.log" >&2
  exit 2
fi
if ! probe "$node_port" "$work/node.probe.log"; then
  printf 'the node server stopped mid-run:\n' >&2
  tail -5 "$work/node.probe.log" >&2
  exit 2
fi

kill "$bend_pid" 2>/dev/null
wait "$bend_pid" 2>/dev/null
bend_pid=""
kill "$node_pid" 2>/dev/null
wait "$node_pid" 2>/dev/null
node_pid=""

for report in "$work/bend.xml" "$work/node.xml"; do
  if [ ! -s "$report" ]; then
    printf 'h1spec wrote no report at %s\n' "$report" >&2
    exit 2
  fi
done

# One "id status" line per case. The classname attribute holds the case
# id, and a failure element follows its testcase line.
results() {
  awk '
    /<testcase / {
      id = ""
      if (match($0, /classname="[^"]*"/)) {
        id = substr($0, RSTART + 11, RLENGTH - 12)
      }
      status[id] = "PASS"
    }
    /<failure>|<error>/ {
      status[id] = "FAIL"
    }
    END {
      for (key in status) {
        print key, status[key]
      }
    }
  ' "$1" | sort
}

results "$work/bend.xml" > "$work/bend.txt"
results "$work/node.xml" > "$work/node.txt"

pass_count() {
  awk '$2 == "PASS" { total += 1 } END { print total + 0 }' "$1"
}

printf '\n%-12s %-6s %-6s\n' case bend node
differ=0
shown=0
while read -r id bend_status node_status; do
  if [ "$bend_status" != "$node_status" ]; then
    differ=$((differ + 1))
  fi
  if [ "$bend_status" != "PASS" ] || [ "$node_status" != "PASS" ]; then
    printf '%-12s %-6s %-6s\n' "$id" "$bend_status" "$node_status"
    shown=$((shown + 1))
  fi
done < <(join -a 1 -a 2 -e MISSING -o 0,1.2,2.2 \
  "$work/bend.txt" "$work/node.txt")
if [ "$shown" -eq 0 ]; then
  printf 'no case fails on either server\n'
fi

total="$(wc -l < "$work/bend.txt" | tr -d ' ')"
printf '\n%s cases: bend %s pass, node %s pass, %s differ\n' \
  "$total" "$(pass_count "$work/bend.txt")" \
  "$(pass_count "$work/node.txt")" "$differ"
