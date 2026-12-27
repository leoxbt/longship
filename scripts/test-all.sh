#!/bin/sh
# test-all.sh — the whole longship test suite in one command (D105).
#
#   scripts/test-all.sh            lint + Rust unit/integration tests + browser smoke + UI state matrix
#   scripts/test-all.sh --quick    the same without the slow workspace crates (server crate only)
#   scripts/test-all.sh --live     also the live end-to-end run on regtest (bitcoind + Docker electrs)
#   scripts/test-all.sh --only ui  one layer: lint | rust | smoke | states | live
#
# Layers, in order (each prints PASS/FAIL; the summary at the end lists them all):
#   lint    cargo clippy --workspace --all-targets          (must be clean)
#           + scripts/lint-journal.sh                        (no future send time in a log line, D127)
#           + scripts/lint-name.sh                           (no old project name outside history, D138)
#           + scripts/lint-contrast.cjs                      (token contrast >= 4.5:1 in both themes)
#           + scripts/hw-wasm-check.mjs                      (what the bhwi wasm needs between connect and the first command)
#           + scripts/lint-vault-state.cjs                   (every value the page holds is put back when a vault closes, D151; no timed wait or fetch outside api() left unbound to its vault, D154)
#   rust    cargo test --workspace --no-fail-fast            (gated regtest tests skip themselves)
#   smoke   scripts/ui-smoke.cjs                             (one long user journey on mocked routes)
#   states  scripts/ui-states.cjs                            (every screen × every state × two widths)
#   live    scripts/regtest-stack.sh up + scripts/e2e-regtest.cjs   (a real migration on regtest)
#           + scripts/e2e-regtest-multisig.cjs                      (from a 2-of-3 multisig, D118)
#           + scripts/e2e-regtest-background.cjs                    (sending while locked, D122)
#           + scripts/e2e-regtest-pace.cjs                          (change a running plan's pace, D126)
#
# Browser layers need Playwright: `npm install` once in the repo (package.json pins it and
# `npx playwright install chromium` fetches the browser), or point NODE_PATH at a directory
# that holds a playwright package. Screenshots land under target/ (gitignored).
set -u
cd "$(dirname "$0")/.."

QUICK=0; LIVE=0; ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --live) LIVE=1 ;;
    --only) shift; ONLY="$1" ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

# Playwright: the repo's own node_modules first, then an explicit NODE_PATH.
if [ -d node_modules/playwright ]; then
  export NODE_PATH="$(pwd)/node_modules${NODE_PATH:+:$NODE_PATH}"
fi
if ! node -e 'require("playwright")' >/dev/null 2>&1; then
  echo "note: Playwright not found — run 'npm install && npx playwright install chromium' (browser layers will fail)" >&2
fi

RESULTS=""
START_ALL=$(date +%s)
run() { # run <name> <command…>
  name="$1"; shift
  if [ -n "$ONLY" ] && [ "$ONLY" != "$name" ]; then return 0; fi
  printf '\n== %s ==\n' "$name"
  t0=$(date +%s)
  if "$@"; then status=PASS; else status=FAIL; fi
  dt=$(( $(date +%s) - t0 ))
  RESULTS="$RESULTS$(printf '%-7s %-5s %4ss' "$name" "$status" "$dt")\n"
}

# Tests that misfire under load run alone, after the others (`test-binary:name`, all in the
# server crate). The two api tests read a process-wide contact ledger and misfire about one
# run in four when the rest of the binary dials servers alongside them. The journey fold has
# a 3 s wall-clock budget and the isolated-stream test a 40 s send wait; both blew them while
# several worktrees built at once (deepen-core run, 2026-12-03).
SERIAL="api:server_discovery_runs_in_the_background_and_records_itself
api:events_route_labels_each_row_and_filters_by_level
journey:journey_folds_a_thousand_transactions_in_well_under_a_second
e2e_hostile:each_send_opens_its_own_isolated_stream"
SKIP=""; for t in $SERIAL; do SKIP="$SKIP --skip ${t#*:}"; done
rust_layer() {
  if [ "$QUICK" = 1 ]; then cargo test -p server --no-fail-fast -- $SKIP || return 1
  else cargo test --workspace --no-fail-fast -- $SKIP || return 1; fi
  for t in $SERIAL; do
    cargo test -p server --test "${t%%:*}" -- --exact "${t#*:}" --test-threads=1 || return 1
  done
}
lint_layer() {
  s=0
  cargo clippy --workspace --all-targets -- -D warnings || s=1
  scripts/lint-journal.sh || s=1
  scripts/lint-name.sh || s=1
  node scripts/lint-contrast.cjs || s=1
  node scripts/hw-wasm-check.mjs || s=1
  node scripts/lint-vault-state.cjs || s=1
  return $s
}
run lint lint_layer
run rust rust_layer
run smoke env UI_SCREENSHOTS=target/ui-smoke node scripts/ui-smoke.cjs
run states node scripts/ui-states.cjs
if [ "$LIVE" = 1 ] || [ "$ONLY" = live ]; then
  # Both runs go even when the first fails, so one report shows both (D118).
  run live sh -c 'scripts/regtest-stack.sh up || exit 1; s=0
    node scripts/e2e-regtest.cjs || s=1
    node scripts/e2e-regtest-multisig.cjs || s=1
    node scripts/e2e-regtest-background.cjs || s=1
    node scripts/e2e-regtest-pace.cjs || s=1
    exit $s'
fi

printf '\n== summary (%ss) ==\n' "$(( $(date +%s) - START_ALL ))"
printf '%b' "$RESULTS"
case "$RESULTS" in *FAIL*) exit 1 ;; esac
exit 0
