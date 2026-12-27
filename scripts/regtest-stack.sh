#!/bin/sh
# regtest-stack.sh — the local regtest stack behind the live end-to-end run
# (scripts/e2e-regtest.cjs; see CONTRIBUTING.md for the test layers).
#
#   scripts/regtest-stack.sh up            start bitcoind -regtest on $HOME/.bitcoin-regtest
#                                          (reused when already running), load or create the
#                                          "miner" Core wallet and give it spendable coins,
#                                          (re)create the electrs-regtest Docker container with
#                                          the CURRENT rpc cookie (electrs bakes it in, so the
#                                          container must be recreated after a bitcoind restart),
#                                          wait until electrs answers server.version on 60401
#                                          and has indexed the chain tip.
#   scripts/regtest-stack.sh down          remove the electrs container and stop bitcoind.
#                                          The datadir is never deleted.
#   scripts/regtest-stack.sh status        bitcoind height, loaded wallets, container, electrs tip.
#   scripts/regtest-stack.sh mine N        mine N blocks to the miner wallet.
#   scripts/regtest-stack.sh fund ADDR AMT send AMT BTC from the miner to ADDR (not mined).
#
# Needs: bitcoind + bitcoin-cli (brew install bitcoin), Docker running, the mempool/electrs
# image (pulled on first use), nc. Everything is idempotent: `up` on a running stack checks
# it and returns. The only Core wallet this script touches is "miner"; the e2e script creates
# its own wallets with an "e2e-" prefix. Exit 1 with the reason on anything it cannot do.
set -eu

export PATH="/opt/homebrew/bin:/opt/homebrew/opt/bitcoin/bin:/usr/local/opt/bitcoin/bin:/usr/local/bin:$PATH"
DATADIR="${BITCOIN_REGTEST_DATADIR:-$HOME/.bitcoin-regtest}"
CONTAINER="electrs-regtest"
IMAGE="mempool/electrs:latest"
ELECTRS_PORT=60401
RPC_PORT=18443

cli() { bitcoin-cli -regtest -datadir="$DATADIR" "$@"; }
miner() { cli -rpcwallet=miner "$@"; }
die() { echo "regtest-stack: $*" >&2; exit 1; }
rpc_up() { cli getblockchaininfo >/dev/null 2>&1; }

# One Electrum JSON-RPC call against the local electrs; prints the raw response line.
electrum() {
  printf '{"id":1,"method":"%s","params":%s}\n' "$1" "${2:-[]}" | nc -w 2 127.0.0.1 "$ELECTRS_PORT" 2>/dev/null | head -n 1
}
electrs_tip() {
  electrum blockchain.headers.subscribe | sed -n 's/.*"height":\([0-9]*\).*/\1/p'
}

need() { command -v "$1" >/dev/null 2>&1 || die "$1 is not installed ($2)"; }

start_bitcoind() {
  if rpc_up; then echo "bitcoind: already running (height $(cli getblockcount))"; return; fi
  need bitcoind "brew install bitcoin"
  mkdir -p "$DATADIR"
  echo "bitcoind: starting on $DATADIR"
  bitcoind -regtest -datadir="$DATADIR" -daemon -fallbackfee=0.0002 -server \
    -rpcallowip=0.0.0.0/0 -rpcbind=127.0.0.1 >/dev/null
  # `-rpcwait` alone gives up at once while the cookie file does not exist yet (the daemon
  # writes it a moment after forking), so poll: cookie present, then RPC answering.
  i=0
  while ! rpc_up; do
    i=$((i + 1))
    [ $i -le 90 ] || die "bitcoind did not answer on 127.0.0.1:$RPC_PORT within 90 s (see $DATADIR/regtest/debug.log)"
    sleep 1
  done
  echo "bitcoind: up (height $(cli getblockcount))"
}

load_miner() {
  if cli listwallets | grep -q '"miner"'; then return; fi
  if cli loadwallet miner >/dev/null 2>&1; then echo "miner wallet: loaded"; return; fi
  cli -named createwallet wallet_name=miner descriptors=true >/dev/null
  echo "miner wallet: created"
}

ensure_coins() {
  # Spendable = mature (101+ blocks) coinbase outputs. A fresh chain needs 101 blocks; an old
  # one whose subsidy has halved to nothing may need more — mine until there is at least 5 BTC.
  tries=0
  while :; do
    trusted=$(miner getbalances | sed -n 's/.*"trusted": *\([0-9.]*\).*/\1/p' | head -n 1)
    enough=$(echo "${trusted:-0} >= 5" | bc)
    if [ "$enough" = "1" ]; then echo "miner wallet: $trusted BTC spendable"; return; fi
    tries=$((tries + 1))
    [ "$tries" -le 20 ] || die "the miner wallet still has only ${trusted:-0} BTC after mining 2020 blocks"
    echo "miner wallet: $trusted BTC spendable — mining 101 blocks"
    miner generatetoaddress 101 "$(miner getnewaddress)" >/dev/null
  done
}

start_electrs() {
  need docker "Docker Desktop must be installed and running"
  docker info >/dev/null 2>&1 || die "Docker is not running"
  cookie=$(cat "$DATADIR/regtest/.cookie")
  if docker inspect "$CONTAINER" >/dev/null 2>&1; then
    running=$(docker inspect -f '{{.State.Running}}' "$CONTAINER")
    baked=$(docker inspect -f '{{json .Config.Cmd}}' "$CONTAINER")
    case "$baked" in
      *"$cookie"*) same_cookie=1 ;;
      *) same_cookie=0 ;;
    esac
    if [ "$running" = "true" ] && [ "$same_cookie" = "1" ] && [ -n "$(electrs_tip)" ]; then
      echo "electrs: container already running with the current cookie"
      return
    fi
    echo "electrs: recreating the container (running=$running, cookie current=$same_cookie)"
    docker rm -f "$CONTAINER" >/dev/null
  fi
  # Docker gives host.docker.internal an IPv6 address too, nothing answers on it, and electrs
  # takes whichever comes first: name the IPv4 one (the name itself where there is none).
  host=$(docker run --rm --entrypoint getent "$IMAGE" ahostsv4 host.docker.internal 2>/dev/null | awk 'NR == 1 { print $1 }')
  docker run -d --name "$CONTAINER" -p "$ELECTRS_PORT:$ELECTRS_PORT" \
    -v "$DATADIR:/root/.bitcoin:ro" "$IMAGE" \
    --network regtest --daemon-dir /root/.bitcoin \
    --daemon-rpc-addr "${host:-host.docker.internal}:$RPC_PORT" --cookie "$cookie" \
    --electrum-rpc-addr "0.0.0.0:$ELECTRS_PORT" >/dev/null
  echo "electrs: container started"
}

wait_electrs() {
  height=$(cli getblockcount)
  i=0
  while [ $i -lt 90 ]; do
    tip=$(electrs_tip)
    if [ -n "$tip" ] && [ "$tip" -ge "$height" ]; then
      echo "electrs: answering on $ELECTRS_PORT, indexed to block $tip"
      return
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" != "true" ]; then
      docker logs --tail 20 "$CONTAINER" >&2 2>/dev/null || true
      die "the electrs container stopped (see the log above)"
    fi
    i=$((i + 1)); sleep 1
  done
  docker logs --tail 20 "$CONTAINER" >&2 2>/dev/null || true
  die "electrs did not reach the tip ($height) within 90 s"
}

cmd_up() {
  need bitcoin-cli "brew install bitcoin"
  start_bitcoind
  load_miner
  ensure_coins
  start_electrs
  wait_electrs
  echo "stack: up — bitcoind 127.0.0.1:$RPC_PORT, electrs tcp://127.0.0.1:$ELECTRS_PORT"
}

cmd_down() {
  if docker inspect "$CONTAINER" >/dev/null 2>&1; then docker rm -f "$CONTAINER" >/dev/null && echo "electrs: container removed"; fi
  if rpc_up; then
    cli stop >/dev/null
    i=0
    while rpc_up && [ $i -lt 60 ]; do i=$((i + 1)); sleep 1; done
    echo "bitcoind: stopped (datadir kept at $DATADIR)"
  else
    echo "bitcoind: not running"
  fi
}

cmd_status() {
  if rpc_up; then
    echo "bitcoind: up, height $(cli getblockcount), wallets $(cli listwallets | tr -d '\n ')"
  else
    echo "bitcoind: down"
  fi
  if docker inspect "$CONTAINER" >/dev/null 2>&1; then
    echo "electrs container: $(docker inspect -f '{{.State.Status}}' "$CONTAINER")"
  else
    echo "electrs container: absent"
  fi
  tip=$(electrs_tip)
  if [ -n "$tip" ]; then echo "electrs: answering on $ELECTRS_PORT, tip $tip"; else echo "electrs: not answering on $ELECTRS_PORT"; fi
}

cmd_mine() {
  n="${1:-1}"
  rpc_up || die "bitcoind is not running (scripts/regtest-stack.sh up)"
  miner generatetoaddress "$n" "$(miner getnewaddress)" >/dev/null
  echo "mined $n block(s) — height $(cli getblockcount)"
}

cmd_fund() {
  [ $# -eq 2 ] || die "usage: fund ADDR AMT"
  rpc_up || die "bitcoind is not running (scripts/regtest-stack.sh up)"
  miner sendtoaddress "$1" "$2"
}

case "${1:-}" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  mine) shift; cmd_mine "$@" ;;
  fund) shift; cmd_fund "$@" ;;
  *) echo "usage: $0 up|down|status|mine N|fund ADDR AMT" >&2; exit 2 ;;
esac
