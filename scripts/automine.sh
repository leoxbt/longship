#!/bin/sh
# automine.sh — mine 1 regtest block every 20s to the miner wallet, forever.
# Regtest confirmations need blocks; without this, broadcast/confirm flows hang.
# Usage:  sh scripts/automine.sh &   (or: nohup sh scripts/automine.sh >/dev/null 2>&1 &)
# Stop:   kill $(cat /tmp/automine.pid)
# Requires: bitcoind -regtest -datadir=~/.bitcoin-regtest running, and a "miner" wallet loaded
# (see scripts/regtest-stack.sh for local regtest setup).
export PATH="/usr/local/opt/bitcoin/bin:$PATH"
echo $$ > /tmp/automine.pid
while true; do
  bitcoin-cli -regtest -datadir="$HOME/.bitcoin-regtest" \
    -rpcwallet=miner generatetoaddress 1 "$(bitcoin-cli -regtest \
    -datadir="$HOME/.bitcoin-regtest" -rpcwallet=miner getnewaddress)" >/dev/null 2>&1
  sleep 20
done
