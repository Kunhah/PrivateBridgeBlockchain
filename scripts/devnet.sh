#!/usr/bin/env bash
# Launches a local development network and leaves it running in the foreground.
#
# Usage: scripts/devnet.sh [validators] [home]
#
# Every key on this network is derived from the chain ID, so anyone can forge
# any signature on it. It exists to run the software, not to hold value.
set -euo pipefail

VALIDATORS="${1:-4}"
HOME_DIR="${2:-./devnet}"
CHAIN_ID="${CHAIN_ID:-private-bridge-devnet}"
RPC_BASE="${RPC_BASE:-8545}"
P2P_BASE="${P2P_BASE:-9545}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE="$ROOT/target/release/pbb-node"
if [[ ! -x "$NODE" ]]; then
  echo "building (release, so proving is not painfully slow)..."
  cargo build --release --bin pbb-node --bin pbb-wallet
fi

mkdir -p "$HOME_DIR"
for ((i = 0; i < VALIDATORS; i++)); do
  "$NODE" init \
    --home "$HOME_DIR/node$i" \
    --chain-id "$CHAIN_ID" \
    --validators "$VALIDATORS" \
    --index "$i" \
    --block-time-ms 1000 >/dev/null
done
echo "initialised $VALIDATORS validator(s) under $HOME_DIR"

PIDS=()
cleanup() {
  echo
  echo "stopping devnet..."
  for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for ((i = 0; i < VALIDATORS; i++)); do
  peers=()
  for ((j = 0; j < VALIDATORS; j++)); do
    if [[ $j -ne $i ]]; then peers+=(--peer "127.0.0.1:$((P2P_BASE + j))"); fi
  done
  "$NODE" run \
    --home "$HOME_DIR/node$i" \
    --rpc "127.0.0.1:$((RPC_BASE + i))" \
    --p2p "127.0.0.1:$((P2P_BASE + i))" \
    "${peers[@]}" >"$HOME_DIR/node$i.log" 2>&1 &
  PIDS+=($!)
done

sleep 2
echo "devnet running:"
for ((i = 0; i < VALIDATORS; i++)); do
  echo "  node$i  rpc http://127.0.0.1:$((RPC_BASE + i))  log $HOME_DIR/node$i.log"
done
cat <<USAGE

Try it:
  target/release/pbb-wallet --home $HOME_DIR/alice new
  target/release/pbb-wallet --home $HOME_DIR/alice deposit --asset ETH --amount 1000000
  target/release/pbb-wallet --home $HOME_DIR/alice balance

Ctrl-C stops the network.
USAGE

wait
