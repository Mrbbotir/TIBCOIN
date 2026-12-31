#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export TIB_WALLET_PASSPHRASE="local-testnet-smoke-passphrase"
export TIB_RPC_TOKEN="local-testnet-smoke-token-0123456789abcdef"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TMP_DIR="$(mktemp -d)"
NODE_A_LOG="$TMP_DIR/node-a.log"
NODE_B_LOG="$TMP_DIR/node-b.log"
NODE_A_PID=""
NODE_B_PID=""

cleanup() {
    if [[ -n "$NODE_A_PID" ]]; then
        kill "$NODE_A_PID" 2>/dev/null || true
    fi
    if [[ -n "$NODE_B_PID" ]]; then
        kill "$NODE_B_PID" 2>/dev/null || true
    fi
    wait 2>/dev/null || true
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

RPC_A="127.0.0.1:39432"
RPC_B="127.0.0.1:39442"
P2P_A="127.0.0.1:39433"
P2P_B="127.0.0.1:39443"

cargo build --workspace --bins

target/debug/tib-wallet init --wallet "$TMP_DIR/alice.json" --network regtest >/dev/null
target/debug/tib-wallet init --wallet "$TMP_DIR/bob.json" --network regtest >/dev/null

ALICE_ADDRESS="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["address"])' "$TMP_DIR/alice.json")"
BOB_ADDRESS="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["address"])' "$TMP_DIR/bob.json")"

target/debug/tib-node --network regtest --data-path "$TMP_DIR/a.redb" \
    --p2p-addr "$P2P_A" --rpc-addr "$RPC_A" --rpc-token "$TIB_RPC_TOKEN" >"$NODE_A_LOG" 2>&1 &
NODE_A_PID=$!

for _ in $(seq 1 100); do
    if curl -fsS "http://$RPC_A" \
        -H "Authorization: Bearer $TIB_RPC_TOKEN" \
        -H "Content-Type: application/json" \
        --data '{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":{}}' \
        >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done

target/debug/tib-node --network regtest --data-path "$TMP_DIR/b.redb" \
    --p2p-addr "$P2P_B" --rpc-addr "$RPC_B" --rpc-token "$TIB_RPC_TOKEN" \
    --peer "$P2P_A" >"$NODE_B_LOG" 2>&1 &
NODE_B_PID=$!

target/debug/tib-miner --rpc-url "$RPC_A" --address "$ALICE_ADDRESS" --threads 2 --max-blocks 3

target/debug/tib-wallet send \
    --wallet "$TMP_DIR/alice.json" \
    --to "$BOB_ADDRESS" \
    --amount 10 \
    --fee 0.05 \
    --rpc-url "$RPC_A"

target/debug/tib-miner --rpc-url "$RPC_A" --address "$ALICE_ADDRESS" --threads 2 --max-blocks 1

for _ in $(seq 1 100); do
    BALANCE="$(target/debug/tib-wallet balance --wallet "$TMP_DIR/bob.json" --rpc-url "$RPC_B" 2>/dev/null || true)"
    if grep -q "Spendable: 10.00000000 TIB" <<<"$BALANCE"; then
        printf '%s\n' "$BALANCE"
        exit 0
    fi
    sleep 0.1
done

echo "Node B did not reach the expected 10 TIB balance" >&2
echo "Node A log:" >&2
cat "$NODE_A_LOG" >&2
echo "Node B log:" >&2
cat "$NODE_B_LOG" >&2
exit 1
