# Testnet Deployment

This guide starts three connected Testnet nodes and a CPU miner. It does not create
or fund a privileged wallet; miners supply their own testnet payout address.

## Docker Compose

Install Docker Engine and the Compose plugin, then prepare a long, randomly generated
RPC token and a valid Testnet mining address:

```sh
export TIB_RPC_TOKEN="$(openssl rand -hex 32)"
export MINER_ADDRESS='tib1...'
docker compose -f deploy/docker-compose.testnet.yml up --build -d
docker compose -f deploy/docker-compose.testnet.yml logs -f node1 node2 node3 miner
```

The Compose network has three independent persistent node databases. `node2` and
`node3` bootstrap from `node1`; the miner submits work over the private Compose
network. The Compose file publishes only node1's P2P TCP port (`19333`) to the host.
RPC (`19332`) stays on the private Compose network.

## Running Nodes on Separate Hosts

Install the release binaries from a `v*` GitHub release and verify the archive first:

```sh
sha256sum --check SHA256SUMS
tar -xzf tibcoin-vVERSION-linux-x86_64.tar.gz
sudo install -m 0755 tib-node tib-miner tib-wallet /usr/local/bin/
```

Run a seed node with a stable public IP or DNS name. Bind P2P to the host's public
interface (or `0.0.0.0`) and configure the node's RPC token:

```sh
export TIB_RPC_TOKEN="$(openssl rand -hex 32)"
tib-node --network testnet --data-path /var/lib/tibcoin/chain.redb \
  --p2p-addr 0.0.0.0:19333 --rpc-addr 127.0.0.1:19332
```

Use the same `TIB_RPC_TOKEN` only for processes that must call that node's RPC.
Other nodes join by adding one or more `--peer seed.example.net:19333` arguments.
For systemd deployments, install `deploy/tib-node.service`, create a dedicated
`tibcoin` system account, write `TIB_RPC_TOKEN=<random-token>` to
`/etc/tibcoin/tib-node.env` with mode `0600`, then enable the unit:

```sh
sudo install -d -m 0750 /etc/tibcoin
sudo chmod 0600 /etc/tibcoin/tib-node.env
sudo systemctl daemon-reload
sudo systemctl enable --now tib-node
```

## Firewall and RPC Safety

Allow inbound TCP `19333` for P2P on seed nodes. Do not expose unauthenticated RPC.
The built-in RPC server uses HTTP (not TLS), so keep `19332` bound to loopback or a
private network. For remote miners, place an HTTPS/TLS reverse proxy or VPN in front
of RPC and restrict access; the proxy must preserve the
`Authorization: Bearer <token>` header. Do not distribute a shared token over
unencrypted public HTTP.

Wallet files are encrypted with Argon2id and XChaCha20-Poly1305. Set
`TIB_WALLET_PASSPHRASE` in the wallet process environment or pass `--passphrase`.
The wallet refuses to overwrite existing files and rejects old plaintext wallet
files. Protect backups and do not put passphrases or RPC tokens in shell history.

## Public Mining

Public miners need a valid Testnet payout address, a reachable seed/transaction
submission path, and the miner binary:

```sh
# From the miner host, tunnel the node's loopback RPC over SSH.
ssh -N -L 19332:127.0.0.1:19332 user@rpc.example.net
export TIB_RPC_TOKEN='<token issued by the node operator>'
tib-miner --rpc-url 127.0.0.1:19332 --rpc-token "$TIB_RPC_TOKEN" \
  --address 'tib1...' --threads 4
```

The built-in RPC client speaks plain HTTP only; keep it behind an SSH tunnel, VPN,
or local TLS proxy that forwards to loopback. Do not expose the token over public
plaintext HTTP. `--rpc-token` can be omitted when `TIB_RPC_TOKEN` is set.
