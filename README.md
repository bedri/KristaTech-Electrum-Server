# KristaTech Electrum & SPV Server (`@kristatech/electrum-server`)

Dedicated Electrum 1.4 JSON-RPC 2.0 (TCP, optional TLS, WebSocket `wss://` + `/health`) indexer and SPV server for KristaTech (`KRISTA`).

## Features

- **SQLite WAL Chain Indexer (`node:sqlite`)**: Sequential sync from genesis (`height = 0` safe without `getrawtransaction` lookup), batch RPC fetching, intra-block UTXO spend tracking, `readBigInts` precision for full 210M KRISTA supply, network/genesis database lock, and atomic reorg rollback (`rollbackBlock`) protected against transient RPC failures.
- **Dual Scripthash Indexing for KRISTA Locks**: Automatically indexes both the exact lock script (`cltv_timelock`, `adam_coinlock`, `adam_powlock`) and the underlying owner P2PKH scripthash so light wallets immediately discover, display, and protect PoL / Coin-Lock / PoW-Lock funds under standard addresses.
- **Live Mempool & Push Subscriptions**: Real-time `blockchain.headers.subscribe` and `blockchain.scripthash.subscribe` notifications over TCP, TLS, and WebSocket (`ElectrumWsTransport` compatible) using reverse scripthash subscription indexing.
- **Full SPV Proof Support**: `blockchain.transaction.get_merkle`, `blockchain.transaction.id_from_pos`, `blockchain.block.header`, `blockchain.block.headers`, plus KRISTA extensions `krista.block.header_info` and `krista.server.status`.
- **Production DoS & Connection Hardening**: Per-IP connection limits, per-client token-bucket cost rate limiting, bounded request queues with TCP backpressure, slow-reader write-buffer termination, WS ping/pong liveness checks, Origin enforcement on loopback, and fail-closed TLS/RPC configuration.

## Security & Least-Privilege RPC Setup

- Always run the upstream `kristatechd` (v1.5.9.0) node for Electrum with **`-disablewallet`** and authenticate RPC access using **`rpcauth`** in `kristatech.conf` or **`.cookie`** (`KRISTA_RPC_COOKIE`). Note that `kristatechd` v1.5.9.0 does **not** support `rpcwhitelist` / `rpcwhitelistdefault`:
  ```ini
  # kristatech.conf (dedicated wallet-disabled RPC node for Electrum)
  disablewallet=1
  rpcauth=electrum:<salt>$<hash>
  ```
- **Core V4 `IsAllowedHTTPRequestHost` (`Host` header guard)**: `kristatechd` rejects non-`localhost` DNS or Docker service hostnames with HTTP **`403`** unless the hostname is explicitly configured on `kristatechd` via **`-rpcbind=<hostname>`**, or Electrum connects via `127.0.0.1`, `localhost`, `[::1]`, or a numeric IP literal. Default Core RPC ports are `27979` (mainnet), `27919` (testnet), and `27929` (regtest).
- Never pass RPC passwords via `--rpc-pass` on the CLI; use `KRISTA_RPC_PASS` in a `chmod 600` `.env` file or `KRISTA_RPC_COOKIE`.
- When terminating TLS behind Nginx (`deploy/nginx-wss.conf.example`), disable plaintext TCP (`ELECTRUM_TCP_PORT=off`), bind WebSocket to `127.0.0.1`, set `ELECTRUM_TRUST_PROXY=true`, and configure `ELECTRUM_ALLOWED_ORIGINS`.

## Scripts

```bash
npm run typecheck
npm run build
npm test
npm run test:regtest   # runs against isolated local kristatechd -regtest
```

Reference hardened systemd and Nginx reverse-proxy templates are included in `deploy/` (not auto-deployed).
