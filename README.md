# KristaTech Electrum & SPV Server (`@kristatech/electrum-server`)

Dedicated Electrum 1.4 JSON-RPC 2.0 (TCP, optional TLS, WebSocket `wss://` + `/health`) indexer and SPV server aligned with **KristaTech Core v2.3.1.0 (Protocol 71009)**.

## Features

- **SQLite WAL Chain Indexer (`node:sqlite`)**: Sequential sync from genesis (`height = 0` safe without `getrawtransaction` lookup), batch RPC fetching chunked safely within Core S3's `MAX_RPC_BATCH_SIZE = 1000`, intra-block UTXO spend tracking, `readBigInts` precision for full 210M KRISTA supply, network/genesis database lock, and atomic reorg rollback (`rollbackBlock`) protected against transient RPC failures.
- **Full SegWit, Taproot, MESCAL & KRISTA Lock Indexing**: Classifies Native SegWit v0 (`witness_v0_keyhash` `kt1q...`, `witness_v0_scripthash`), Native Witness Taproot v1 (`witness_v1_taproot` `kt1p...`), `witness_unknown`, `pubkey`, `multisig`, `mescalcontract`, and dual-indexes KRISTA lock scripts (`cltv_timelock`, V4 BLS-pinned & legacy `adam_coinlock`, `adam_powlock`) under their owner P2PKH scripthash.
- **Live Mempool (`vsize`/`weight`) & Push Subscriptions**: Real-time `blockchain.headers.subscribe` and `blockchain.scripthash.subscribe` notifications over TCP, TLS, and WebSocket (`ElectrumWsTransport` compatible) using reverse scripthash subscription indexing and BIP141 `vsize`/`weight` fee histograms.
- **Full SPV Proof Support & v2.3.1 KRISTA Extensions**: `blockchain.transaction.get_merkle`, `blockchain.transaction.id_from_pos`, `blockchain.block.header`, `blockchain.block.headers`, plus KRISTA extensions `krista.block.header_info`, `krista.server.status`, `krista.reward_ledger.info` (KTIP-0015), `krista.address.get_accrued_reward` (KTIP-0015), and `krista.mining.info` (KTIP-0016 5+5 role separation [150 Free Entry cap], Model D 45/35/20 + `M < 25` LLMQ ramp-in).
- **Production DoS & Connection Hardening**: Per-IP connection limits, per-client token-bucket cost rate limiting, bounded request queues with TCP backpressure, slow-reader write-buffer termination, WS ping/pong liveness checks, Origin enforcement on loopback, and fail-closed TLS/RPC configuration.

## Security & Least-Privilege RPC Setup

- Always run the upstream `kristatechd` (Core v2.3.1.0 / Protocol 71009) node for Electrum with **`-disablewallet`** and authenticate RPC access using **`rpcauth`** in `kristatech.conf` or **`.cookie`** (`KRISTA_RPC_COOKIE`). Note that `kristatechd` does **not** support `rpcwhitelist` / `rpcwhitelistdefault`:
  ```ini
  # kristatech.conf (dedicated wallet-disabled RPC node for Electrum)
  disablewallet=1
  rpcauth=electrum:<salt>$<hash>
  ```
- **Mainnet v2.0+ Genesis Lock**: Core v2.0.0.0+ Mainnet uses genesis hash `00000d7b4d97465272fa0873f3dd993ff58078430b1a2e944474c5c18565b86a`. `assertNetworkAndGenesis` prevents mixing chains on an existing SQLite file — always use a fresh DB path when migrating from a pre-v2.0 genesis chain.
- **Core V4 / S3 `IsAllowedHTTPRequestHost` (`Host` header guard)**: `kristatechd` rejects non-`localhost` DNS or Docker service hostnames with HTTP **`403`** unless the hostname is explicitly configured on `kristatechd` via **`-rpcbind=<hostname>`**, or Electrum connects via `127.0.0.1`, `localhost`, `[::1]`, or a numeric IP literal. Default Core RPC ports are `27979` (mainnet), `27919` (testnet), and `27929` (regtest).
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
