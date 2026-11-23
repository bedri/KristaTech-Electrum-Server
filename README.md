# KristaTech Electrum & SPV Server (`@kristatech/electrum-server`)

Dedicated Electrum 1.4 JSON-RPC 2.0 (TCP, optional TLS, WebSocket `wss://` + `/health`) indexer and SPV server for KristaTech (`KRISTA`).

## Features

- **SQLite WAL Chain Indexer (`node:sqlite`)**: Sequential sync from genesis (`height = 0` safe without `getrawtransaction` lookup), batch RPC fetching, intra-block UTXO spend tracking, and atomic reorg rollback (`rollbackBlock`).
- **Dual Scripthash Indexing for KRISTA Locks**: Automatically indexes both the exact lock script (`cltv_timelock`, `adam_coinlock`, `adam_powlock`) and the underlying owner P2PKH scripthash so light wallets immediately discover, display, and protect PoL / Coin-Lock / PoW-Lock funds under standard addresses.
- **Live Mempool & Push Subscriptions**: Real-time `blockchain.headers.subscribe` and `blockchain.scripthash.subscribe` notifications over TCP, TLS, and WebSocket (`ElectrumWsTransport` compatible).
- **Full SPV Proof Support**: `blockchain.transaction.get_merkle`, `blockchain.transaction.id_from_pos`, `blockchain.block.header`, `blockchain.block.headers`, plus KRISTA extensions `krista.block.header_info` and `krista.server.status`.

## Scripts

```bash
npm run typecheck
npm run build
npm test
npm run test:regtest   # runs against isolated local kristatechd -regtest
```

Reference systemd and Nginx reverse-proxy templates are included in `deploy/` (not auto-deployed).
