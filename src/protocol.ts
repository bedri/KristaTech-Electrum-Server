import { bytesToHex, hexToBytes, sha256d } from '@kristatech/sdk';
import type { ElectrumConfig } from './config.js';
import type { ElectrumDb } from './db.js';
import type { ChainIndexer, TipNotificationPayload } from './indexer.js';
import type { MempoolTracker } from './mempool.js';
import { buildMerkleBranch, computeElectrumStatusHash } from './merkle.js';
import { KristaRpcError, type KristaRpcClient } from './rpc.js';

export class JsonRpcProtocolError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(message);
    this.name = 'JsonRpcProtocolError';
    this.code = code;
  }
}

export interface ClientSessionState {
  readonly id: string;
  subscribedHeaders: boolean;
  lastTipKey: string | null;
  readonly subscribedScripthashes: Map<string, string | null>;
  sendJson: (payload: unknown) => void;
}

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const HEX_EVEN_RE = /^[0-9a-f]+$/i;
const MAX_BATCH_SIZE = 100;
const MAX_HEADER_BATCH = 2016;
const SERVER_VERSION = 'kristatech-electrum-server 0.1.0';
const PROTOCOL_VERSION = '1.4';

function requireHex64(val: unknown, name: string): string {
  if (typeof val !== 'string' || !HEX_64_RE.test(val)) {
    throw new JsonRpcProtocolError(-32602, `Invalid ${name}: expected 64-char hex string`);
  }
  return val.toLowerCase();
}

function requireNonNegInt(val: unknown, name: string, max = 1_000_000_000): number {
  if (typeof val !== 'number' || !Number.isInteger(val) || val < 0 || val > max) {
    throw new JsonRpcProtocolError(-32602, `Invalid ${name}: expected non-negative integer`);
  }
  return val;
}

function computeCheckpointMerkle(
  hashesHex: ReadonlyArray<string>,
  targetIndex: number
): { root: string; branch: string[] } {
  // Checkpoint header Merkle tree hashes header hashes directly in natural byte order (ElectrumX format)
  let level = hashesHex.map((h) => hexToBytes(h));
  const branch: string[] = [];
  let idx = targetIndex;

  while (level.length > 1) {
    const siblingIdx = (idx & 1) === 1 ? idx - 1 : idx + 1 < level.length ? idx + 1 : idx;
    branch.push(bytesToHex(level[siblingIdx]!));

    const nextLevel: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      const joined = new Uint8Array(64);
      joined.set(left, 0);
      joined.set(right, 32);
      nextLevel.push(sha256d(joined));
    }
    level = nextLevel;
    idx >>>= 1;
  }

  return {
    root: bytesToHex(level[0]!),
    branch
  };
}

export class ElectrumProtocolHandler {
  private readonly config: ElectrumConfig;
  private readonly db: ElectrumDb;
  private readonly rpc: KristaRpcClient;
  private readonly mempool: MempoolTracker;
  private readonly indexer: ChainIndexer;
  private readonly clients = new Set<ClientSessionState>();

  constructor(options: {
    config: ElectrumConfig;
    db: ElectrumDb;
    rpc: KristaRpcClient;
    mempool: MempoolTracker;
    indexer: ChainIndexer;
  }) {
    this.config = options.config;
    this.db = options.db;
    this.rpc = options.rpc;
    this.mempool = options.mempool;
    this.indexer = options.indexer;
  }

  registerClient(client: ClientSessionState): void {
    this.clients.add(client);
  }

  unregisterClient(client: ClientSessionState): void {
    this.clients.delete(client);
  }

  clientCount(): number {
    return this.clients.size;
  }

  notifyTip(tip: TipNotificationPayload): void {
    const tipKey = `${tip.height}:${tip.hash}`;
    const param = {
      height: tip.height,
      hex: tip.headerHex,
      hash: tip.hash,
      merkleroot: tip.merkleroot,
      time: tip.time
    };

    for (const client of this.clients) {
      if (!client.subscribedHeaders) continue;
      if (client.lastTipKey === tipKey) continue;
      client.lastTipKey = tipKey;
      try {
        client.sendJson({
          jsonrpc: '2.0',
          method: 'blockchain.headers.subscribe',
          params: [param]
        });
      } catch {
        // ignore broken socket write during disconnect
      }
    }
  }

  notifyDirtyScripthashes(dirty: ReadonlySet<string>): void {
    if (dirty.size === 0) return;

    const computedStatus = new Map<string, string | null>();
    for (const sh of dirty) {
      computedStatus.set(sh, this.getStatusHash(sh));
    }

    for (const client of this.clients) {
      for (const sh of dirty) {
        if (!client.subscribedScripthashes.has(sh)) continue;
        const prevStatus = client.subscribedScripthashes.get(sh) ?? null;
        const nextStatus = computedStatus.get(sh) ?? null;
        if (prevStatus === nextStatus) continue;
        client.subscribedScripthashes.set(sh, nextStatus);
        try {
          client.sendJson({
            jsonrpc: '2.0',
            method: 'blockchain.scripthash.subscribe',
            params: [sh, nextStatus]
          });
        } catch {
          // ignore broken socket write during disconnect
        }
      }
    }
  }

  getFullHistory(scripthash: string): Array<{ tx_hash: string; height: number; fee?: number }> {
    const confirmed = this.db.getConfirmedHistory(scripthash).map((row) => ({
      tx_hash: row.txid,
      height: row.height
    }));
    const unconfirmed = this.mempool.getMempoolHistory(scripthash);
    return [...confirmed, ...unconfirmed];
  }

  getStatusHash(scripthash: string): string | null {
    const history = this.getFullHistory(scripthash);
    return computeElectrumStatusHash(history);
  }

  getHealthStatus(): {
    ok: boolean;
    network: string;
    indexedHeight: number;
    daemonHeight: number;
    synced: boolean;
    mempoolTxs: number;
    reorgCount: number;
    clients: number;
  } {
    const tip = this.db.getTip();
    const indexedHeight = tip ? tip.height : -1;
    const daemonHeight = this.indexer.getDaemonHeight();
    return {
      ok: indexedHeight >= 0,
      network: this.config.network.id,
      indexedHeight,
      daemonHeight,
      synced: indexedHeight >= daemonHeight,
      mempoolTxs: this.mempool.size(),
      reorgCount: this.db.getReorgCount(),
      clients: this.clients.size
    };
  }

  async handleRawPayload(client: ClientSessionState, rawText: string): Promise<unknown> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error' }
      };
    }

    if (Array.isArray(parsed)) {
      if (parsed.length === 0 || parsed.length > MAX_BATCH_SIZE) {
        return {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: `Invalid batch size (1..${MAX_BATCH_SIZE})` }
        };
      }
      const responses: unknown[] = [];
      for (const item of parsed) {
        const res = await this.handleSingleRequest(client, item);
        if (res !== undefined) responses.push(res);
      }
      return responses.length > 0 ? responses : undefined;
    }

    return this.handleSingleRequest(client, parsed);
  }

  private async handleSingleRequest(client: ClientSessionState, req: unknown): Promise<unknown> {
    if (!req || typeof req !== 'object' || Array.isArray(req)) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request' }
      };
    }

    const obj = req as Record<string, unknown>;
    const hasId = Object.hasOwn(obj, 'id');
    const id = hasId ? (obj.id as string | number | null) : null;
    const method = obj.method;
    const params = obj.params === undefined ? [] : obj.params;

    if (typeof method !== 'string' || !Array.isArray(params)) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request: expected string method and array params' }
      };
    }

    try {
      const result = await this.dispatch(client, method, params);
      if (!hasId) return undefined; // JSON-RPC notification
      return { jsonrpc: '2.0', id, result };
    } catch (err) {
      if (!hasId) return undefined;
      if (err instanceof JsonRpcProtocolError) {
        return { jsonrpc: '2.0', id, error: { code: err.code, message: err.message } };
      }
      if (err instanceof KristaRpcError) {
        return { jsonrpc: '2.0', id, error: { code: err.code, message: err.message } };
      }
      const msg = err instanceof Error ? err.message : String(err);
      return { jsonrpc: '2.0', id, error: { code: -32603, message: msg } };
    }
  }

  async dispatch(client: ClientSessionState, method: string, params: unknown[]): Promise<unknown> {
    switch (method) {
      case 'server.version': {
        if (params.length > 2) {
          throw new JsonRpcProtocolError(-32602, 'server.version expects 0..2 params');
        }
        return [SERVER_VERSION, PROTOCOL_VERSION];
      }

      case 'server.banner':
        return this.config.banner;

      case 'server.features': {
        const genesis = this.db.getBlockByHeight(0);
        return {
          genesis_hash: genesis?.hash ?? '00'.repeat(32),
          hosts: {},
          protocol_max: PROTOCOL_VERSION,
          protocol_min: PROTOCOL_VERSION,
          pruning: null,
          server_version: SERVER_VERSION,
          hash_function: 'sha256'
        };
      }

      case 'server.ping':
        return null;

      case 'server.peers.subscribe':
        return [];

      case 'server.donation_address':
        return this.config.donationAddress;

      case 'blockchain.headers.subscribe': {
        const tip = this.db.getTip();
        if (!tip) {
          throw new JsonRpcProtocolError(-32603, 'Chain index not yet initialized');
        }
        client.subscribedHeaders = true;
        client.lastTipKey = `${tip.height}:${tip.hash}`;
        return {
          height: tip.height,
          hex: tip.header_hex,
          hash: tip.hash,
          merkleroot: tip.merkleroot,
          time: tip.time
        };
      }

      case 'blockchain.block.header': {
        const height = requireNonNegInt(params[0], 'height');
        const cpHeight = params[1] !== undefined ? requireNonNegInt(params[1], 'cp_height') : 0;
        const row = this.db.getBlockByHeight(height);
        if (!row) {
          throw new JsonRpcProtocolError(-32602, `Height ${height} not found`);
        }
        if (cpHeight === 0) {
          return row.header_hex;
        }
        const tip = this.db.getTip();
        if (!tip || cpHeight > tip.height || height > cpHeight) {
          throw new JsonRpcProtocolError(-32602, 'cp_height out of range');
        }
        const range = this.db.getBlockHeadersRange(0, cpHeight + 1);
        const cp = computeCheckpointMerkle(
          range.map((r) => r.hash),
          height
        );
        return {
          header: row.header_hex,
          root: cp.root,
          branch: cp.branch
        };
      }

      case 'blockchain.block.headers': {
        const startHeight = requireNonNegInt(params[0], 'start_height');
        const count = requireNonNegInt(params[1], 'count', MAX_HEADER_BATCH);
        const cpHeight = params[2] !== undefined ? requireNonNegInt(params[2], 'cp_height') : 0;
        const rows = this.db.getBlockHeadersRange(startHeight, count);
        const hex = rows.map((r) => r.header_hex).join('');
        if (cpHeight === 0) {
          return { count: rows.length, hex, max: MAX_HEADER_BATCH };
        }
        const tip = this.db.getTip();
        if (!tip || cpHeight > tip.height || startHeight + rows.length - 1 > cpHeight) {
          throw new JsonRpcProtocolError(-32602, 'cp_height out of range');
        }
        const range = this.db.getBlockHeadersRange(0, cpHeight + 1);
        const cp = computeCheckpointMerkle(
          range.map((r) => r.hash),
          startHeight + Math.max(rows.length - 1, 0)
        );
        return {
          count: rows.length,
          hex,
          max: MAX_HEADER_BATCH,
          root: cp.root,
          branch: cp.branch
        };
      }

      case 'blockchain.scripthash.subscribe': {
        const sh = requireHex64(params[0], 'scripthash');
        if (
          !client.subscribedScripthashes.has(sh) &&
          client.subscribedScripthashes.size >= this.config.maxSubsPerClient
        ) {
          throw new JsonRpcProtocolError(-32602, 'Max scripthash subscriptions per client exceeded');
        }
        const status = this.getStatusHash(sh);
        client.subscribedScripthashes.set(sh, status);
        return status;
      }

      case 'blockchain.scripthash.unsubscribe': {
        const sh = requireHex64(params[0], 'scripthash');
        return client.subscribedScripthashes.delete(sh);
      }

      case 'blockchain.scripthash.get_balance': {
        const sh = requireHex64(params[0], 'scripthash');
        const confirmed = this.db.getConfirmedBalance(sh);
        const unconfirmed = this.mempool.getUnconfirmedBalanceDelta(sh, this.db);
        return {
          confirmed: Number(confirmed),
          unconfirmed: Number(unconfirmed)
        };
      }

      case 'blockchain.scripthash.get_history': {
        const sh = requireHex64(params[0], 'scripthash');
        return this.getFullHistory(sh);
      }

      case 'blockchain.scripthash.get_mempool': {
        const sh = requireHex64(params[0], 'scripthash');
        return this.mempool.getMempoolHistory(sh);
      }

      case 'blockchain.scripthash.listunspent': {
        const sh = requireHex64(params[0], 'scripthash');
        const confirmed = this.db
          .listConfirmedUnspent(sh)
          .filter((u) => !this.mempool.isOutpointSpentInMempool(u.txid, u.vout))
          .map((u) => ({
            tx_hash: u.txid,
            tx_pos: u.vout,
            height: u.created_height,
            value: Number(u.value),
            script_hex: u.script_hex,
            script_type: u.script_type,
            lock_height: u.lock_height,
            is_coinbase: u.is_coinbase === 1,
            is_coinstake: u.is_coinstake === 1
          }));

        const mempoolUnspent = this.mempool.getMempoolUnspent(sh).map((m) => ({
          tx_hash: m.txid,
          tx_pos: m.vout,
          height: 0,
          value: Number(m.value),
          script_hex: m.scriptHex,
          script_type: m.scriptType,
          lock_height: m.lockHeight,
          is_coinbase: false,
          is_coinstake: false
        }));

        return [...confirmed, ...mempoolUnspent];
      }

      case 'blockchain.transaction.get': {
        const txid = requireHex64(params[0], 'txid');
        const verbose = Boolean(params[1]);
        return this.rpc.call('getrawtransaction', [txid, verbose]);
      }

      case 'blockchain.transaction.get_merkle': {
        const txid = requireHex64(params[0], 'txid');
        const optHeight =
          params[1] !== undefined && params[1] !== null
            ? requireNonNegInt(params[1], 'height')
            : undefined;
        const loc = this.db.getTxLocation(txid);
        if (!loc) {
          throw new JsonRpcProtocolError(-32602, `Transaction ${txid} not found or unconfirmed`);
        }
        if (optHeight !== undefined && loc.block_height !== optHeight) {
          throw new JsonRpcProtocolError(
            -32602,
            `Transaction ${txid} is at height ${loc.block_height}, not ${optHeight}`
          );
        }
        const block = this.db.getBlockByHeight(loc.block_height);
        if (!block) {
          throw new JsonRpcProtocolError(-32603, `Block ${loc.block_height} missing from index`);
        }
        const txids = JSON.parse(block.txids_json) as string[];
        return {
          block_height: loc.block_height,
          merkle: buildMerkleBranch(txids, loc.tx_pos),
          pos: loc.tx_pos
        };
      }

      case 'blockchain.transaction.id_from_pos': {
        const height = requireNonNegInt(params[0], 'height');
        const txPos = requireNonNegInt(params[1], 'tx_pos');
        const includeMerkle = Boolean(params[2]);
        const block = this.db.getBlockByHeight(height);
        if (!block) {
          throw new JsonRpcProtocolError(-32602, `Height ${height} not found`);
        }
        const txids = JSON.parse(block.txids_json) as string[];
        const txid = txids[txPos];
        if (!txid) {
          throw new JsonRpcProtocolError(-32602, `No transaction at pos ${txPos} in block ${height}`);
        }
        if (!includeMerkle) return txid;
        return {
          tx_hash: txid,
          merkle: buildMerkleBranch(txids, txPos)
        };
      }

      case 'blockchain.transaction.broadcast': {
        const rawHex = params[0];
        if (
          typeof rawHex !== 'string' ||
          rawHex.length < 20 ||
          rawHex.length > 2_000_000 ||
          rawHex.length % 2 !== 0 ||
          !HEX_EVEN_RE.test(rawHex)
        ) {
          throw new JsonRpcProtocolError(-32602, 'Invalid raw transaction hex');
        }
        const txid = await this.rpc.call<string>('sendrawtransaction', [rawHex]);
        await this.indexer.refreshMempool().catch(() => {});
        return txid;
      }

      case 'blockchain.estimatefee': {
        const nblocks = requireNonNegInt(params[0], 'nblocks', 1008);
        if (nblocks < 1) {
          throw new JsonRpcProtocolError(-32602, 'nblocks must be >= 1');
        }
        try {
          const smart = await this.rpc.call<{ feerate?: number }>('estimatesmartfee', [nblocks]);
          if (typeof smart?.feerate === 'number' && smart.feerate > 0) {
            return smart.feerate;
          }
        } catch {
          // Fall through to legacy estimatefee
        }
        const legacy = await this.rpc.call<number>('estimatefee', [nblocks]).catch(() => -1);
        return typeof legacy === 'number' ? legacy : -1;
      }

      case 'blockchain.relayfee': {
        try {
          const netInfo = await this.rpc.call<{ relayfee?: number }>('getnetworkinfo');
          if (typeof netInfo?.relayfee === 'number' && netInfo.relayfee > 0) {
            return netInfo.relayfee;
          }
        } catch {
          // Fallback to network minRelayFeePerKb
        }
        return Number(this.config.network.minRelayFeePerKb) / 1e8;
      }

      case 'mempool.get_fee_histogram':
        return this.mempool.getFeeHistogram();

      case 'krista.block.header_info': {
        const height = requireNonNegInt(params[0], 'height');
        const block = this.db.getBlockByHeight(height);
        if (!block) {
          throw new JsonRpcProtocolError(-32602, `Height ${height} not found`);
        }
        return {
          height: block.height,
          hash: block.hash,
          prev_hash: block.prev_hash,
          merkleroot: block.merkleroot,
          time: block.time,
          version: block.version,
          is_pos: block.is_pos === 1,
          tx_count: block.tx_count,
          hex: block.header_hex
        };
      }

      case 'krista.server.status':
        return this.getHealthStatus();

      default:
        throw new JsonRpcProtocolError(-32601, `Unknown method: ${method}`);
    }
  }
}
