import { bytesToHex, hexToBytes, reverseBytes, sha256d } from '@kristatech/sdk';
import { isValidKristaAddress } from './addressValidate.js';
import type { ElectrumConfig } from './config.js';
import type { ElectrumDb } from './db.js';
import type { ChainIndexer, TipNotificationPayload } from './indexer.js';
import type { MempoolTracker } from './mempool.js';
import { buildMerkleBranch, computeElectrumStatusHash } from './merkle.js';
import { KristaRpcError, type KristaRpcClient } from './rpc.js';
import { rpcCoinToSatoshis } from './txAnalyze.js';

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
  ip?: string;
  closed?: boolean;
  costTokens?: number;
  lastCostRefillMs?: number;
  subscribedHeaders: boolean;
  lastTipKey: string | null;
  readonly subscribedScripthashes: Map<string, string | null>;
  sendJson: (payload: unknown) => void;
}

const HEX_64_RE = /^[0-9a-f]{64}$/i;
const HEX_EVEN_RE = /^[0-9a-f]+$/i;
const MAX_BATCH_SIZE = 100;
const MAX_HEADER_BATCH = 2016;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_CHECKPOINT_CACHE_ENTRIES = 4;
const MAX_BLOCK_TXIDS_CACHE_ENTRIES = 128;
const ESTIMATE_FEE_TTL_MS = 15_000;
const RELAY_FEE_TTL_MS = 60_000;
const REWARD_LEDGER_TTL_MS = 10_000;
const ACCRUED_REWARD_TTL_MS = 10_000;
const MAX_ACCRUED_REWARD_CACHE_ENTRIES = 1024;
const MINING_INFO_TTL_MS = 15_000;
const SERVER_VERSION = 'kristatech-electrum-server 0.1.0';
const PROTOCOL_VERSION = '1.4';
const CORE_PROTOCOL_VERSION = 71008;
const CORE_TARGET_VERSION = '2.3.0.0';

function bigintToJsonAmount(v: bigint): number | string {
  if (v >= -MAX_SAFE_BIGINT && v <= MAX_SAFE_BIGINT) {
    return Number(v);
  }
  return v.toString();
}

function toSatoshisJsonField(val: unknown): number | string {
  return typeof val === 'number' && Number.isFinite(val) && val > 0
    ? bigintToJsonAmount(rpcCoinToSatoshis(val))
    : 0;
}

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

function requireOptionalBool(val: unknown, name: string, fallback: boolean): boolean {
  if (val === undefined) return fallback;
  if (typeof val !== 'boolean') {
    throw new JsonRpcProtocolError(-32602, `Invalid ${name}: expected boolean`);
  }
  return val;
}

function buildCheckpointLevels(hashesHex: ReadonlyArray<string>): Uint8Array[][] {
  let level = hashesHex.map((h) => {
    const raw = reverseBytes(hexToBytes(h));
    if (raw.length !== 32) {
      throw new Error(`Invalid block hash length in checkpoint tree: ${h}`);
    }
    return raw;
  });

  const levels: Uint8Array[][] = [level];
  while (level.length > 1) {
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
    levels.push(level);
  }
  return levels;
}

function extractCheckpointProof(
  levels: ReadonlyArray<ReadonlyArray<Uint8Array>>,
  targetIndex: number
): { root: string; branch: string[] } {
  const branch: string[] = [];
  let idx = targetIndex;
  for (let depth = 0; depth < levels.length - 1; depth++) {
    const level = levels[depth]!;
    const siblingIdx = (idx & 1) === 1 ? idx - 1 : idx + 1 < level.length ? idx + 1 : idx;
    branch.push(bytesToHex(reverseBytes(level[siblingIdx]!)));
    idx >>>= 1;
  }
  const rootLevel = levels[levels.length - 1]!;
  return {
    root: bytesToHex(reverseBytes(rootLevel[0]!)),
    branch
  };
}

export class ElectrumProtocolHandler {
  private readonly config: ElectrumConfig;
  private readonly db: ElectrumDb;
  private readonly rpc: KristaRpcClient;
  private readonly mempool: MempoolTracker;
  private readonly indexer: ChainIndexer;
  private readonly onError?: (err: Error) => void;
  private readonly clients = new Set<ClientSessionState>();
  private readonly subscribersBySh = new Map<string, Set<ClientSessionState>>();
  private readonly checkpointLevelsCache = new Map<string, Uint8Array[][]>();
  private readonly blockTxidsCache = new Map<string, string[]>();
  private readonly estimateFeeCache = new Map<number, { value: number; expiresAt: number }>();
  private relayFeeCache: { value: number; expiresAt: number } | null = null;
  private rewardLedgerInfoCache: { value: unknown; expiresAt: number } | null = null;
  private readonly accruedRewardCache = new Map<string, { value: unknown; expiresAt: number }>();
  private miningInfoCache: { value: unknown; expiresAt: number } | null = null;

  constructor(options: {
    config: ElectrumConfig;
    db: ElectrumDb;
    rpc: KristaRpcClient;
    mempool: MempoolTracker;
    indexer: ChainIndexer;
    onError?: (err: Error) => void;
  }) {
    this.config = options.config;
    this.db = options.db;
    this.rpc = options.rpc;
    this.mempool = options.mempool;
    this.indexer = options.indexer;
    this.onError = options.onError;
  }

  registerClient(client: ClientSessionState): void {
    this.clients.add(client);
  }

  unregisterClient(client: ClientSessionState): void {
    this.clients.delete(client);
    for (const sh of client.subscribedScripthashes.keys()) {
      const subs = this.subscribersBySh.get(sh);
      if (subs) {
        subs.delete(client);
        if (subs.size === 0) {
          this.subscribersBySh.delete(sh);
        }
      }
    }
    client.subscribedScripthashes.clear();
  }

  clientCount(): number {
    return this.clients.size;
  }

  notifyTip(tip: TipNotificationPayload): void {
    this.checkpointLevelsCache.clear();
    this.blockTxidsCache.clear();
    this.rewardLedgerInfoCache = null;
    this.accruedRewardCache.clear();
    this.miningInfoCache = null;

    const tipKey = `${tip.height}:${tip.hash}`;
    const param = {
      height: tip.height,
      hex: tip.headerHex,
      hash: tip.hash,
      merkleroot: tip.merkleroot,
      time: tip.time
    };

    for (const client of this.clients) {
      if (client.closed || !client.subscribedHeaders) continue;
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
    if (dirty.size === 0 || this.subscribersBySh.size === 0) return;

    for (const sh of dirty) {
      const subscribers = this.subscribersBySh.get(sh);
      if (!subscribers || subscribers.size === 0) continue;

      const nextStatus = this.getStatusHash(sh);
      for (const client of subscribers) {
        if (client.closed) continue;
        const prevStatus = client.subscribedScripthashes.get(sh) ?? null;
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
    const confirmed = this.db.getConfirmedHistory(scripthash).map((row) => ({
      tx_hash: row.txid,
      height: row.height,
      tx_pos: row.tx_pos
    }));
    const unconfirmed = this.mempool.getMempoolHistory(scripthash);
    return computeElectrumStatusHash([...confirmed, ...unconfirmed]);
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

  getPublicHealthStatus():
    | ReturnType<ElectrumProtocolHandler['getHealthStatus']>
    | { ok: boolean; network: string; indexedHeight: number; synced: boolean } {
    const full = this.getHealthStatus();
    if (this.config.exposeDetailedStatus) {
      return full;
    }
    return {
      ok: full.ok,
      network: full.network,
      indexedHeight: full.indexedHeight,
      synced: full.synced
    };
  }

  private getMethodCost(method: string, params: unknown[]): number {
    switch (method) {
      case 'blockchain.block.header':
        return params[1] !== undefined && params[1] !== 0 ? 200 : 5;
      case 'blockchain.block.headers':
        return params[2] !== undefined && params[2] !== 0 ? 200 : 20;
      case 'blockchain.transaction.get':
      case 'blockchain.transaction.get_merkle':
        return 20;
      case 'blockchain.transaction.id_from_pos':
        return params[2] ? 20 : 5;
      case 'blockchain.transaction.broadcast':
        return 50;
      case 'blockchain.scripthash.subscribe':
      case 'blockchain.scripthash.get_balance':
      case 'blockchain.scripthash.get_history':
      case 'blockchain.scripthash.get_mempool':
      case 'blockchain.scripthash.listunspent':
      case 'krista.reward_ledger.info':
      case 'krista.address.get_accrued_reward':
      case 'krista.mining.info':
        return 5;
      default:
        return 1;
    }
  }

  private consumeCost(client: ClientSessionState, cost: number): void {
    const capacity = this.config.rateLimitCostPerMinute;
    const now = Date.now();
    const lastRefill = client.lastCostRefillMs ?? now;
    const elapsedMs = Math.max(0, now - lastRefill);
    const refillRatePerMs = capacity / 60_000;
    const currentTokens = Math.min(
      capacity,
      (client.costTokens ?? capacity) + elapsedMs * refillRatePerMs
    );
    client.lastCostRefillMs = now;

    if (currentTokens < cost) {
      client.costTokens = currentTokens;
      throw new JsonRpcProtocolError(-32005, 'Rate limit exceeded');
    }
    client.costTokens = currentTokens - cost;
  }

  private getCheckpointLevels(tipHash: string, cpHeight: number): Uint8Array[][] {
    const key = `${tipHash}:${cpHeight}`;
    const cached = this.checkpointLevelsCache.get(key);
    if (cached) {
      this.checkpointLevelsCache.delete(key);
      this.checkpointLevelsCache.set(key, cached);
      return cached;
    }

    const hashes = this.db.getBlockHashesRange(0, cpHeight + 1);
    if (hashes.length !== cpHeight + 1) {
      throw new JsonRpcProtocolError(-32603, 'Incomplete block index for checkpoint proof');
    }
    const levels = buildCheckpointLevels(hashes);
    if (this.checkpointLevelsCache.size >= MAX_CHECKPOINT_CACHE_ENTRIES) {
      const oldest = this.checkpointLevelsCache.keys().next().value;
      if (oldest !== undefined) this.checkpointLevelsCache.delete(oldest);
    }
    this.checkpointLevelsCache.set(key, levels);
    return levels;
  }

  private getBlockTxids(block: { height: number; hash: string; txids_json: string }): string[] {
    const key = `${block.height}:${block.hash}`;
    const cached = this.blockTxidsCache.get(key);
    if (cached) {
      this.blockTxidsCache.delete(key);
      this.blockTxidsCache.set(key, cached);
      return cached;
    }
    const parsed = JSON.parse(block.txids_json) as string[];
    if (this.blockTxidsCache.size >= MAX_BLOCK_TXIDS_CACHE_ENTRIES) {
      const oldest = this.blockTxidsCache.keys().next().value;
      if (oldest !== undefined) this.blockTxidsCache.delete(oldest);
    }
    this.blockTxidsCache.set(key, parsed);
    return parsed;
  }

  async handleRawPayload(client: ClientSessionState, rawText: string): Promise<unknown> {
    if (client.closed) return undefined;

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
        if (client.closed) break;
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
    const rawId = hasId ? obj.id : null;
    const validId =
      rawId === null ||
      (typeof rawId === 'string' && rawId.length <= 128) ||
      (typeof rawId === 'number' && Number.isFinite(rawId));
    if (!validId) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request: invalid id' }
      };
    }
    const id = rawId as string | number | null;

    if (Object.hasOwn(obj, 'jsonrpc') && obj.jsonrpc !== '2.0' && obj.jsonrpc !== '1.0') {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32600, message: 'Invalid Request: unsupported jsonrpc version' }
      };
    }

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
      const cost = this.getMethodCost(method, params);
      this.consumeCost(client, cost);
      const result = await this.dispatch(client, method, params);
      if (!hasId) return undefined; // JSON-RPC notification
      return { jsonrpc: '2.0', id, result };
    } catch (err) {
      if (!hasId) return undefined;
      if (err instanceof JsonRpcProtocolError) {
        return { jsonrpc: '2.0', id, error: { code: err.code, message: err.message } };
      }
      if (err instanceof KristaRpcError) {
        this.onError?.(err);
        if (err.method === 'sendrawtransaction') {
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: err.code < 0 ? err.code : -32603,
              message: 'Transaction rejected by network'
            }
          };
        }
        if (err.code === -5) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: 'Requested resource not found' }
          };
        }
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32603, message: 'Upstream node error' }
        };
      }
      this.onError?.(err instanceof Error ? err : new Error(String(err)));
      return { jsonrpc: '2.0', id, error: { code: -32603, message: 'Internal server error' } };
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
          hash_function: 'sha256',
          krista_protocol: CORE_PROTOCOL_VERSION,
          krista_core_target: CORE_TARGET_VERSION,
          segwit: true,
          reward_ledger: true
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
        const levels = this.getCheckpointLevels(tip.hash, cpHeight);
        const cp = extractCheckpointProof(levels, height);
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
        const rows = this.db.getBlockHeaderHexesRange(startHeight, count);
        const hex = rows.map((r) => r.header_hex).join('');
        if (cpHeight === 0) {
          return { count: rows.length, hex, max: MAX_HEADER_BATCH };
        }
        if (rows.length === 0) {
          throw new JsonRpcProtocolError(-32602, 'cp_height out of range for empty header response');
        }
        const tip = this.db.getTip();
        if (!tip || cpHeight > tip.height || startHeight + rows.length - 1 > cpHeight) {
          throw new JsonRpcProtocolError(-32602, 'cp_height out of range');
        }
        const levels = this.getCheckpointLevels(tip.hash, cpHeight);
        const cp = extractCheckpointProof(levels, startHeight + rows.length - 1);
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
        if (this.clients.has(client)) {
          let subs = this.subscribersBySh.get(sh);
          if (!subs) {
            subs = new Set();
            this.subscribersBySh.set(sh, subs);
          }
          subs.add(client);
        }
        return status;
      }

      case 'blockchain.scripthash.unsubscribe': {
        const sh = requireHex64(params[0], 'scripthash');
        const removed = client.subscribedScripthashes.delete(sh);
        if (removed) {
          const subs = this.subscribersBySh.get(sh);
          if (subs) {
            subs.delete(client);
            if (subs.size === 0) {
              this.subscribersBySh.delete(sh);
            }
          }
        }
        return removed;
      }

      case 'blockchain.scripthash.get_balance': {
        const sh = requireHex64(params[0], 'scripthash');
        const confirmed = this.db.getConfirmedBalance(sh);
        const unconfirmed = this.mempool.getUnconfirmedBalanceDelta(sh, this.db);
        return {
          confirmed: bigintToJsonAmount(confirmed),
          unconfirmed: bigintToJsonAmount(unconfirmed)
        };
      }

      case 'blockchain.scripthash.get_history': {
        const sh = requireHex64(params[0], 'scripthash');
        const history = this.getFullHistory(sh);
        if (history.length > this.config.maxHistoryLimit) {
          throw new JsonRpcProtocolError(-32603, 'Scripthash history too large');
        }
        return history;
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
            value: bigintToJsonAmount(u.value),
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
          value: bigintToJsonAmount(m.value),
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
        const verbose = requireOptionalBool(params[1], 'verbose', false);
        if (this.db.getTxLocation(txid) === null && !this.mempool.has(txid)) {
          throw new JsonRpcProtocolError(-32602, `Transaction ${txid} not found`);
        }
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
        const txids = this.getBlockTxids(block);
        return {
          block_height: loc.block_height,
          merkle: buildMerkleBranch(txids, loc.tx_pos),
          pos: loc.tx_pos
        };
      }

      case 'blockchain.transaction.id_from_pos': {
        const height = requireNonNegInt(params[0], 'height');
        const txPos = requireNonNegInt(params[1], 'tx_pos');
        const includeMerkle = requireOptionalBool(params[2], 'merkle', false);
        const block = this.db.getBlockByHeight(height);
        if (!block) {
          throw new JsonRpcProtocolError(-32602, `Height ${height} not found`);
        }
        const txids = this.getBlockTxids(block);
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
          rawHex.length > this.config.maxBroadcastHexChars ||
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
        const now = Date.now();
        const cached = this.estimateFeeCache.get(nblocks);
        if (cached && cached.expiresAt > now) {
          return cached.value;
        }
        let result = -1;
        try {
          const smart = await this.rpc.call<{ feerate?: number }>('estimatesmartfee', [nblocks]);
          if (typeof smart?.feerate === 'number' && smart.feerate > 0) {
            result = smart.feerate;
          }
        } catch {
          // Fall through to legacy estimatefee
        }
        if (result <= 0) {
          const legacy = await this.rpc.call<number>('estimatefee', [nblocks]).catch(() => -1);
          result = typeof legacy === 'number' ? legacy : -1;
        }
        this.estimateFeeCache.set(nblocks, { value: result, expiresAt: now + ESTIMATE_FEE_TTL_MS });
        return result;
      }

      case 'blockchain.relayfee': {
        const now = Date.now();
        if (this.relayFeeCache && this.relayFeeCache.expiresAt > now) {
          return this.relayFeeCache.value;
        }
        let result = Number(this.config.network.minRelayFeePerKb) / 1e8;
        try {
          const netInfo = await this.rpc.call<{ relayfee?: number }>('getnetworkinfo');
          if (typeof netInfo?.relayfee === 'number' && netInfo.relayfee > 0) {
            result = netInfo.relayfee;
          }
        } catch {
          // Fallback to network minRelayFeePerKb
        }
        this.relayFeeCache = { value: result, expiresAt: now + RELAY_FEE_TTL_MS };
        return result;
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
        return this.getPublicHealthStatus();

      case 'krista.reward_ledger.info': {
        const now = Date.now();
        if (this.rewardLedgerInfoCache && this.rewardLedgerInfoCache.expiresAt > now) {
          return this.rewardLedgerInfoCache.value;
        }
        const raw = await this.rpc.call<Record<string, unknown>>('getrewardledgerinfo');
        const normalized = {
          ...raw,
          flushThresholdSatoshis: toSatoshisJsonField(raw.flushThreshold),
          flushFloorSatoshis: toSatoshisJsonField(raw.flushFloor),
          minInactivityFlushSatoshis: toSatoshisJsonField(raw.minInactivityFlush),
          totalAccruedSatoshis: toSatoshisJsonField(raw.totalAccrued)
        };
        this.rewardLedgerInfoCache = { value: normalized, expiresAt: now + REWARD_LEDGER_TTL_MS };
        return normalized;
      }

      case 'krista.address.get_accrued_reward': {
        const rawAddr = params[0];
        if (typeof rawAddr !== 'string') {
          throw new JsonRpcProtocolError(-32602, 'Invalid KRISTA address');
        }
        const addr = rawAddr.trim();
        if (addr.length === 0 || addr.length > 128 || !isValidKristaAddress(addr, this.config.network)) {
          throw new JsonRpcProtocolError(-32602, 'Invalid KRISTA address');
        }

        const hrpPrefix = `${this.config.network.bech32Hrp.toLowerCase()}1`;
        const normalizedAddr = addr.toLowerCase().startsWith(hrpPrefix) ? addr.toLowerCase() : addr;
        const now = Date.now();
        const cached = this.accruedRewardCache.get(normalizedAddr);
        if (cached && cached.expiresAt > now) {
          this.accruedRewardCache.delete(normalizedAddr);
          this.accruedRewardCache.set(normalizedAddr, cached);
          return cached.value;
        }

        const raw = await this.rpc.call<Record<string, unknown>>('getaccruedreward', [normalizedAddr]);
        const normalized = {
          ...raw,
          balanceSatoshis: toSatoshisJsonField(raw.balance),
          flushThresholdSatoshis: toSatoshisJsonField(raw.flushThreshold)
        };
        if (this.accruedRewardCache.size >= MAX_ACCRUED_REWARD_CACHE_ENTRIES) {
          const oldest = this.accruedRewardCache.keys().next().value;
          if (oldest !== undefined) this.accruedRewardCache.delete(oldest);
        }
        this.accruedRewardCache.set(normalizedAddr, {
          value: normalized,
          expiresAt: now + ACCRUED_REWARD_TTL_MS
        });
        return normalized;
      }

      case 'krista.mining.info': {
        const now = Date.now();
        if (this.miningInfoCache && this.miningInfoCache.expiresAt > now) {
          return this.miningInfoCache.value;
        }
        const raw = await this.rpc.call<Record<string, unknown>>('getadammininginfo');
        this.miningInfoCache = { value: raw, expiresAt: now + MINING_INFO_TTL_MS };
        return raw;
      }

      default: {
        const safeMethod = method.replace(/[^\x20-\x7E]/g, '?').slice(0, 64);
        throw new JsonRpcProtocolError(-32601, `Unknown method: ${safeMethod}`);
      }
    }
  }
}
