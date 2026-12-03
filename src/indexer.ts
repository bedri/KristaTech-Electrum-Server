import type { CommitBlockInput, CommitOutputRecord, CommitTxRecord, ElectrumDb } from './db.js';
import type { MempoolTracker } from './mempool.js';
import { KristaRpcError, type KristaRpcClient } from './rpc.js';
import {
  analyzeTxOutput,
  outpointKey,
  type RpcRawTransaction
} from './txAnalyze.js';

interface RpcBlockVerbose {
  hash: string;
  height: number;
  version: number;
  merkleroot: string;
  time: number;
  tx: string[];
  previousblockhash?: string;
  isProofOfStake?: boolean;
}

export interface TipNotificationPayload {
  height: number;
  hash: string;
  headerHex: string;
  merkleroot: string;
  time: number;
}

export interface SyncResult {
  daemonHeight: number;
  indexedHeight: number;
  blocksSynced: number;
  reorgRolledBack: number;
  dirtyScripthashes: Set<string>;
}

export const EXPECTED_MAINNET_GENESIS_HASH =
  '00000d7b4d97465272fa0873f3dd993ff58078430b1a2e944474c5c18565b86a';
export const MIN_MAINNET_PROTOCOL_VERSION = 71009;

export interface IndexerListeners {
  onTipChanged?: (tip: TipNotificationPayload) => void;
  onScripthashesDirty?: (dirty: Set<string>) => void;
  onError?: (err: Error) => void;
}

export class ChainIndexer {
  private readonly db: ElectrumDb;
  private readonly rpc: KristaRpcClient;
  private readonly mempool: MempoolTracker;
  private readonly batchSize: number;
  private readonly pollIntervalMs: number;
  private readonly networkId?: string;
  private readonly maxReorgDepth: number;
  private listeners: IndexerListeners;

  private activeSync: Promise<SyncResult> | null = null;
  private queuedSync: Promise<SyncResult> | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private lastDaemonHeight = -1;
  private stopped = false;
  private verifiedGenesisHash: string | null = null;

  constructor(options: {
    db: ElectrumDb;
    rpc: KristaRpcClient;
    mempool: MempoolTracker;
    batchSize?: number;
    pollIntervalMs?: number;
    networkId?: string;
    maxReorgDepth?: number;
    listeners?: IndexerListeners;
  }) {
    this.db = options.db;
    this.rpc = options.rpc;
    this.mempool = options.mempool;
    this.batchSize = Math.max(1, Math.floor(options.batchSize ?? 25));
    this.pollIntervalMs = options.pollIntervalMs ?? 2000;
    this.networkId = options.networkId;
    this.maxReorgDepth = Math.max(1, Math.floor(options.maxReorgDepth ?? 100));
    this.listeners = options.listeners ?? {};
  }

  setListeners(listeners: IndexerListeners): void {
    this.listeners = listeners;
  }

  getDaemonHeight(): number {
    return this.lastDaemonHeight >= 0 ? this.lastDaemonHeight : (this.db.getTip()?.height ?? 0);
  }

  start(): void {
    this.stopped = false;
    if (this.pollTimer) return;
    this.pollTimer = setInterval(() => {
      if (this.activeSync || this.queuedSync) return;
      void this.syncOnce().catch((err) => {
        this.listeners.onError?.(err instanceof Error ? err : new Error(String(err)));
      });
    }, this.pollIntervalMs);
    if (typeof this.pollTimer.unref === 'function') {
      this.pollTimer.unref();
    }
  }

  stop(): void {
    this.stopped = true;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  async stopAndDrain(): Promise<void> {
    this.stop();
    const pending = this.queuedSync ?? this.activeSync;
    if (pending) {
      try {
        await pending;
      } catch {
        // ignore errors during shutdown drain
      }
    }
  }

  async syncOnce(): Promise<SyncResult> {
    if (!this.activeSync) {
      this.activeSync = this.performSync().finally(() => {
        this.activeSync = null;
      });
      return this.activeSync;
    }

    if (!this.queuedSync) {
      this.queuedSync = this.activeSync
        .catch(() => undefined)
        .then(() => {
          this.activeSync = this.performSync().finally(() => {
            this.activeSync = null;
          });
          return this.activeSync;
        })
        .finally(() => {
          this.queuedSync = null;
        });
    }
    return this.queuedSync;
  }

  async refreshMempool(): Promise<SyncResult> {
    return this.syncOnce();
  }

  private async ensureNetworkAndGenesisVerified(): Promise<void> {
    if (this.verifiedGenesisHash !== null) {
      return;
    }
    const genesisHash = await this.rpc.call<string>('getblockhash', [0]);
    if (typeof genesisHash !== 'string' || !/^[0-9a-f]{64}$/i.test(genesisHash)) {
      throw new Error('Invalid genesis block hash returned by daemon');
    }
    const normalizedGenesis = genesisHash.toLowerCase();
    if (this.networkId === 'mainnet') {
      if (normalizedGenesis !== EXPECTED_MAINNET_GENESIS_HASH) {
        throw new Error(
          `Mainnet genesis hash mismatch: expected '${EXPECTED_MAINNET_GENESIS_HASH}', daemon has '${normalizedGenesis}'`
        );
      }
      const netInfo = await this.rpc.call<{ protocolversion?: number }>('getnetworkinfo');
      if (
        typeof netInfo?.protocolversion !== 'number' ||
        !Number.isFinite(netInfo.protocolversion) ||
        netInfo.protocolversion < MIN_MAINNET_PROTOCOL_VERSION
      ) {
        throw new Error(
          `Unsupported daemon protocolversion '${String(netInfo?.protocolversion ?? 'unknown')}'; expected >= ${MIN_MAINNET_PROTOCOL_VERSION}`
        );
      }
    }
    if (this.networkId) {
      this.db.assertNetworkAndGenesis(this.networkId, normalizedGenesis);
    } else {
      const existingGenesis = this.db.getBlockByHeight(0);
      if (existingGenesis && existingGenesis.hash.toLowerCase() !== normalizedGenesis) {
        throw new Error(
          `Database genesis hash mismatch: DB has '${existingGenesis.hash}', daemon has '${normalizedGenesis}'`
        );
      }
    }
    this.verifiedGenesisHash = normalizedGenesis;
  }

  private async performSync(): Promise<SyncResult> {
    const dirtyAll = new Set<string>();
    let reorgRolledBack = 0;
    let blocksSynced = 0;
    let daemonHeight = this.lastDaemonHeight >= 0 ? this.lastDaemonHeight : 0;

    const MAX_REORG_RETRIES = 2;
    for (let attempt = 0; attempt <= MAX_REORG_RETRIES; attempt++) {
      if (this.stopped) break;

      daemonHeight = await this.rpc.call<number>('getblockcount');
      this.lastDaemonHeight = daemonHeight;

      await this.ensureNetworkAndGenesisVerified();

      // 1) Roll back orphaned tip blocks if chain reorg occurred (never rollback on transient RPC errors)
      let dbTip = this.db.getTip();
      while (dbTip !== null && !this.stopped) {
        let daemonHashAtHeight: string | null = null;
        if (dbTip.height <= daemonHeight) {
          try {
            daemonHashAtHeight = await this.rpc.call<string>('getblockhash', [dbTip.height]);
          } catch (err) {
            if (err instanceof KristaRpcError && err.code === -8) {
              daemonHashAtHeight = null;
            } else {
              throw err;
            }
          }
        }

        if (daemonHashAtHeight && daemonHashAtHeight === dbTip.hash) {
          break;
        }

        if (dbTip.height === 0) {
          throw new Error(
            `Refusing to roll back genesis block (db=${dbTip.hash}, daemon=${daemonHashAtHeight ?? 'missing'})`
          );
        }
        if (reorgRolledBack >= this.maxReorgDepth) {
          throw new Error(
            `Reorg depth exceeded safety limit (${this.maxReorgDepth}); aborting rollback at height ${dbTip.height}`
          );
        }

        const rolled = this.db.rollbackBlock(dbTip.height);
        for (const sh of rolled) dirtyAll.add(sh);
        reorgRolledBack++;
        dbTip = this.db.getTip();
      }

      if (this.stopped) break;

      // 2) Sync blocks forward sequentially in batches with strict parent-hash continuity checks
      let expectedPrevHash = dbTip ? dbTip.hash : null;
      let nextHeight = dbTip ? dbTip.height + 1 : 0;
      let reorgDetectedDuringBatch = false;

      while (nextHeight <= daemonHeight && !this.stopped) {
        const endHeight = Math.min(daemonHeight, nextHeight + this.batchSize - 1);
        const heights: number[] = [];
        for (let h = nextHeight; h <= endHeight; h++) {
          heights.push(h);
        }

        const hashes = await this.rpc.batch<string>(
          heights.map((h) => ({ method: 'getblockhash', params: [h] }))
        );

        const blocks = await this.rpc.batch<RpcBlockVerbose>(
          hashes.map((hash) => ({ method: 'getblock', params: [hash, true] }))
        );
        const headerHexes = await this.rpc.batch<string>(
          hashes.map((hash) => ({ method: 'getblockheader', params: [hash, false] }))
        );

        for (let idx = 0; idx < heights.length; idx++) {
          if (this.stopped) break;
          const height = heights[idx]!;
          const expectedHash = hashes[idx]!;
          const block = blocks[idx]!;
          const headerHex = headerHexes[idx]!;

          if (!block || block.hash !== expectedHash) {
            reorgDetectedDuringBatch = true;
            break;
          }
          if (height > 0 && block.previousblockhash !== expectedPrevHash) {
            reorgDetectedDuringBatch = true;
            break;
          }

          if (height === 0) {
            // Genesis coinbase is intentionally absent from kristatechd txindex
            const genesisTxid = block.tx[0] ?? '00'.repeat(32);
            const commitInput: CommitBlockInput = {
              height: 0,
              hash: block.hash,
              prevHash: block.previousblockhash ?? '00'.repeat(32),
              merkleroot: block.merkleroot,
              time: block.time,
              version: block.version ?? 1,
              isPos: false,
              headerHex,
              txids: block.tx,
              txs: [
                {
                  txid: genesisTxid,
                  txPos: 0,
                  isCoinbase: true,
                  isCoinstake: false,
                  fee: 0n,
                  inputs: [],
                  outputs: [],
                  historyScripthashes: []
                }
              ]
            };
            const blockDirty = this.db.commitBlock(commitInput);
            for (const sh of blockDirty) dirtyAll.add(sh);
            blocksSynced++;
            expectedPrevHash = block.hash;
            continue;
          }

          const rawTxs = await this.rpc.batch<RpcRawTransaction>(
            block.tx.map((txid) => ({ method: 'getrawtransaction', params: [txid, true] }))
          );

          const isPos = Boolean(block.isProofOfStake);
          const inBlockOutputs = new Map<
            string,
            { value: bigint; scripthash: string; ownerScripthash: string | null }
          >();
          const commitTxs: CommitTxRecord[] = [];

          for (let txPos = 0; txPos < rawTxs.length; txPos++) {
            const rawTx = rawTxs[txPos]!;
            const isCoinbase = Boolean(rawTx.vin[0]?.coinbase);
            const isCoinstake = isPos && txPos === 1;
            const historySet = new Set<string>();
            const outputs: CommitOutputRecord[] = [];
            const inputs: CommitTxRecord['inputs'] = [];

            let outSum = 0n;
            for (const vout of rawTx.vout ?? []) {
              const analyzed = analyzeTxOutput(vout);
              outSum += analyzed.value;

              if (isCoinstake && vout.n === 0 && analyzed.value === 0n && analyzed.scriptHex === '') {
                continue;
              }
              if (analyzed.scriptType === 'nulldata') {
                continue;
              }

              outputs.push({
                vout: analyzed.vout,
                value: analyzed.value,
                scripthash: analyzed.scripthash,
                ownerScripthash: analyzed.ownerScripthash,
                scriptHex: analyzed.scriptHex,
                scriptType: analyzed.scriptType,
                lockHeight: analyzed.lockHeight
              });

              if (analyzed.scriptHex.length > 0) {
                historySet.add(analyzed.scripthash);
                if (analyzed.ownerScripthash) historySet.add(analyzed.ownerScripthash);
                inBlockOutputs.set(outpointKey(rawTx.txid, analyzed.vout), {
                  value: analyzed.value,
                  scripthash: analyzed.scripthash,
                  ownerScripthash: analyzed.ownerScripthash
                });
              }
            }

            let inputSum = 0n;
            let resolvedAll = true;
            if (!isCoinbase) {
              for (const vin of rawTx.vin ?? []) {
                if (!vin.txid || typeof vin.vout !== 'number') continue;
                const prev =
                  inBlockOutputs.get(outpointKey(vin.txid, vin.vout)) ??
                  this.db.getOutput(vin.txid, vin.vout);

                if (prev) {
                  inputSum += prev.value;
                  const sh = prev.scripthash;
                  const ownerSh =
                    'ownerScripthash' in prev ? prev.ownerScripthash : prev.owner_scripthash;
                  historySet.add(sh);
                  if (ownerSh) historySet.add(ownerSh);
                } else {
                  resolvedAll = false;
                }

                inputs.push({
                  prevTxid: vin.txid,
                  prevVout: vin.vout,
                  spentByTxid: rawTx.txid
                });
              }
            }

            const fee =
              !isCoinbase && !isCoinstake && resolvedAll && inputSum >= outSum
                ? inputSum - outSum
                : 0n;

            commitTxs.push({
              txid: rawTx.txid,
              txPos,
              isCoinbase,
              isCoinstake,
              fee,
              inputs,
              outputs,
              historyScripthashes: [...historySet]
            });
          }

          const commitInput: CommitBlockInput = {
            height,
            hash: block.hash,
            prevHash: block.previousblockhash ?? '00'.repeat(32),
            merkleroot: block.merkleroot,
            time: block.time,
            version: block.version ?? 1,
            isPos,
            headerHex,
            txids: block.tx,
            txs: commitTxs
          };
          const blockDirty = this.db.commitBlock(commitInput);
          for (const sh of blockDirty) dirtyAll.add(sh);
          blocksSynced++;
          expectedPrevHash = block.hash;
        }

        if (reorgDetectedDuringBatch) {
          break;
        }
        nextHeight = endHeight + 1;
      }

      if (!reorgDetectedDuringBatch) {
        break;
      }
      if (attempt === MAX_REORG_RETRIES) {
        throw new Error('Chain reorg persisted across batch sync retries');
      }
    }

    const newTip = this.db.getTip();
    if ((blocksSynced > 0 || reorgRolledBack > 0) && newTip) {
      this.listeners.onTipChanged?.({
        height: newTip.height,
        hash: newTip.hash,
        headerHex: newTip.header_hex,
        merkleroot: newTip.merkleroot,
        time: newTip.time
      });
    }

    // 3) Sync mempool after block updates (isolated from tip/block dirty notifications)
    if (!this.stopped) {
      try {
        const mpDirty = await this.mempool.sync(this.rpc, this.db);
        for (const sh of mpDirty) dirtyAll.add(sh);
      } catch (err) {
        this.listeners.onError?.(err instanceof Error ? err : new Error(String(err)));
      }
    }

    if (dirtyAll.size > 0) {
      this.listeners.onScripthashesDirty?.(dirtyAll);
    }

    return {
      daemonHeight,
      indexedHeight: newTip?.height ?? -1,
      blocksSynced,
      reorgRolledBack,
      dirtyScripthashes: dirtyAll
    };
  }
}
