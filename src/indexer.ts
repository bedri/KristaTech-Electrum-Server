import type { CommitBlockInput, CommitOutputRecord, CommitTxRecord, ElectrumDb } from './db.js';
import type { MempoolTracker } from './mempool.js';
import type { KristaRpcClient } from './rpc.js';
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
  private listeners: IndexerListeners;

  private activeSync: Promise<SyncResult> | null = null;
  private queuedSync: Promise<SyncResult> | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private lastDaemonHeight = -1;

  constructor(options: {
    db: ElectrumDb;
    rpc: KristaRpcClient;
    mempool: MempoolTracker;
    batchSize?: number;
    pollIntervalMs?: number;
    listeners?: IndexerListeners;
  }) {
    this.db = options.db;
    this.rpc = options.rpc;
    this.mempool = options.mempool;
    this.batchSize = options.batchSize ?? 25;
    this.pollIntervalMs = options.pollIntervalMs ?? 2000;
    this.listeners = options.listeners ?? {};
  }

  setListeners(listeners: IndexerListeners): void {
    this.listeners = listeners;
  }

  getDaemonHeight(): number {
    return this.lastDaemonHeight >= 0 ? this.lastDaemonHeight : (this.db.getTip()?.height ?? 0);
  }

  start(): void {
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
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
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

  private async performSync(): Promise<SyncResult> {
    const daemonHeight = await this.rpc.call<number>('getblockcount');
    this.lastDaemonHeight = daemonHeight;

    const dirtyAll = new Set<string>();
    let reorgRolledBack = 0;
    let blocksSynced = 0;

    // 1) Roll back orphaned tip blocks if chain reorg occurred
    let dbTip = this.db.getTip();
    while (dbTip !== null) {
      let daemonHashAtHeight: string | null = null;
      if (dbTip.height <= daemonHeight) {
        try {
          daemonHashAtHeight = await this.rpc.call<string>('getblockhash', [dbTip.height]);
        } catch {
          daemonHashAtHeight = null;
        }
      }

      if (daemonHashAtHeight && daemonHashAtHeight === dbTip.hash) {
        break;
      }

      const rolled = this.db.rollbackBlock(dbTip.height);
      for (const sh of rolled) dirtyAll.add(sh);
      reorgRolledBack++;
      dbTip = this.db.getTip();
    }

    // 2) Sync blocks forward sequentially in batches
    let nextHeight = dbTip ? dbTip.height + 1 : 0;
    while (nextHeight <= daemonHeight) {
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
        const height = heights[idx]!;
        const block = blocks[idx]!;
        const headerHex = headerHexes[idx]!;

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
                const sh = 'ownerScripthash' in prev ? prev.scripthash : prev.scripthash;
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
      }

      nextHeight = endHeight + 1;
    }

    // 3) Sync mempool after block updates
    const mpDirty = await this.mempool.sync(this.rpc, this.db);
    for (const sh of mpDirty) dirtyAll.add(sh);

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
