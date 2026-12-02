import type { ElectrumDb } from './db.js';
import type { KristaRpcClient } from './rpc.js';
import {
  analyzeTxOutput,
  outpointKey,
  rpcCoinToSatoshis,
  type ElectrumScriptType,
  type RpcRawTransaction
} from './txAnalyze.js';

interface RpcMempoolEntryInfo {
  size?: number;
  vsize?: number;
  weight?: number;
  wtxid?: string;
  fee?: number;
  depends?: string[];
}

export interface MempoolOutputRecord {
  txid: string;
  vout: number;
  value: bigint;
  scripthash: string;
  ownerScripthash: string | null;
  scriptHex: string;
  scriptType: ElectrumScriptType;
  lockHeight: number | null;
}

export interface MempoolHistoryEntry {
  tx_hash: string;
  height: number; // 0 if confirmed inputs only, -1 if any input spends mempool tx
  fee: number;
}

interface CachedMempoolTx {
  txid: string;
  size: number;
  feeSatoshis: bigint;
  hasUnconfirmedInput: boolean;
  inputs: Array<{ prevTxid: string; prevVout: number }>;
  outputs: MempoolOutputRecord[];
  touchedScripthashes: Set<string>;
}

export class MempoolTracker {
  private readonly maxMempoolTxs: number;
  private readonly batchChunkSize: number;
  private readonly txs = new Map<string, CachedMempoolTx>();
  private spentOutpoints = new Set<string>();
  private outputsByKey = new Map<string, MempoolOutputRecord>();
  private outputsBySh = new Map<string, MempoolOutputRecord[]>();
  private historyBySh = new Map<string, MempoolHistoryEntry[]>();

  constructor(options: { maxMempoolTxs?: number; batchChunkSize?: number } = {}) {
    this.maxMempoolTxs = Math.max(1, Math.floor(options.maxMempoolTxs ?? 10_000));
    this.batchChunkSize = Math.max(1, Math.floor(options.batchChunkSize ?? 50));
  }

  size(): number {
    return this.txs.size;
  }

  has(txid: string): boolean {
    return this.txs.has(txid);
  }

  isOutpointSpentInMempool(txid: string, vout: number): boolean {
    return this.spentOutpoints.has(outpointKey(txid, vout));
  }

  getMempoolHistory(scripthash: string): MempoolHistoryEntry[] {
    return [...(this.historyBySh.get(scripthash) ?? [])];
  }

  getMempoolUnspent(scripthash: string): MempoolOutputRecord[] {
    const candidates = this.outputsBySh.get(scripthash) ?? [];
    return candidates.filter((o) => !this.spentOutpoints.has(outpointKey(o.txid, o.vout)));
  }

  getUnconfirmedBalanceDelta(scripthash: string, db: ElectrumDb): bigint {
    let delta = 0n;
    // Add unspent mempool outputs paying this scripthash (or owner P2PKH of lock script)
    for (const out of this.getMempoolUnspent(scripthash)) {
      delta += out.value;
    }
    // Subtract confirmed UTXOs owned by this scripthash that are currently spent in mempool
    for (const confirmedOut of db.listConfirmedUnspent(scripthash)) {
      if (this.spentOutpoints.has(outpointKey(confirmedOut.txid, confirmedOut.vout))) {
        delta -= confirmedOut.value;
      }
    }
    return delta;
  }

  getFeeHistogram(): Array<[number, number]> {
    const buckets = new Map<number, number>();
    for (const tx of this.txs.values()) {
      const vbytes = Math.max(tx.size, 1);
      const rate = Math.max(1, Math.round(Number(tx.feeSatoshis) / vbytes));
      buckets.set(rate, (buckets.get(rate) ?? 0) + vbytes);
    }
    return [...buckets.entries()].sort((a, b) => b[0] - a[0]);
  }

  async sync(rpc: KristaRpcClient, db: ElectrumDb): Promise<Set<string>> {
    const rawPool = await rpc.call<Record<string, RpcMempoolEntryInfo>>('getrawmempool', [true]);
    const poolObj = rawPool && typeof rawPool === 'object' ? rawPool : {};
    const currentTxids = new Set(Object.keys(poolObj));
    const dirty = new Set<string>();
    let changed = false;

    const prevHeightByTx = new Map<string, number>();
    for (const [txid, existing] of this.txs.entries()) {
      prevHeightByTx.set(txid, existing.hasUnconfirmedInput ? -1 : 0);
    }

    // 1) Evict txs that left the mempool (confirmed or dropped)
    for (const [txid, existing] of this.txs.entries()) {
      if (!currentTxids.has(txid)) {
        for (const sh of existing.touchedScripthashes) dirty.add(sh);
        this.txs.delete(txid);
        changed = true;
      }
    }

    // 2) Fetch newly seen mempool txs in bounded chunks via batchSettled
    const remainingCapacity = Math.max(0, this.maxMempoolTxs - this.txs.size);
    const missingTxids = [...currentTxids]
      .filter((txid) => !this.txs.has(txid))
      .slice(0, remainingCapacity);
    const addedTxids = new Set<string>();

    if (missingTxids.length > 0) {
      for (let start = 0; start < missingTxids.length; start += this.batchChunkSize) {
        const chunk = missingTxids.slice(start, start + this.batchChunkSize);
        const settled = await rpc.batchSettled<RpcRawTransaction>(
          chunk.map((txid) => ({ method: 'getrawtransaction', params: [txid, true] }))
        );

        for (let i = 0; i < chunk.length; i++) {
          const txid = chunk[i]!;
          const res = settled[i];
          if (!res || !res.ok || !res.result) continue;
          const rawTx = res.result;
          const poolMeta = poolObj[txid];

          const outputs: MempoolOutputRecord[] = (rawTx.vout ?? []).map((vout) => {
            const a = analyzeTxOutput(vout);
            return {
              txid,
              vout: a.vout,
              value: a.value,
              scripthash: a.scripthash,
              ownerScripthash: a.ownerScripthash,
              scriptHex: a.scriptHex,
              scriptType: a.scriptType,
              lockHeight: a.lockHeight
            };
          });

          const inputs = (rawTx.vin ?? [])
            .filter((v) => Boolean(v.txid && typeof v.vout === 'number'))
            .map((v) => ({ prevTxid: v.txid!, prevVout: v.vout! }));

          const feeFromMeta = poolMeta?.fee !== undefined ? rpcCoinToSatoshis(poolMeta.fee) : null;
          const weightVal =
            typeof poolMeta?.weight === 'number' && Number.isFinite(poolMeta.weight) && poolMeta.weight > 0
              ? poolMeta.weight
              : typeof rawTx.weight === 'number' && Number.isFinite(rawTx.weight) && rawTx.weight > 0
                ? rawTx.weight
                : null;
          const vsizeBytes =
            typeof poolMeta?.vsize === 'number' && Number.isFinite(poolMeta.vsize) && poolMeta.vsize > 0
              ? poolMeta.vsize
              : typeof rawTx.vsize === 'number' && Number.isFinite(rawTx.vsize) && rawTx.vsize > 0
                ? rawTx.vsize
                : weightVal !== null
                  ? Math.ceil(weightVal / 4)
                  : (poolMeta?.size ??
                    rawTx.size ??
                    (rawTx.hex ? Math.floor(rawTx.hex.length / 2) : 250));

          this.txs.set(txid, {
            txid,
            size: vsizeBytes,
            feeSatoshis: feeFromMeta ?? 0n,
            hasUnconfirmedInput: false,
            inputs,
            outputs,
            touchedScripthashes: new Set()
          });
          addedTxids.add(txid);
          changed = true;
        }
      }
    }

    if (!changed) {
      return dirty;
    }

    // 3) Rebuild reverse lookup maps across current mempool
    const newSpent = new Set<string>();
    const newOutputsByKey = new Map<string, MempoolOutputRecord>();
    const newOutputsBySh = new Map<string, MempoolOutputRecord[]>();
    const newHistoryBySh = new Map<string, MempoolHistoryEntry[]>();

    for (const tx of this.txs.values()) {
      for (const out of tx.outputs) {
        newOutputsByKey.set(outpointKey(out.txid, out.vout), out);
      }
      for (const inp of tx.inputs) {
        newSpent.add(outpointKey(inp.prevTxid, inp.prevVout));
      }
    }

    for (const tx of this.txs.values()) {
      const touched = new Set<string>();
      let unconfirmedParent = false;
      let inputSum = 0n;
      let allInputsResolved = true;

      for (const out of tx.outputs) {
        if (out.scriptType === 'nulldata') continue;
        touched.add(out.scripthash);
        const list = newOutputsBySh.get(out.scripthash) ?? [];
        list.push(out);
        newOutputsBySh.set(out.scripthash, list);

        if (out.ownerScripthash) {
          touched.add(out.ownerScripthash);
          const ownerList = newOutputsBySh.get(out.ownerScripthash) ?? [];
          ownerList.push(out);
          newOutputsBySh.set(out.ownerScripthash, ownerList);
        }
      }

      for (const inp of tx.inputs) {
        const key = outpointKey(inp.prevTxid, inp.prevVout);
        const mpPrev = newOutputsByKey.get(key);
        if (mpPrev) {
          unconfirmedParent = true;
          inputSum += mpPrev.value;
          touched.add(mpPrev.scripthash);
          if (mpPrev.ownerScripthash) touched.add(mpPrev.ownerScripthash);
        } else {
          const dbPrev = db.getOutput(inp.prevTxid, inp.prevVout);
          if (dbPrev) {
            inputSum += dbPrev.value;
            touched.add(dbPrev.scripthash);
            if (dbPrev.owner_scripthash) touched.add(dbPrev.owner_scripthash);
          } else {
            allInputsResolved = false;
          }
        }
      }

      if (tx.feeSatoshis === 0n && allInputsResolved) {
        const outSum = tx.outputs.reduce((s, o) => s + o.value, 0n);
        if (inputSum >= outSum) {
          tx.feeSatoshis = inputSum - outSum;
        }
      }

      tx.hasUnconfirmedInput = unconfirmedParent;
      tx.touchedScripthashes = touched;
      const height = unconfirmedParent ? -1 : 0;
      const txChanged = addedTxids.has(tx.txid) || prevHeightByTx.get(tx.txid) !== height;

      for (const sh of touched) {
        if (txChanged) dirty.add(sh);
        const hist = newHistoryBySh.get(sh) ?? [];
        hist.push({ tx_hash: tx.txid, height, fee: Number(tx.feeSatoshis) });
        newHistoryBySh.set(sh, hist);
      }
    }

    for (const hist of newHistoryBySh.values()) {
      hist.sort((a, b) => {
        if (a.height !== b.height) return b.height - a.height;
        return a.tx_hash < b.tx_hash ? -1 : a.tx_hash > b.tx_hash ? 1 : 0;
      });
    }

    this.spentOutpoints = newSpent;
    this.outputsByKey = newOutputsByKey;
    this.outputsBySh = newOutputsBySh;
    this.historyBySh = newHistoryBySh;

    return dirty;
  }
}
