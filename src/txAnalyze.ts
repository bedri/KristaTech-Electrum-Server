import {
  buildP2pkhScript,
  classifyScriptPubKey,
  hexToBytes,
  kristaToSatoshis,
  scriptToScripthash,
  type ScriptType
} from '@kristatech/sdk';

export interface RpcTxVin {
  coinbase?: string;
  txid?: string;
  vout?: number;
}

export interface RpcTxVout {
  value: number;
  n: number;
  scriptPubKey?: {
    hex?: string;
    asm?: string;
    type?: string;
    addresses?: string[];
  };
}

export interface RpcRawTransaction {
  txid: string;
  hex?: string;
  size?: number;
  version?: number;
  locktime?: number;
  vin: RpcTxVin[];
  vout: RpcTxVout[];
}

export interface AnalyzedTxOutput {
  vout: number;
  value: bigint;
  scripthash: string;
  ownerScripthash: string | null;
  scriptHex: string;
  scriptType: ScriptType;
  lockHeight: number | null;
}

export function outpointKey(txid: string, vout: number): string {
  return `${txid}:${vout}`;
}

export function rpcCoinToSatoshis(value: number | null | undefined): bigint {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return 0n;
  }
  return kristaToSatoshis(value.toFixed(8));
}

export function analyzeTxOutput(out: RpcTxVout): AnalyzedTxOutput {
  const scriptHex = (out.scriptPubKey?.hex ?? '').toLowerCase();
  const scriptBytes = scriptHex.length > 0 ? hexToBytes(scriptHex) : new Uint8Array(0);
  const classified = classifyScriptPubKey(scriptBytes);
  const scripthash = scriptToScripthash(scriptBytes);

  let ownerScripthash: string | null = null;
  if (
    (classified.type === 'cltv_timelock' ||
      classified.type === 'adam_coinlock' ||
      classified.type === 'adam_powlock') &&
    classified.hash &&
    classified.hash.length === 20
  ) {
    const ownerSh = scriptToScripthash(buildP2pkhScript(classified.hash));
    if (ownerSh !== scripthash) {
      ownerScripthash = ownerSh;
    }
  }

  return {
    vout: out.n,
    value: rpcCoinToSatoshis(out.value),
    scripthash,
    ownerScripthash,
    scriptHex,
    scriptType: classified.type,
    lockHeight: classified.lockHeight ?? null
  };
}
