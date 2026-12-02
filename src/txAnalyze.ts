import {
  buildP2pkhScript,
  classifyScriptPubKey,
  hexToBytes,
  kristaToSatoshis,
  scriptToScripthash,
  type ScriptType
} from '@kristatech/sdk';

export type ElectrumScriptType =
  | ScriptType
  | 'witness_v0_keyhash'
  | 'witness_v0_scripthash'
  | 'witness_unknown'
  | 'pubkey'
  | 'multisig'
  | 'mescalcontract';

export interface RpcTxVin {
  coinbase?: string;
  txid?: string;
  vout?: number;
  txinwitness?: string[];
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
  hash?: string;
  hex?: string;
  size?: number;
  vsize?: number;
  weight?: number;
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
  scriptType: ElectrumScriptType;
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
  const scripthash = scriptToScripthash(scriptBytes);

  let scriptType: ElectrumScriptType;
  let ownerScripthash: string | null = null;
  let lockHeight: number | null = null;

  // Native SegWit (BIP141/BIP350) & Pay-to-Pubkey outputs (Core v2.1+ / v2.3.0.0)
  if (scriptBytes.length === 22 && scriptBytes[0] === 0x00 && scriptBytes[1] === 0x14) {
    scriptType = 'witness_v0_keyhash';
  } else if (scriptBytes.length === 34 && scriptBytes[0] === 0x00 && scriptBytes[1] === 0x20) {
    scriptType = 'witness_v0_scripthash';
  } else if (scriptBytes.length === 34 && scriptBytes[0] === 0x51 && scriptBytes[1] === 0x20) {
    scriptType = 'witness_v1_taproot';
  } else if (
    scriptBytes.length >= 4 &&
    scriptBytes.length <= 42 &&
    scriptBytes[0]! >= 0x51 &&
    scriptBytes[0]! <= 0x60 &&
    scriptBytes[1] === scriptBytes.length - 2
  ) {
    scriptType = 'witness_unknown';
  } else if (
    (scriptBytes.length === 35 &&
      scriptBytes[0] === 0x21 &&
      (scriptBytes[1] === 0x02 || scriptBytes[1] === 0x03) &&
      scriptBytes[34] === 0xac) ||
    (scriptBytes.length === 67 &&
      scriptBytes[0] === 0x41 &&
      scriptBytes[1] === 0x04 &&
      scriptBytes[66] === 0xac)
  ) {
    scriptType = 'pubkey';
  } else {
    const classified = classifyScriptPubKey(scriptBytes);
    scriptType = classified.type;
    lockHeight = classified.lockHeight ?? null;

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
    } else if (
      scriptType === 'nonstandard' &&
      (out.scriptPubKey?.type === 'mescalcontract' || out.scriptPubKey?.type === 'multisig')
    ) {
      scriptType = out.scriptPubKey.type;
    }
  }

  return {
    vout: out.n,
    value: rpcCoinToSatoshis(out.value),
    scripthash,
    ownerScripthash,
    scriptHex,
    scriptType,
    lockHeight
  };
}
