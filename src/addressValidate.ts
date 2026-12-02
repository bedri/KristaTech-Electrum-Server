import { isValidAddress, type NetworkParams } from '@kristatech/sdk';

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CHARSET_MAP = new Map<string, number>(
  BECH32_CHARSET.split('').map((ch, idx) => [ch, idx])
);
const BECH32_GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3] as const;
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

export type WitnessAddressScriptType =
  | 'witness_v0_keyhash'
  | 'witness_v0_scripthash'
  | 'witness_v1_taproot'
  | 'witness_unknown';

export interface DecodedWitnessAddress {
  readonly version: number;
  readonly program: Uint8Array;
  readonly encoding: 'bech32' | 'bech32m';
  readonly scriptPubKey: Uint8Array;
  readonly type: WitnessAddressScriptType;
}

function bech32Polymod(values: ReadonlyArray<number>): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >> i) & 1) {
        chk ^= BECH32_GENERATOR[i]!;
      }
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    out.push(hrp.charCodeAt(i) >> 5);
  }
  out.push(0);
  for (let i = 0; i < hrp.length; i++) {
    out.push(hrp.charCodeAt(i) & 31);
  }
  return out;
}

function convertBits5To8(words: ReadonlyArray<number>): Uint8Array | null {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  for (const val of words) {
    if (val < 0 || val > 31) return null;
    acc = (acc << 5) | val;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  if (bits >= 5) return null;
  if (((acc << (8 - bits)) & 0xff) !== 0) return null;
  return new Uint8Array(out);
}

/**
 * Decodes BIP-173 (Bech32) and BIP-350 (Bech32m) witness addresses matching
 * KristaTech-KRISTA `DecodeDestination` (`src/base58.cpp:315-345`).
 */
export function decodeBech32WitnessAddress(
  address: string,
  expectedHrp: string
): DecodedWitnessAddress | null {
  const trimmed = address.trim();
  if (trimmed.length === 0 || trimmed.length > 90) {
    return null;
  }

  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 33 || code > 126) return null;
    if (code >= 97 && code <= 122) hasLower = true;
    if (code >= 65 && code <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    return null;
  }

  const lower = trimmed.toLowerCase();
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) {
    return null;
  }

  const hrp = lower.slice(0, pos);
  if (hrp !== expectedHrp.toLowerCase()) {
    return null;
  }

  const dataPart = lower.slice(pos + 1);
  const words: number[] = [];
  for (let i = 0; i < dataPart.length; i++) {
    const idx = BECH32_CHARSET_MAP.get(dataPart[i]!);
    if (idx === undefined) return null;
    words.push(idx);
  }

  const check = bech32Polymod([...bech32HrpExpand(hrp), ...words]);
  let encoding: 'bech32' | 'bech32m';
  if (check === BECH32_CONST) {
    encoding = 'bech32';
  } else if (check === BECH32M_CONST) {
    encoding = 'bech32m';
  } else {
    return null;
  }

  const payload = words.slice(0, -6);
  if (payload.length < 1) {
    return null;
  }

  const version = payload[0]!;
  if (version < 0 || version > 16) {
    return null;
  }
  if (version === 0 && encoding !== 'bech32') {
    return null;
  }
  if (version >= 1 && encoding !== 'bech32m') {
    return null;
  }

  const program = convertBits5To8(payload.slice(1));
  if (!program) {
    return null;
  }

  if (version === 0) {
    if (program.length === 20) {
      const scriptPubKey = new Uint8Array(22);
      scriptPubKey[0] = 0x00;
      scriptPubKey[1] = 0x14;
      scriptPubKey.set(program, 2);
      return { version, program, encoding, scriptPubKey, type: 'witness_v0_keyhash' };
    }
    if (program.length === 32) {
      const scriptPubKey = new Uint8Array(34);
      scriptPubKey[0] = 0x00;
      scriptPubKey[1] = 0x20;
      scriptPubKey.set(program, 2);
      return { version, program, encoding, scriptPubKey, type: 'witness_v0_scripthash' };
    }
    return null;
  }

  if (program.length < 2 || program.length > 40) {
    return null;
  }

  const scriptPubKey = new Uint8Array(2 + program.length);
  scriptPubKey[0] = 0x50 + version; // OP_1..OP_16
  scriptPubKey[1] = program.length;
  scriptPubKey.set(program, 2);

  const type: WitnessAddressScriptType =
    version === 1 && program.length === 32 ? 'witness_v1_taproot' : 'witness_unknown';

  return { version, program, encoding, scriptPubKey, type };
}

/**
 * Validates any KristaTech Core v2.3 address for `network`:
 * Base58Check (P2PKH / P2SH), Bech32 (SegWit v0 P2WPKH / P2WSH),
 * or Bech32m (Taproot v1 / future witness v1..v16).
 */
export function isValidKristaAddress(address: string, network: NetworkParams): boolean {
  const trimmed = address.trim();
  if (!trimmed) return false;
  if (decodeBech32WitnessAddress(trimmed, network.bech32Hrp) !== null) {
    return true;
  }
  return isValidAddress(trimmed, network);
}
