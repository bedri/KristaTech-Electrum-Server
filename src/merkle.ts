import { bytesToHex, concatBytes, hexToBytes, reverseBytes, sha256, sha256d, utf8ToBytes } from '@kristatech/sdk';

/**
 * Builds the Electrum Merkle branch (big-endian display hex sibling hashes) for tx at `pos`.
 * Matches `computeMerkleRootFromBranch` in `@kristatech/sdk` and Bitcoin Core's `TxMerkleBranch`.
 */
export function buildMerkleBranch(txidsHex: ReadonlyArray<string>, pos: number): string[] {
  if (!Number.isInteger(pos) || pos < 0 || pos >= txidsHex.length) {
    throw new Error(`Transaction index ${pos} out of range for block of ${txidsHex.length} txs`);
  }

  let level = txidsHex.map((h) => {
    const raw = reverseBytes(hexToBytes(h));
    if (raw.length !== 32) {
      throw new Error(`Invalid txid hex length in Merkle tree: ${h}`);
    }
    return raw;
  });

  const branch: string[] = [];
  let idx = pos;

  while (level.length > 1) {
    const siblingIdx = (idx & 1) === 1 ? idx - 1 : idx + 1 < level.length ? idx + 1 : idx;
    branch.push(bytesToHex(reverseBytes(level[siblingIdx]!)));

    const nextLevel: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      nextLevel.push(sha256d(concatBytes(left, right)));
    }
    level = nextLevel;
    idx >>>= 1;
  }

  return branch;
}

export interface HistoryStatusInput {
  readonly tx_hash: string;
  readonly height: number;
  readonly tx_pos?: number;
}

/**
 * Computes the canonical Electrum 1.4 scripthash status hash:
 * SHA-256 hex of `"<tx_hash>:<height>:..."`, or `null` when history is empty.
 * Confirmed transactions (`height > 0`) are ordered ascending by `height` (and `tx_pos` when available),
 * followed by mempool entries (`height <= 0`).
 */
export function computeElectrumStatusHash(history: ReadonlyArray<HistoryStatusInput>): string | null {
  if (history.length === 0) return null;

  const sorted = [...history].sort((a, b) => {
    const aConfirmed = a.height > 0;
    const bConfirmed = b.height > 0;
    if (aConfirmed !== bConfirmed) {
      return aConfirmed ? -1 : 1;
    }
    if (aConfirmed && bConfirmed) {
      if (a.height !== b.height) {
        return a.height - b.height;
      }
      if (a.tx_pos !== undefined && b.tx_pos !== undefined && a.tx_pos !== b.tx_pos) {
        return a.tx_pos - b.tx_pos;
      }
    }
    if (!aConfirmed && !bConfirmed && a.height !== b.height) {
      // 0 (no unconfirmed parents) before -1 (spends unconfirmed input)
      return b.height - a.height;
    }
    return a.tx_hash < b.tx_hash ? -1 : a.tx_hash > b.tx_hash ? 1 : 0;
  });

  let statusStr = '';
  for (const item of sorted) {
    statusStr += `${item.tx_hash}:${item.height}:`;
  }

  return bytesToHex(sha256(utf8ToBytes(statusStr)));
}
