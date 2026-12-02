import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import type { ElectrumScriptType } from './txAnalyze.js';

export interface BlockRow {
  height: number;
  hash: string;
  prev_hash: string;
  merkleroot: string;
  time: number;
  version: number;
  is_pos: number;
  tx_count: number;
  header_hex: string;
  txids_json: string;
}

export interface TxRow {
  txid: string;
  block_height: number;
  tx_pos: number;
  is_coinbase: number;
  is_coinstake: number;
  fee: bigint;
}

export interface OutputRow {
  txid: string;
  vout: number;
  created_height: number;
  value: bigint;
  scripthash: string;
  owner_scripthash: string | null;
  script_hex: string;
  script_type: ElectrumScriptType;
  lock_height: number | null;
  is_coinbase: number;
  is_coinstake: number;
  spent_txid: string | null;
  spent_height: number | null;
}

export interface ConfirmedHistoryRow {
  txid: string;
  height: number;
  tx_pos: number;
  fee: bigint;
}

export interface CommitOutputRecord {
  vout: number;
  value: bigint;
  scripthash: string;
  ownerScripthash: string | null;
  scriptHex: string;
  scriptType: ElectrumScriptType;
  lockHeight: number | null;
}

export interface CommitInputSpendRecord {
  prevTxid: string;
  prevVout: number;
  spentByTxid: string;
}

export interface CommitTxRecord {
  txid: string;
  txPos: number;
  isCoinbase: boolean;
  isCoinstake: boolean;
  fee: bigint;
  inputs: CommitInputSpendRecord[];
  outputs: CommitOutputRecord[];
  historyScripthashes: string[];
}

export interface CommitBlockInput {
  height: number;
  hash: string;
  prevHash: string;
  merkleroot: string;
  time: number;
  version: number;
  isPos: boolean;
  headerHex: string;
  txids: string[];
  txs: CommitTxRecord[];
}

function asInt(val: unknown): number {
  if (typeof val === 'number') return val;
  if (typeof val === 'bigint') return Number(val);
  return Number(val ?? 0);
}

function asBigInt(val: unknown): bigint {
  if (typeof val === 'bigint') return val;
  if (typeof val === 'number') return BigInt(Math.trunc(val));
  if (typeof val === 'string') return BigInt(val);
  return 0n;
}

function mapOutputRow(raw: Record<string, unknown>): OutputRow {
  return {
    txid: String(raw.txid),
    vout: asInt(raw.vout),
    created_height: asInt(raw.created_height),
    value: asBigInt(raw.value),
    scripthash: String(raw.scripthash),
    owner_scripthash: raw.owner_scripthash !== null ? String(raw.owner_scripthash) : null,
    script_hex: String(raw.script_hex),
    script_type: String(raw.script_type) as ElectrumScriptType,
    lock_height: raw.lock_height !== null ? asInt(raw.lock_height) : null,
    is_coinbase: asInt(raw.is_coinbase),
    is_coinstake: asInt(raw.is_coinstake),
    spent_txid: raw.spent_txid !== null ? String(raw.spent_txid) : null,
    spent_height: raw.spent_height !== null ? asInt(raw.spent_height) : null
  };
}

function mapBlockRow(raw: Record<string, unknown>): BlockRow {
  return {
    height: asInt(raw.height),
    hash: String(raw.hash),
    prev_hash: String(raw.prev_hash),
    merkleroot: String(raw.merkleroot),
    time: asInt(raw.time),
    version: asInt(raw.version),
    is_pos: asInt(raw.is_pos),
    tx_count: asInt(raw.tx_count),
    header_hex: String(raw.header_hex),
    txids_json: String(raw.txids_json)
  };
}

export class ElectrumDb {
  readonly db: DatabaseSync;

  private readonly stmtGetMeta: StatementSync;
  private readonly stmtSetMeta: StatementSync;
  private readonly stmtGetTip: StatementSync;
  private readonly stmtGetBlockByHeight: StatementSync;
  private readonly stmtGetBlockRange: StatementSync;
  private readonly stmtGetBlockHashesRange: StatementSync;
  private readonly stmtGetBlockHeaderHexesRange: StatementSync;
  private readonly stmtGetTxLocation: StatementSync;
  private readonly stmtGetOutput: StatementSync;
  private readonly stmtListUnspent: StatementSync;
  private readonly stmtGetHistory: StatementSync;

  private readonly stmtInsertBlock: StatementSync;
  private readonly stmtInsertTx: StatementSync;
  private readonly stmtInsertOutput: StatementSync;
  private readonly stmtMarkSpent: StatementSync;
  private readonly stmtInsertHistory: StatementSync;

  private readonly stmtDirtyHistoryAtHeight: StatementSync;
  private readonly stmtDirtyCreatedOutputsAtHeight: StatementSync;
  private readonly stmtDirtySpentOutputsAtHeight: StatementSync;
  private readonly stmtClearSpentAtHeight: StatementSync;
  private readonly stmtDeleteCreatedAtHeight: StatementSync;
  private readonly stmtDeleteHistoryAtHeight: StatementSync;
  private readonly stmtDeleteTxsAtHeight: StatementSync;
  private readonly stmtDeleteBlockAtHeight: StatementSync;

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o750 });
    }

    this.db = new DatabaseSync(dbPath, { readBigInts: true });
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = OFF;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blocks (
        height INTEGER PRIMARY KEY,
        hash TEXT NOT NULL UNIQUE,
        prev_hash TEXT NOT NULL,
        merkleroot TEXT NOT NULL,
        time INTEGER NOT NULL,
        version INTEGER NOT NULL,
        is_pos INTEGER NOT NULL,
        tx_count INTEGER NOT NULL,
        header_hex TEXT NOT NULL,
        txids_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS txs (
        txid TEXT PRIMARY KEY,
        block_height INTEGER NOT NULL,
        tx_pos INTEGER NOT NULL,
        is_coinbase INTEGER NOT NULL,
        is_coinstake INTEGER NOT NULL,
        fee INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS outputs (
        txid TEXT NOT NULL,
        vout INTEGER NOT NULL,
        created_height INTEGER NOT NULL,
        value INTEGER NOT NULL,
        scripthash TEXT NOT NULL,
        owner_scripthash TEXT,
        script_hex TEXT NOT NULL,
        script_type TEXT NOT NULL,
        lock_height INTEGER,
        is_coinbase INTEGER NOT NULL,
        is_coinstake INTEGER NOT NULL,
        spent_txid TEXT,
        spent_height INTEGER,
        PRIMARY KEY (txid, vout)
      );

      CREATE TABLE IF NOT EXISTS scripthash_history (
        scripthash TEXT NOT NULL,
        height INTEGER NOT NULL,
        tx_pos INTEGER NOT NULL,
        txid TEXT NOT NULL,
        PRIMARY KEY (scripthash, height, tx_pos, txid)
      );

      CREATE INDEX IF NOT EXISTS idx_outputs_unspent_sh
        ON outputs(scripthash) WHERE spent_txid IS NULL;
      CREATE INDEX IF NOT EXISTS idx_outputs_unspent_owner_sh
        ON outputs(owner_scripthash) WHERE owner_scripthash IS NOT NULL AND spent_txid IS NULL;
      CREATE INDEX IF NOT EXISTS idx_outputs_created_height
        ON outputs(created_height);
      CREATE INDEX IF NOT EXISTS idx_outputs_spent_height
        ON outputs(spent_height) WHERE spent_height IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_sh_history_height
        ON scripthash_history(height);
      CREATE INDEX IF NOT EXISTS idx_txs_block_height
        ON txs(block_height);
    `);

    this.stmtGetMeta = this.db.prepare('SELECT value FROM meta WHERE key = ?');
    this.stmtSetMeta = this.db.prepare(
      'INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
    );
    this.stmtGetTip = this.db.prepare('SELECT * FROM blocks ORDER BY height DESC LIMIT 1');
    this.stmtGetBlockByHeight = this.db.prepare('SELECT * FROM blocks WHERE height = ?');
    this.stmtGetBlockRange = this.db.prepare(
      'SELECT * FROM blocks WHERE height >= ? AND height < ? ORDER BY height ASC'
    );
    this.stmtGetBlockHashesRange = this.db.prepare(
      'SELECT hash FROM blocks WHERE height >= ? AND height < ? ORDER BY height ASC'
    );
    this.stmtGetBlockHeaderHexesRange = this.db.prepare(
      'SELECT height, hash, header_hex FROM blocks WHERE height >= ? AND height < ? ORDER BY height ASC'
    );
    this.stmtGetTxLocation = this.db.prepare('SELECT * FROM txs WHERE txid = ?');
    this.stmtGetOutput = this.db.prepare('SELECT * FROM outputs WHERE txid = ? AND vout = ?');
    this.stmtListUnspent = this.db.prepare(
      'SELECT * FROM outputs WHERE spent_txid IS NULL AND (scripthash = ? OR owner_scripthash = ?) ORDER BY created_height ASC, txid ASC, vout ASC'
    );
    this.stmtGetHistory = this.db.prepare(`
      SELECT h.txid AS txid, h.height AS height, h.tx_pos AS tx_pos, COALESCE(t.fee, 0) AS fee
      FROM scripthash_history h
      LEFT JOIN txs t ON t.txid = h.txid
      WHERE h.scripthash = ?
      ORDER BY h.height ASC, h.tx_pos ASC, h.txid ASC
    `);

    this.stmtInsertBlock = this.db.prepare(`
      INSERT OR REPLACE INTO blocks (
        height, hash, prev_hash, merkleroot, time, version, is_pos, tx_count, header_hex, txids_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    this.stmtInsertTx = this.db.prepare(`
      INSERT OR REPLACE INTO txs (
        txid, block_height, tx_pos, is_coinbase, is_coinstake, fee
      ) VALUES (?, ?, ?, ?, ?, ?)
    `);
    this.stmtInsertOutput = this.db.prepare(`
      INSERT OR REPLACE INTO outputs (
        txid, vout, created_height, value, scripthash, owner_scripthash,
        script_hex, script_type, lock_height, is_coinbase, is_coinstake,
        spent_txid, spent_height
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)
    `);
    this.stmtMarkSpent = this.db.prepare(`
      UPDATE outputs
      SET spent_txid = ?, spent_height = ?
      WHERE txid = ? AND vout = ?
    `);
    this.stmtInsertHistory = this.db.prepare(`
      INSERT OR IGNORE INTO scripthash_history (scripthash, height, tx_pos, txid)
      VALUES (?, ?, ?, ?)
    `);

    this.stmtDirtyHistoryAtHeight = this.db.prepare(
      'SELECT DISTINCT scripthash FROM scripthash_history WHERE height = ?'
    );
    this.stmtDirtyCreatedOutputsAtHeight = this.db.prepare(
      'SELECT scripthash, owner_scripthash FROM outputs WHERE created_height = ?'
    );
    this.stmtDirtySpentOutputsAtHeight = this.db.prepare(
      'SELECT scripthash, owner_scripthash FROM outputs WHERE spent_height = ?'
    );
    this.stmtClearSpentAtHeight = this.db.prepare(
      'UPDATE outputs SET spent_txid = NULL, spent_height = NULL WHERE spent_height = ?'
    );
    this.stmtDeleteCreatedAtHeight = this.db.prepare('DELETE FROM outputs WHERE created_height = ?');
    this.stmtDeleteHistoryAtHeight = this.db.prepare(
      'DELETE FROM scripthash_history WHERE height = ?'
    );
    this.stmtDeleteTxsAtHeight = this.db.prepare('DELETE FROM txs WHERE block_height = ?');
    this.stmtDeleteBlockAtHeight = this.db.prepare('DELETE FROM blocks WHERE height = ?');
  }

  close(): void {
    this.db.close();
  }

  getMeta(key: string): string | null {
    const row = this.stmtGetMeta.get(key) as { value?: string } | undefined;
    return row?.value ?? null;
  }

  setMeta(key: string, value: string): void {
    this.stmtSetMeta.run(key, value);
  }

  /**
   * Binds this database to a single network and genesis block hash so mismatched
   * configurations cannot silently corrupt or roll back an existing chain index.
   */
  assertNetworkAndGenesis(networkId: string, genesisHash?: string): void {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existingNet = this.getMeta('network_id');
      if (existingNet !== null && existingNet !== networkId) {
        throw new Error(
          `Database network mismatch: DB is initialized for '${existingNet}', refusing '${networkId}'`
        );
      }

      const existingGenesisMeta = this.getMeta('genesis_hash');
      if (genesisHash !== undefined) {
        if (existingGenesisMeta !== null && existingGenesisMeta !== genesisHash) {
          throw new Error(
            `Database genesis hash mismatch: DB has '${existingGenesisMeta}', daemon has '${genesisHash}'`
          );
        }
        const block0 = this.getBlockByHeight(0);
        if (block0 !== null && block0.hash !== genesisHash) {
          throw new Error(
            `Database block 0 hash mismatch: DB has '${block0.hash}', daemon has '${genesisHash}'`
          );
        }
      }

      if (existingNet === null) {
        this.stmtSetMeta.run('network_id', networkId);
      }
      if (genesisHash !== undefined && existingGenesisMeta === null) {
        this.stmtSetMeta.run('genesis_hash', genesisHash);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      throw err;
    }
  }

  getReorgCount(): number {
    const raw = this.getMeta('reorg_count');
    return raw ? Number.parseInt(raw, 10) || 0 : 0;
  }

  getTip(): BlockRow | null {
    const row = this.stmtGetTip.get() as Record<string, unknown> | undefined;
    return row ? mapBlockRow(row) : null;
  }

  getBlockByHeight(height: number): BlockRow | null {
    const row = this.stmtGetBlockByHeight.get(height) as Record<string, unknown> | undefined;
    return row ? mapBlockRow(row) : null;
  }

  getBlockHeadersRange(startHeight: number, count: number): BlockRow[] {
    if (count <= 0) return [];
    const rows = this.stmtGetBlockRange.all(startHeight, startHeight + count) as Array<
      Record<string, unknown>
    >;
    return rows.map(mapBlockRow);
  }

  getBlockHashesRange(startHeight: number, count: number): string[] {
    if (count <= 0) return [];
    const rows = this.stmtGetBlockHashesRange.all(startHeight, startHeight + count) as Array<{
      hash: unknown;
    }>;
    return rows.map((row) => String(row.hash));
  }

  getBlockHeaderHexesRange(
    startHeight: number,
    count: number
  ): Array<{ height: number; hash: string; header_hex: string }> {
    if (count <= 0) return [];
    const rows = this.stmtGetBlockHeaderHexesRange.all(startHeight, startHeight + count) as Array<
      Record<string, unknown>
    >;
    return rows.map((row) => ({
      height: asInt(row.height),
      hash: String(row.hash),
      header_hex: String(row.header_hex)
    }));
  }

  getTxLocation(txid: string): TxRow | null {
    const row = this.stmtGetTxLocation.get(txid) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      txid: String(row.txid),
      block_height: asInt(row.block_height),
      tx_pos: asInt(row.tx_pos),
      is_coinbase: asInt(row.is_coinbase),
      is_coinstake: asInt(row.is_coinstake),
      fee: asBigInt(row.fee)
    };
  }

  getOutput(txid: string, vout: number): OutputRow | null {
    const row = this.stmtGetOutput.get(txid, vout) as Record<string, unknown> | undefined;
    return row ? mapOutputRow(row) : null;
  }

  listConfirmedUnspent(scripthash: string): OutputRow[] {
    const rows = this.stmtListUnspent.all(scripthash, scripthash) as Array<Record<string, unknown>>;
    return rows.map(mapOutputRow);
  }

  getConfirmedBalance(scripthash: string): bigint {
    const utxos = this.listConfirmedUnspent(scripthash);
    let total = 0n;
    for (const u of utxos) {
      total += u.value;
    }
    return total;
  }

  getConfirmedHistory(scripthash: string): ConfirmedHistoryRow[] {
    const rows = this.stmtGetHistory.all(scripthash) as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      txid: String(row.txid),
      height: asInt(row.height),
      tx_pos: asInt(row.tx_pos),
      fee: asBigInt(row.fee)
    }));
  }

  commitBlock(input: CommitBlockInput): Set<string> {
    const dirty = new Set<string>();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const tx of input.txs) {
        this.stmtInsertTx.run(
          tx.txid,
          input.height,
          tx.txPos,
          tx.isCoinbase ? 1 : 0,
          tx.isCoinstake ? 1 : 0,
          tx.fee
        );

        for (const out of tx.outputs) {
          this.stmtInsertOutput.run(
            tx.txid,
            out.vout,
            input.height,
            out.value,
            out.scripthash,
            out.ownerScripthash,
            out.scriptHex,
            out.scriptType,
            out.lockHeight,
            tx.isCoinbase ? 1 : 0,
            tx.isCoinstake ? 1 : 0
          );
          dirty.add(out.scripthash);
          if (out.ownerScripthash) dirty.add(out.ownerScripthash);
        }

        for (const inp of tx.inputs) {
          const prev = this.getOutput(inp.prevTxid, inp.prevVout);
          if (prev) {
            dirty.add(prev.scripthash);
            if (prev.owner_scripthash) dirty.add(prev.owner_scripthash);
          }
          this.stmtMarkSpent.run(inp.spentByTxid, input.height, inp.prevTxid, inp.prevVout);
        }

        for (const sh of tx.historyScripthashes) {
          this.stmtInsertHistory.run(sh, input.height, tx.txPos, tx.txid);
          dirty.add(sh);
        }
      }

      this.stmtInsertBlock.run(
        input.height,
        input.hash,
        input.prevHash,
        input.merkleroot,
        input.time,
        input.version,
        input.isPos ? 1 : 0,
        input.txids.length,
        input.headerHex,
        JSON.stringify(input.txids)
      );

      this.db.exec('COMMIT');
      return dirty;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  rollbackBlock(height: number): Set<string> {
    const dirty = new Set<string>();

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const tip = this.getTip();
      if (!tip || tip.height !== height) {
        throw new Error(
          `Refusing non-tip rollback at height ${height} (current tip: ${tip ? tip.height : 'none'})`
        );
      }

      for (const row of this.stmtDirtyHistoryAtHeight.all(height) as Array<{ scripthash: string }>) {
        dirty.add(row.scripthash);
      }
      for (const row of this.stmtDirtyCreatedOutputsAtHeight.all(height) as Array<{
        scripthash: string;
        owner_scripthash: string | null;
      }>) {
        dirty.add(row.scripthash);
        if (row.owner_scripthash) dirty.add(row.owner_scripthash);
      }
      for (const row of this.stmtDirtySpentOutputsAtHeight.all(height) as Array<{
        scripthash: string;
        owner_scripthash: string | null;
      }>) {
        dirty.add(row.scripthash);
        if (row.owner_scripthash) dirty.add(row.owner_scripthash);
      }

      this.stmtClearSpentAtHeight.run(height);
      this.stmtDeleteCreatedAtHeight.run(height);
      this.stmtDeleteHistoryAtHeight.run(height);
      this.stmtDeleteTxsAtHeight.run(height);
      this.stmtDeleteBlockAtHeight.run(height);

      const prevCount = this.getReorgCount();
      this.stmtSetMeta.run('reorg_count', String(prevCount + 1));

      this.db.exec('COMMIT');
      return dirty;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore
      }
      throw err;
    }
  }
}
