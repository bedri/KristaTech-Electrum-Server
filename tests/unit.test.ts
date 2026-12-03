import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { WebSocket } from 'ws';
import {
  OP,
  buildCltvTimelockScript,
  buildOpReturnScript,
  buildP2pkhScript,
  computeBlockMerkleRoot,
  concatBytes,
  getNetwork,
  hash160,
  hexToBytes,
  pubkeyHashToAddress,
  pushData,
  scriptHashToAddress,
  scriptToScripthash,
  sha256,
  utf8ToBytes,
  verifyMerkleProof,
  xOnlyPubkeyToTaprootAddress,
  bytesToHex
} from '@kristatech/sdk';
import {
  ChainIndexer,
  EXPECTED_MAINNET_GENESIS_HASH,
  ElectrumDb,
  ElectrumProtocolHandler,
  ElectrumServer,
  KristaRpcClient,
  KristaRpcError,
  MIN_MAINNET_PROTOCOL_VERSION,
  MempoolTracker,
  analyzeTxOutput,
  buildMerkleBranch,
  computeElectrumStatusHash,
  decodeBech32WitnessAddress,
  isValidKristaAddress,
  loadConfigFromEnv,
  type ClientSessionState
} from '../dist/index.js';

function fakeTxid(seed: number): string {
  return bytesToHex(sha256(utf8ToBytes(`tx-${seed}`)));
}

function makeDummyBlock(height: number, hash: string, prevHash: string, txids: string[]) {
  return {
    height,
    hash,
    prevHash,
    merkleroot: txids[0] ?? fakeTxid(height),
    time: 1700000000 + height * 30,
    version: 1,
    isPos: false,
    headerHex: (height % 256).toString(16).padStart(2, '0').repeat(80),
    txids,
    txs: txids.map((txid, txPos) => ({
      txid,
      txPos,
      isCoinbase: txPos === 0,
      isCoinstake: false,
      fee: 0n,
      inputs: [],
      outputs: [],
      historyScripthashes: []
    }))
  };
}

describe('Electrum Server Unit Tests', () => {
  it('builds Merkle branches matching @kristatech/sdk SPV verification across odd and even blocks', () => {
    for (const count of [1, 2, 3, 5, 8]) {
      const txids = Array.from({ length: count }, (_, i) => fakeTxid(count * 100 + i));
      const root = computeBlockMerkleRoot(txids);

      for (let pos = 0; pos < txids.length; pos++) {
        const branch = buildMerkleBranch(txids, pos);
        assert.equal(
          verifyMerkleProof({ txid: txids[pos]!, blockHeight: 500, branch, pos }, root),
          true,
          `Failed Merkle verification for count=${count} pos=${pos}`
        );

        if (txids.length > 1) {
          const wrongPos = (pos + 1) % txids.length;
          assert.equal(
            verifyMerkleProof(
              { txid: txids[pos]!, blockHeight: 500, branch, pos: wrongPos },
              root
            ),
            false
          );
        }
      }
    }
  });

  it('computes canonical Electrum 1.4 status hashes and orders confirmed before mempool', () => {
    assert.equal(computeElectrumStatusHash([]), null);

    const h1 = fakeTxid(1);
    const h2 = fakeTxid(2);
    const h3 = fakeTxid(3);

    const statusA = computeElectrumStatusHash([
      { tx_hash: h3, height: -1 },
      { tx_hash: h2, height: 105 },
      { tx_hash: h1, height: 100 }
    ]);
    const statusB = computeElectrumStatusHash([
      { tx_hash: h1, height: 100 },
      { tx_hash: h2, height: 105 },
      { tx_hash: h3, height: -1 }
    ]);
    assert.ok(statusA && statusA.length === 64);
    assert.equal(statusA, statusB);

    const expected = bytesToHex(
      sha256(utf8ToBytes(`${h1}:100:${h2}:105:${h3}:-1:`))
    );
    assert.equal(statusA, expected);
  });

  it('indexes genesis, intra-block spends, dual CLTV lock scripthashes, and rolls back reorgs atomically', () => {
    const db = new ElectrumDb(':memory:');
    try {
      const pkh1 = hash160(utf8ToBytes('owner-1'));
      const pkh2 = hash160(utf8ToBytes('owner-2'));
      const p2pkh1 = buildP2pkhScript(pkh1);
      const p2pkh2 = buildP2pkhScript(pkh2);
      const cltvScript = buildCltvTimelockScript(5000, pkh2);

      const sh1 = scriptToScripthash(p2pkh1);
      const sh2 = scriptToScripthash(p2pkh2);
      const cltvSh = scriptToScripthash(cltvScript);

      // Height 0 (Genesis)
      db.commitBlock({
        height: 0,
        hash: 'aa'.repeat(32),
        prevHash: '00'.repeat(32),
        merkleroot: fakeTxid(0),
        time: 1700000000,
        version: 1,
        isPos: false,
        headerHex: '00'.repeat(80),
        txids: [fakeTxid(0)],
        txs: [
          {
            txid: fakeTxid(0),
            txPos: 0,
            isCoinbase: true,
            isCoinstake: false,
            fee: 0n,
            inputs: [],
            outputs: [],
            historyScripthashes: []
          }
        ]
      });

      // Height 1 funds owner-1 with 100 KRISTA
      const txFund = fakeTxid(10);
      db.commitBlock({
        height: 1,
        hash: 'bb'.repeat(32),
        prevHash: 'aa'.repeat(32),
        merkleroot: txFund,
        time: 1700000030,
        version: 1,
        isPos: false,
        headerHex: '01'.repeat(80),
        txids: [txFund],
        txs: [
          {
            txid: txFund,
            txPos: 0,
            isCoinbase: false,
            isCoinstake: false,
            fee: 1000n,
            inputs: [],
            outputs: [
              {
                vout: 0,
                value: 10_000_000_000n,
                scripthash: sh1,
                ownerScripthash: null,
                scriptHex: bytesToHex(p2pkh1),
                scriptType: 'pubkeyhash',
                lockHeight: null
              }
            ],
            historyScripthashes: [sh1]
          }
        ]
      });
      assert.equal(db.getConfirmedBalance(sh1), 10_000_000_000n);

      // Height 2 has intra-block spend: txA spends txFund -> p2pkh2, txB spends txA -> cltvScript (dual indexed to owner-2!)
      const txA = fakeTxid(20);
      const txB = fakeTxid(21);
      db.commitBlock({
        height: 2,
        hash: 'cc'.repeat(32),
        prevHash: 'bb'.repeat(32),
        merkleroot: computeBlockMerkleRoot([txA, txB]),
        time: 1700000060,
        version: 1,
        isPos: false,
        headerHex: '02'.repeat(80),
        txids: [txA, txB],
        txs: [
          {
            txid: txA,
            txPos: 0,
            isCoinbase: false,
            isCoinstake: false,
            fee: 5000n,
            inputs: [{ prevTxid: txFund, prevVout: 0, spentByTxid: txA }],
            outputs: [
              {
                vout: 0,
                value: 9_999_995_000n,
                scripthash: sh2,
                ownerScripthash: null,
                scriptHex: bytesToHex(p2pkh2),
                scriptType: 'pubkeyhash',
                lockHeight: null
              }
            ],
            historyScripthashes: [sh1, sh2]
          },
          {
            txid: txB,
            txPos: 1,
            isCoinbase: false,
            isCoinstake: false,
            fee: 5000n,
            inputs: [{ prevTxid: txA, prevVout: 0, spentByTxid: txB }],
            outputs: [
              {
                vout: 0,
                value: 9_999_990_000n,
                scripthash: cltvSh,
                ownerScripthash: sh2,
                scriptHex: bytesToHex(cltvScript),
                scriptType: 'cltv_timelock',
                lockHeight: 5000
              }
            ],
            historyScripthashes: [sh2, cltvSh]
          }
        ]
      });

      assert.equal(db.getConfirmedBalance(sh1), 0n);
      assert.equal(db.getConfirmedBalance(sh2), 9_999_990_000n);
      const cltvUnspentViaOwner = db.listConfirmedUnspent(sh2);
      assert.equal(cltvUnspentViaOwner.length, 1);
      assert.equal(cltvUnspentViaOwner[0]!.script_type, 'cltv_timelock');
      assert.equal(cltvUnspentViaOwner[0]!.lock_height, 5000);

      // Roll back height 2 and verify full atomic restoration of height 1
      const dirty = db.rollbackBlock(2);
      assert.ok(dirty.has(sh1));
      assert.ok(dirty.has(sh2));
      assert.ok(dirty.has(cltvSh));
      assert.equal(db.getTip()?.height, 1);
      assert.equal(db.getReorgCount(), 1);
      assert.equal(db.getConfirmedBalance(sh1), 10_000_000_000n);
      assert.equal(db.getConfirmedBalance(sh2), 0n);
      assert.equal(db.getConfirmedHistory(sh2).length, 0);
      assert.equal(db.getTxLocation(txA), null);
    } finally {
      db.close();
    }
  });

  it('validates Electrum JSON-RPC params and executes batch requests', async () => {
    const config = loadConfigFromEnv({ KRISTA_NETWORK: 'regtest', ELECTRUM_DB_PATH: ':memory:' });
    const db = new ElectrumDb(':memory:');
    const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
    const mempool = new MempoolTracker();
    const indexer = new ChainIndexer({ db, rpc, mempool });
    const protocol = new ElectrumProtocolHandler({ config, db, rpc, mempool, indexer });

    const client: ClientSessionState = {
      id: 'unit-client',
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: () => {}
    };

    try {
      const batchRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify([
          { jsonrpc: '2.0', id: 1, method: 'server.version', params: ['test', '1.4'] },
          { jsonrpc: '2.0', id: 2, method: 'server.ping', params: [] },
          { jsonrpc: '2.0', id: 3, method: 'blockchain.scripthash.get_balance', params: ['not-hex'] },
          { jsonrpc: '2.0', id: 4, method: 'blockchain.block.headers', params: [0, 99999] },
          { jsonrpc: '2.0', id: 5, method: 'blockchain.transaction.broadcast', params: ['zz'] },
          { jsonrpc: '2.0', id: 6, method: 'unknown.method', params: [] }
        ])
      )) as Array<{ id: number; result?: unknown; error?: { code: number; message: string } }>;

      assert.equal(batchRes.length, 6);
      assert.deepEqual(batchRes[0]!.result, ['kristatech-electrum-server 0.1.0', '1.4']);
      assert.equal(batchRes[1]!.result, null);
      assert.equal(batchRes[2]!.error?.code, -32602);
      assert.equal(batchRes[3]!.error?.code, -32602);
      assert.equal(batchRes[4]!.error?.code, -32602);
      assert.equal(batchRes[5]!.error?.code, -32601);

      const parseErr = (await protocol.handleRawPayload(client, '{bad json')) as {
        error: { code: number };
      };
      assert.equal(parseErr.error.code, -32700);

      const emptyBatch = (await protocol.handleRawPayload(client, '[]')) as {
        error: { code: number };
      };
      assert.equal(emptyBatch.error.code, -32600);
    } finally {
      db.close();
    }
  });

  it('C-01: never rolls back DB on transient RPC error, enforces maxReorgDepth, and protects genesis', async () => {
    const db = new ElectrumDb(':memory:');
    try {
      const h0 = fakeTxid(1000);
      const h1 = fakeTxid(1001);
      const h2 = fakeTxid(1002);
      db.commitBlock(makeDummyBlock(0, h0, '00'.repeat(32), [fakeTxid(2000)]));
      db.commitBlock(makeDummyBlock(1, h1, h0, [fakeTxid(2001)]));
      db.commitBlock(makeDummyBlock(2, h2, h1, [fakeTxid(2002)]));

      // 1) Transient 503 error on getblockhash must NOT wipe DB
      const rpcTransient = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpcTransient.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 2;
        if (method === 'getblockhash' && params[0] === 0) return h0;
        if (method === 'getblockhash' && params[0] === 2) {
          throw new KristaRpcError(-32603, 'HTTP 503 Work queue depth exceeded', 'getblockhash', true);
        }
        throw new Error(`Unexpected RPC ${method}`);
      };
      const indexer1 = new ChainIndexer({
        db,
        rpc: rpcTransient,
        mempool: new MempoolTracker(),
        networkId: 'regtest',
        maxReorgDepth: 10
      });
      await assert.rejects(() => indexer1.syncOnce(), /503/);
      assert.equal(db.getTip()?.height, 2);
      assert.equal(db.getReorgCount(), 0);

      // 2) maxReorgDepth=1 stops after rolling back 1 block and refuses deeper rollback
      const rpcDeepReorg = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpcDeepReorg.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 2;
        if (method === 'getblockhash' && params[0] === 0) return h0;
        if (method === 'getblockhash' && params[0] === 2) return fakeTxid(9002);
        if (method === 'getblockhash' && params[0] === 1) return fakeTxid(9001);
        throw new Error(`Unexpected RPC ${method}`);
      };
      const indexer2 = new ChainIndexer({
        db,
        rpc: rpcDeepReorg,
        mempool: new MempoolTracker(),
        networkId: 'regtest',
        maxReorgDepth: 1
      });
      await assert.rejects(() => indexer2.syncOnce(), /Reorg depth exceeded safety limit/);
      assert.equal(db.getTip()?.height, 1);
      assert.equal(db.getReorgCount(), 1);

      // 3) Genesis mismatch refuses rollback and throws
      const rpcWrongGenesis = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpcWrongGenesis.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 1;
        if (method === 'getblockhash' && params[0] === 0) return fakeTxid(9999);
        throw new Error(`Unexpected RPC ${method}`);
      };
      const indexer3 = new ChainIndexer({
        db,
        rpc: rpcWrongGenesis,
        mempool: new MempoolTracker(),
        networkId: 'regtest'
      });
      await assert.rejects(() => indexer3.syncOnce(), /genesis hash mismatch/i);
      assert.equal(db.getTip()?.height, 1);
    } finally {
      db.close();
    }
  });

  it('C-02: aborts batch commit on mid-batch previousblockhash mismatch', async () => {
    const db = new ElectrumDb(':memory:');
    try {
      const h0 = fakeTxid(3000);
      const h1 = fakeTxid(3001);
      const h2 = fakeTxid(3002);
      const tx1 = fakeTxid(3101);
      const tx2 = fakeTxid(3102);

      db.commitBlock(makeDummyBlock(0, h0, '00'.repeat(32), [fakeTxid(3100)]));

      const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpc.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 2;
        if (method === 'getblockhash' && params[0] === 0) return h0;
        if (method === 'getblockhash' && params[0] === 1) return h1;
        throw new Error(`Unexpected RPC ${method}`);
      };
      rpc.batch = async (items) => {
        const m = items[0]?.method;
        if (m === 'getblockhash') {
          return items.map((it) => (it.params?.[0] === 1 ? h1 : h2)) as any;
        }
        if (m === 'getblock') {
          return items.map((it) => {
            const hash = it.params?.[0];
            if (hash === h1) {
              return {
                hash: h1,
                height: 1,
                version: 1,
                merkleroot: tx1,
                time: 1700000030,
                tx: [tx1],
                previousblockhash: h0
              };
            }
            return {
              hash: h2,
              height: 2,
              version: 1,
              merkleroot: tx2,
              time: 1700000060,
              tx: [tx2],
              previousblockhash: fakeTxid(9999) // disconnected fork parent
            };
          }) as any;
        }
        if (m === 'getblockheader') {
          return items.map(() => '01'.repeat(80)) as any;
        }
        if (m === 'getrawtransaction') {
          return [{ txid: tx1, vin: [{ coinbase: '00' }], vout: [] }] as any;
        }
        throw new Error(`Unexpected batch ${m}`);
      };

      const indexer = new ChainIndexer({ db, rpc, mempool: new MempoolTracker(), networkId: 'regtest' });
      await assert.rejects(() => indexer.syncOnce(), /Chain reorg persisted/);
      // Height 1 committed safely, disconnected height 2 was never persisted
      assert.equal(db.getTip()?.height, 1);
      assert.equal(db.getTip()?.hash, h1);
    } finally {
      db.close();
    }
  });

  it('C-03 & M-03: computes Electrum 1.4 LE/BE checkpoint proofs and handles empty cp_height range cleanly', async () => {
    const config = loadConfigFromEnv({ KRISTA_NETWORK: 'regtest', ELECTRUM_DB_PATH: ':memory:' });
    const db = new ElectrumDb(':memory:');
    const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
    const mempool = new MempoolTracker();
    const indexer = new ChainIndexer({ db, rpc, mempool });
    const protocol = new ElectrumProtocolHandler({ config, db, rpc, mempool, indexer });
    const client: ClientSessionState = {
      id: 'cp-client',
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: () => {}
    };

    try {
      const hashes: string[] = [];
      for (let h = 0; h < 5; h++) {
        const hash = fakeTxid(4000 + h);
        const prev = h === 0 ? '00'.repeat(32) : hashes[h - 1]!;
        hashes.push(hash);
        db.commitBlock(makeDummyBlock(h, hash, prev, [fakeTxid(4100 + h)]));
      }

      const singleRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'blockchain.block.header', params: [1, 4] })
      )) as { result: { header: string; root: string; branch: string[] } };
      assert.equal(
        verifyMerkleProof(
          { txid: hashes[1]!, blockHeight: 1, branch: singleRes.result.branch, pos: 1 },
          singleRes.result.root
        ),
        true
      );

      const batchHeadersRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'blockchain.block.headers', params: [1, 2, 4] })
      )) as { result: { count: number; hex: string; root: string; branch: string[] } };
      assert.equal(batchHeadersRes.result.count, 2);
      assert.equal(batchHeadersRes.result.root, singleRes.result.root);
      assert.equal(
        verifyMerkleProof(
          { txid: hashes[2]!, blockHeight: 2, branch: batchHeadersRes.result.branch, pos: 2 },
          batchHeadersRes.result.root
        ),
        true
      );

      const emptyRangeErr = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'blockchain.block.headers', params: [5, 0, 4] })
      )) as { error: { code: number; message: string } };
      assert.equal(emptyRangeErr.error.code, -32602);
    } finally {
      db.close();
    }
  });

  it('C-04: preserves >90.07M KRISTA (210M max supply) via readBigInts without ERR_OUT_OF_RANGE or precision loss', async () => {
    const config = loadConfigFromEnv({ KRISTA_NETWORK: 'regtest', ELECTRUM_DB_PATH: ':memory:' });
    const db = new ElectrumDb(':memory:');
    const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
    const mempool = new MempoolTracker();
    const indexer = new ChainIndexer({ db, rpc, mempool });
    const protocol = new ElectrumProtocolHandler({ config, db, rpc, mempool, indexer });
    const client: ClientSessionState = {
      id: 'whale-client',
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: () => {}
    };

    try {
      const p2pkh = buildP2pkhScript(hash160(utf8ToBytes('whale')));
      const sh = scriptToScripthash(p2pkh);
      const maxSupplySats = 21_000_000_000_000_000n;
      const whaleTx = fakeTxid(5001);

      db.commitBlock(makeDummyBlock(0, fakeTxid(5000), '00'.repeat(32), [fakeTxid(5099)]));
      db.commitBlock({
        height: 1,
        hash: fakeTxid(5002),
        prevHash: fakeTxid(5000),
        merkleroot: whaleTx,
        time: 1700000030,
        version: 1,
        isPos: false,
        headerHex: '01'.repeat(80),
        txids: [whaleTx],
        txs: [
          {
            txid: whaleTx,
            txPos: 0,
            isCoinbase: false,
            isCoinstake: false,
            fee: 0n,
            inputs: [],
            outputs: [
              {
                vout: 0,
                value: maxSupplySats,
                scripthash: sh,
                ownerScripthash: null,
                scriptHex: bytesToHex(p2pkh),
                scriptType: 'pubkeyhash',
                lockHeight: null
              }
            ],
            historyScripthashes: [sh]
          }
        ]
      });

      assert.equal(db.getConfirmedBalance(sh), maxSupplySats);

      const balRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'blockchain.scripthash.get_balance', params: [sh] })
      )) as { result: { confirmed: string | number; unconfirmed: string | number } };
      assert.equal(balRes.result.confirmed, '21000000000000000');
      assert.equal(balRes.result.unconfirmed, 0);

      const utxoRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'blockchain.scripthash.listunspent', params: [sh] })
      )) as { result: Array<{ value: string | number }> };
      assert.equal(utxoRes.result.length, 1);
      assert.equal(utxoRes.result[0]!.value, '21000000000000000');
    } finally {
      db.close();
    }
  });

  it('H-01 & H-02: enforces rate limiting, absent-tx short-circuit, broadcast limits, per-IP caps, and WS Origin policy', async () => {
    const config = loadConfigFromEnv({
      KRISTA_NETWORK: 'regtest',
      ELECTRUM_DB_PATH: ':memory:',
      ELECTRUM_RATE_LIMIT_COST_PER_MIN: '75',
      ELECTRUM_MAX_BROADCAST_HEX_CHARS: '100'
    });
    const db = new ElectrumDb(':memory:');
    const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
    let rpcCallCount = 0;
    rpc.call = async () => {
      rpcCallCount++;
      return 'unexpected';
    };
    const mempool = new MempoolTracker();
    const indexer = new ChainIndexer({ db, rpc, mempool });
    const protocol = new ElectrumProtocolHandler({ config, db, rpc, mempool, indexer });
    const client: ClientSessionState = {
      id: 'rate-client',
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: () => {}
    };

    try {
      // Absent txid rejected locally without hitting daemon RPC
      const missingTxRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'blockchain.transaction.get',
          params: [fakeTxid(6000), false]
        })
      )) as { error: { code: number } };
      assert.equal(missingTxRes.error.code, -32602);
      assert.equal(rpcCallCount, 0);

      // Oversized broadcast rejected locally without hitting daemon RPC
      const oversizedBroadcast = (await protocol.handleRawPayload(
        client,
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'blockchain.transaction.broadcast',
          params: ['aa'.repeat(60)]
        })
      )) as { error: { code: number } };
      assert.equal(oversizedBroadcast.error.code, -32602);
      assert.equal(rpcCallCount, 0);

      // Cost budget (50) exhausted after 20 + 20 -> next cost-20 call yields -32005
      const rateLimitedRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'blockchain.transaction.get',
          params: [fakeTxid(6001), false]
        })
      )) as { error: { code: number; message: string } };
      assert.equal(rateLimitedRes.error.code, -32005);
      assert.match(rateLimitedRes.error.message, /Rate limit/i);
    } finally {
      db.close();
    }

    // Live loopback server checks: per-IP TCP limit, WS Origin check, and public /health
    const serverCfg = loadConfigFromEnv({
      KRISTA_NETWORK: 'regtest',
      ELECTRUM_DB_PATH: ':memory:',
      ELECTRUM_TCP_PORT: '0',
      ELECTRUM_WS_PORT: '0',
      ELECTRUM_MAX_CONNECTIONS_PER_IP: '2'
    });
    const server = new ElectrumServer(serverCfg);
    const addrs = await server.start({ initialSync: false, startPoll: false });
    const openSockets: net.Socket[] = [];

    try {
      const openAndPing = () =>
        new Promise<net.Socket>((resolve, reject) => {
          const s = net.connect(addrs.tcpPort!, '127.0.0.1');
          s.setEncoding('utf8');
          let buf = '';
          s.on('error', reject);
          s.on('connect', () => {
            s.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server.ping', params: [] }) + '\n');
          });
          s.on('data', (chunk: string) => {
            buf += chunk;
            if (buf.includes('\n')) {
              resolve(s);
            }
          });
        });

      openSockets.push(await openAndPing());
      openSockets.push(await openAndPing());

      // 3rd simultaneous TCP connection from 127.0.0.1 must be closed immediately
      await new Promise<void>((resolve, reject) => {
        const third = net.connect(addrs.tcpPort!, '127.0.0.1');
        const timer = setTimeout(() => {
          third.destroy();
          reject(new Error('Expected 3rd connection to be rejected by per-IP limit'));
        }, 2000);
        third.on('close', () => {
          clearTimeout(timer);
          resolve();
        });
        third.on('error', () => {
          clearTimeout(timer);
          resolve();
        });
      });

      // Release the 2 TCP connections so 127.0.0.1 has free slots for WS tests
      for (const s of openSockets) s.destroy();
      openSockets.length = 0;
      await new Promise((r) => setTimeout(r, 30));

      // External browser Origin rejected with HTTP 403 on loopback WS
      const originRejected = await new Promise<number>((resolve, reject) => {
        const evilWs = new WebSocket(`ws://127.0.0.1:${addrs.wsPort}`, {
          headers: { Origin: 'https://evil.example' }
        });
        evilWs.on('unexpected-response', (_req, res) => {
          resolve(res.statusCode ?? 0);
        });
        evilWs.on('open', () => {
          evilWs.close();
          reject(new Error('Expected external Origin WebSocket to be rejected'));
        });
        evilWs.on('error', () => {
          // emitted right after unexpected-response if not consumed
        });
      });
      assert.equal(originRejected, 403);

      // Legitimate client without Origin connects and receives pong
      const okPing = await new Promise<unknown>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${addrs.wsPort}`);
        ws.on('error', reject);
        ws.on('open', () => {
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'server.ping', params: [] }));
        });
        ws.on('message', (data) => {
          const parsed = JSON.parse(data.toString());
          ws.close();
          resolve(parsed);
        });
      });
      assert.deepEqual(okPing, { jsonrpc: '2.0', id: 7, result: null });

      // M-04: Public /health omits internal client/mempool/reorg/daemonHeight fields by default
      const healthRes = await fetch(`http://127.0.0.1:${addrs.wsPort}/health`);
      assert.equal(healthRes.status, 503); // no blocks synced yet
      const healthJson = (await healthRes.json()) as Record<string, unknown>;
      assert.equal(Object.hasOwn(healthJson, 'clients'), false);
      assert.equal(Object.hasOwn(healthJson, 'reorgCount'), false);
      assert.equal(Object.hasOwn(healthJson, 'mempoolTxs'), false);
      assert.equal(Object.hasOwn(healthJson, 'daemonHeight'), false);
    } finally {
      for (const s of openSockets) s.destroy();
      await server.close();
    }
  });

  it('H-04: reverse subscription index skips unsubscribed dirty scripthashes', async () => {
    const config = loadConfigFromEnv({ KRISTA_NETWORK: 'regtest', ELECTRUM_DB_PATH: ':memory:' });
    const db = new ElectrumDb(':memory:');
    const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
    const mempool = new MempoolTracker();
    const indexer = new ChainIndexer({ db, rpc, mempool });
    const protocol = new ElectrumProtocolHandler({ config, db, rpc, mempool, indexer });

    const sent: unknown[] = [];
    const client: ClientSessionState = {
      id: 'sub-client',
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: (payload) => sent.push(payload)
    };
    protocol.registerClient(client);

    try {
      const shSub = scriptToScripthash(buildP2pkhScript(hash160(utf8ToBytes('sub'))));
      const shUnsub1 = scriptToScripthash(buildP2pkhScript(hash160(utf8ToBytes('unsub1'))));
      const shUnsub2 = scriptToScripthash(buildP2pkhScript(hash160(utf8ToBytes('unsub2'))));

      await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'blockchain.scripthash.subscribe', params: [shSub] })
      );

      // Commit a block touching shSub so its status changes
      const txId = fakeTxid(7001);
      db.commitBlock(makeDummyBlock(0, fakeTxid(7000), '00'.repeat(32), [fakeTxid(7099)]));
      db.commitBlock({
        height: 1,
        hash: fakeTxid(7002),
        prevHash: fakeTxid(7000),
        merkleroot: txId,
        time: 1700000030,
        version: 1,
        isPos: false,
        headerHex: '01'.repeat(80),
        txids: [txId],
        txs: [
          {
            txid: txId,
            txPos: 0,
            isCoinbase: false,
            isCoinstake: false,
            fee: 0n,
            inputs: [],
            outputs: [],
            historyScripthashes: [shSub, shUnsub1, shUnsub2]
          }
        ]
      });

      const statusCalls: string[] = [];
      const origGetStatus = protocol.getStatusHash.bind(protocol);
      protocol.getStatusHash = (sh: string) => {
        statusCalls.push(sh);
        return origGetStatus(sh);
      };

      protocol.notifyDirtyScripthashes(new Set([shSub, shUnsub1, shUnsub2]));
      assert.deepEqual(statusCalls, [shSub]);
      assert.equal(sent.length, 1);
    } finally {
      db.close();
    }
  });

  it('H-05: MempoolTracker tolerates -5 batch errors & parent confirmation, and ChainIndexer fires onTipChanged on mempool failure', async () => {
    const db = new ElectrumDb(':memory:');
    try {
      const p2pkhA = buildP2pkhScript(hash160(utf8ToBytes('mp-a')));
      const p2pkhB = buildP2pkhScript(hash160(utf8ToBytes('mp-b')));
      const shA = scriptToScripthash(p2pkhA);
      const shB = scriptToScripthash(p2pkhB);

      const txParent = fakeTxid(8001);
      const txEvicted = fakeTxid(8002);
      const txChild = fakeTxid(8003);

      const tracker = new MempoolTracker({ batchChunkSize: 2 });
      const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });

      // 1) First sync: txEvicted fails with -5 while txParent and txChild succeed
      rpc.call = async () => ({
        [txParent]: { size: 200, fee: 0.0001 },
        [txEvicted]: { size: 200, fee: 0.0001 },
        [txChild]: { size: 200, fee: 0.0001 }
      });
      rpc.batchSettled = async (items) =>
        items.map((it) => {
          const id = it.params?.[0] as string;
          if (id === txEvicted) {
            return {
              ok: false as const,
              error: new KristaRpcError(-5, 'No such mempool tx', 'getrawtransaction', false)
            };
          }
          if (id === txParent) {
            return {
              ok: true as const,
              result: {
                txid: txParent,
                vin: [],
                vout: [{ n: 0, value: 10, scriptPubKey: { hex: bytesToHex(p2pkhA) } }]
              }
            };
          }
          return {
            ok: true as const,
            result: {
              txid: txChild,
              vin: [{ txid: txParent, vout: 0 }],
              vout: [{ n: 0, value: 9.9, scriptPubKey: { hex: bytesToHex(p2pkhB) } }]
            }
          };
        }) as any;

      const dirty1 = await tracker.sync(rpc, db);
      assert.equal(tracker.size(), 2);
      assert.ok(dirty1.has(shA));
      assert.ok(dirty1.has(shB));
      assert.equal(tracker.getMempoolHistory(shB)[0]?.height, -1);

      // 2) Parent confirms in block 0/1 and leaves mempool; child transitions -1 -> 0 so shB must be dirty
      db.commitBlock(makeDummyBlock(0, fakeTxid(8090), '00'.repeat(32), [fakeTxid(8091)]));
      db.commitBlock({
        height: 1,
        hash: fakeTxid(8092),
        prevHash: fakeTxid(8090),
        merkleroot: txParent,
        time: 1700000030,
        version: 1,
        isPos: false,
        headerHex: '01'.repeat(80),
        txids: [txParent],
        txs: [
          {
            txid: txParent,
            txPos: 0,
            isCoinbase: false,
            isCoinstake: false,
            fee: 0n,
            inputs: [],
            outputs: [
              {
                vout: 0,
                value: 1_000_000_000n,
                scripthash: shA,
                ownerScripthash: null,
                scriptHex: bytesToHex(p2pkhA),
                scriptType: 'pubkeyhash',
                lockHeight: null
              }
            ],
            historyScripthashes: [shA]
          }
        ]
      });

      rpc.call = async () => ({ [txChild]: { size: 200, fee: 0.0001 } });
      const dirty2 = await tracker.sync(rpc, db);
      assert.ok(dirty2.has(shB));
      assert.equal(tracker.getMempoolHistory(shB)[0]?.height, 0);

      // 3) ChainIndexer still emits onTipChanged & onError when mempool.sync fails
      const db2 = new ElectrumDb(':memory:');
      try {
        const gHash = fakeTxid(8100);
        const rpcIdx = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
        rpcIdx.call = async (method: string) => {
          if (method === 'getblockcount') return 0;
          if (method === 'getblockhash') return gHash;
          if (method === 'getrawmempool') throw new Error('mempool temporarily busy');
          throw new Error(`Unexpected ${method}`);
        };
        rpcIdx.batch = async (items) => {
          const m = items[0]?.method;
          if (m === 'getblockhash') return [gHash] as any;
          if (m === 'getblock') {
            return [{ hash: gHash, height: 0, version: 1, merkleroot: gHash, time: 1700000000, tx: [fakeTxid(8101)] }] as any;
          }
          if (m === 'getblockheader') return ['00'.repeat(80)] as any;
          throw new Error(`Unexpected batch ${m}`);
        };

        let tipNotified = false;
        let errorNotified = false;
        const idx = new ChainIndexer({
          db: db2,
          rpc: rpcIdx,
          mempool: new MempoolTracker(),
          listeners: {
            onTipChanged: () => {
              tipNotified = true;
            },
            onError: () => {
              errorNotified = true;
            }
          }
        });
        const res = await idx.syncOnce();
        assert.equal(res.blocksSynced, 1);
        assert.equal(tipNotified, true);
        assert.equal(errorNotified, true);
      } finally {
        db2.close();
      }
    } finally {
      db.close();
    }
  });

  it('H-06 & M-05: validates port disable flags, fail-closed TLS, CLI --rpc-pass block, cookie auth, and RPC URL transport rules', () => {
    const disabled = loadConfigFromEnv({
      ELECTRUM_TCP_PORT: 'off',
      ELECTRUM_WS_PORT: 'none'
    });
    assert.equal(disabled.tcpPort, null);
    assert.equal(disabled.wsPort, null);

    // Fail-closed TLS
    assert.throws(() => loadConfigFromEnv({ ELECTRUM_TLS_PORT: '50002' }), /cert|key/i);
    assert.throws(
      () => loadConfigFromEnv({ ELECTRUM_TLS_CERT: '/tmp/cert.pem' }),
      /together/i
    );

    // CLI --rpc-pass disallowed
    assert.throws(() => loadConfigFromEnv({}, ['--rpc-pass', 'secret']), /disallowed/i);
    assert.throws(() => loadConfigFromEnv({}, ['--rpc-pass=secret']), /disallowed/i);

    // Default Core RPC ports per network
    assert.equal(loadConfigFromEnv({ KRISTA_NETWORK: 'mainnet' }).rpcUrl, 'http://127.0.0.1:27979/');
    assert.equal(loadConfigFromEnv({ KRISTA_NETWORK: 'testnet' }).rpcUrl, 'http://127.0.0.1:27919/');
    assert.equal(loadConfigFromEnv({ KRISTA_NETWORK: 'regtest' }).rpcUrl, 'http://127.0.0.1:27929/');

    // Non-loopback http:// RPC disallowed by default
    assert.throws(
      () => loadConfigFromEnv({ KRISTA_RPC_URL: 'http://192.168.1.50:27979/' }),
      /cleartext http/i
    );
    const allowedRemoteHttps = loadConfigFromEnv({
      KRISTA_RPC_URL: 'https://192.168.1.50:27979/'
    });
    assert.equal(allowedRemoteHttps.rpcUrl, 'https://192.168.1.50:27979/');

    // Strict integer validation rejects trailing garbage
    assert.throws(() => loadConfigFromEnv({ ELECTRUM_TCP_PORT: '50001abc' }), /Invalid port/i);
    assert.throws(() => loadConfigFromEnv({ ELECTRUM_POLL_MS: '2000ms' }), /positive integer/i);

    // Cookie file support
    const tmpCookie = path.join(os.tmpdir(), `krista-cookie-${process.pid}.cookie`);
    fs.writeFileSync(tmpCookie, 'cookieuser:cookie:secret\n', 'utf8');
    try {
      const cookieCfg = loadConfigFromEnv({ KRISTA_RPC_COOKIE: tmpCookie });
      assert.equal(cookieCfg.rpcUser, 'cookieuser');
      assert.equal(cookieCfg.rpcPass, 'cookie:secret');
    } finally {
      fs.rmSync(tmpCookie, { force: true });
    }
  });

  it('M-01, M-07, L-01, L-02, L-03: sanitizes errors/ids, locks DB network/genesis, aligns same-block status hash, and skips OP_RETURN output storage', async () => {
    const config = loadConfigFromEnv({ KRISTA_NETWORK: 'regtest', ELECTRUM_DB_PATH: ':memory:' });
    const db = new ElectrumDb(':memory:');
    const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
    const mempool = new MempoolTracker();
    const indexer = new ChainIndexer({ db, rpc, mempool });
    const protocol = new ElectrumProtocolHandler({ config, db, rpc, mempool, indexer });
    const client: ClientSessionState = {
      id: 'misc-client',
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: () => {}
    };

    try {
      // M-07: network & genesis lock + non-tip rollback refusal
      db.assertNetworkAndGenesis('regtest', fakeTxid(9000));
      assert.throws(() => db.assertNetworkAndGenesis('mainnet', fakeTxid(9000)), /network mismatch/i);
      assert.throws(() => db.assertNetworkAndGenesis('regtest', fakeTxid(9001)), /genesis hash mismatch/i);

      db.commitBlock(makeDummyBlock(0, fakeTxid(9000), '00'.repeat(32), [fakeTxid(9010)]));
      db.commitBlock(makeDummyBlock(1, fakeTxid(9002), fakeTxid(9000), [fakeTxid(9011)]));
      db.commitBlock(makeDummyBlock(2, fakeTxid(9003), fakeTxid(9002), [fakeTxid(9012)]));
      assert.throws(() => db.rollbackBlock(1), /non-tip rollback/i);

      // M-01 & L-03: oversized/array id rejected, non-boolean flags rejected, KristaRpcError sanitized
      const badIdRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 'x'.repeat(200), method: 'server.ping', params: [] })
      )) as { error: { code: number } };
      assert.equal(badIdRes.error.code, -32600);

      const badBoolRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'blockchain.transaction.get',
          params: [fakeTxid(9011), 'false']
        })
      )) as { error: { code: number } };
      assert.equal(badBoolRes.error.code, -32602);

      rpc.call = async () => {
        throw new KristaRpcError(-26, 'internal script verify failed secret-detail', 'sendrawtransaction');
      };
      const sanitizedBroadcastErr = (await protocol.handleRawPayload(
        client,
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'blockchain.transaction.broadcast',
          params: ['aa'.repeat(20)]
        })
      )) as { error: { message: string } };
      assert.equal(sanitizedBroadcastErr.error.message, 'Transaction rejected by network');

      // L-01: same-block 2-tx status hash matches get_history order (tx_pos order, not lexicographical txid)
      const shSameBlock = scriptToScripthash(buildP2pkhScript(hash160(utf8ToBytes('same-block'))));
      const txFirstPos = 'ff'.repeat(32);
      const txSecondPos = '11'.repeat(32);
      db.commitBlock({
        height: 3,
        hash: fakeTxid(9004),
        prevHash: fakeTxid(9003),
        merkleroot: computeBlockMerkleRoot([txFirstPos, txSecondPos]),
        time: 1700000090,
        version: 1,
        isPos: false,
        headerHex: '03'.repeat(80),
        txids: [txFirstPos, txSecondPos],
        txs: [
          {
            txid: txFirstPos,
            txPos: 0,
            isCoinbase: false,
            isCoinstake: false,
            fee: 0n,
            inputs: [],
            outputs: [],
            historyScripthashes: [shSameBlock]
          },
          {
            txid: txSecondPos,
            txPos: 1,
            isCoinbase: false,
            isCoinstake: false,
            fee: 0n,
            inputs: [],
            outputs: [],
            historyScripthashes: [shSameBlock]
          }
        ]
      });
      const expectedSameBlockStatus = bytesToHex(
        sha256(utf8ToBytes(`${txFirstPos}:3:${txSecondPos}:3:`))
      );
      assert.equal(protocol.getStatusHash(shSameBlock), expectedSameBlockStatus);

      // L-02: OP_RETURN (nulldata) outputs are skipped from outputs table during block indexing
      const dbOpRet = new ElectrumDb(':memory:');
      try {
        const g0 = fakeTxid(9500);
        const b1 = fakeTxid(9501);
        const opRetTxid = fakeTxid(9502);
        const opRetScript = buildOpReturnScript(utf8ToBytes('hello-krista'));
        const rpcOpRet = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
        rpcOpRet.call = async (method: string, params: unknown[] = []) => {
          if (method === 'getblockcount') return 1;
          if (method === 'getblockhash' && params[0] === 0) return g0;
          if (method === 'getrawmempool') return {};
          throw new Error(`Unexpected ${method}`);
        };
        rpcOpRet.batch = async (items) => {
          const m = items[0]?.method;
          if (m === 'getblockhash') return items.map((it) => (it.params?.[0] === 0 ? g0 : b1)) as any;
          if (m === 'getblock') {
            return items.map((it) =>
              it.params?.[0] === g0
                ? { hash: g0, height: 0, version: 1, merkleroot: g0, time: 1700000000, tx: [fakeTxid(9599)] }
                : { hash: b1, height: 1, version: 1, merkleroot: opRetTxid, time: 1700000030, tx: [opRetTxid], previousblockhash: g0 }
            ) as any;
          }
          if (m === 'getblockheader') return items.map(() => '00'.repeat(80)) as any;
          if (m === 'getrawtransaction') {
            return [
              {
                txid: opRetTxid,
                vin: [{ coinbase: '00' }],
                vout: [{ n: 0, value: 0, scriptPubKey: { hex: bytesToHex(opRetScript) } }]
              }
            ] as any;
          }
          throw new Error(`Unexpected batch ${m}`);
        };
        const idxOpRet = new ChainIndexer({ db: dbOpRet, rpc: rpcOpRet, mempool: new MempoolTracker() });
        await idxOpRet.syncOnce();
        assert.equal(dbOpRet.getOutput(opRetTxid, 0), null);
      } finally {
        dbOpRet.close();
      }
    } finally {
      db.close();
    }
  });

  it('indexes Core V4 BLS-pinned adam_coinlock and adam_powlock outputs with ownerScripthash and lockHeight', async () => {
    const minerPubKey = hexToBytes('02' + '11'.repeat(32));
    const ownerHash = hash160(minerPubKey);
    const ownerSh = scriptToScripthash(buildP2pkhScript(ownerHash));

    const blsPubKey48 = new Uint8Array(48).fill(0xab);
    const blsPoP96 = new Uint8Array(96).fill(0xcd);
    const v4Prefix = concatBytes(
      pushData(blsPubKey48),
      pushData(blsPoP96),
      new Uint8Array([OP.OP_2DROP])
    );

    const v4Coinlock = concatBytes(
      v4Prefix,
      pushData(minerPubKey),
      new Uint8Array([OP.OP_DROP]),
      buildCltvTimelockScript(8500, ownerHash)
    );
    const v4Powlock = concatBytes(
      v4Prefix,
      pushData(new Uint8Array(8).fill(0x01)),
      pushData(new Uint8Array(32).fill(0x22)),
      pushData(minerPubKey),
      new Uint8Array([OP.OP_DROP, OP.OP_DROP, OP.OP_DROP]),
      buildCltvTimelockScript(9500, ownerHash)
    );

    const analyzedCoin = analyzeTxOutput({
      n: 0,
      value: 250,
      scriptPubKey: { hex: bytesToHex(v4Coinlock) }
    });
    assert.equal(analyzedCoin.scriptType, 'adam_coinlock');
    assert.equal(analyzedCoin.lockHeight, 8500);
    assert.equal(analyzedCoin.ownerScripthash, ownerSh);
    assert.notEqual(analyzedCoin.scripthash, ownerSh);

    const analyzedPow = analyzeTxOutput({
      n: 1,
      value: 10,
      scriptPubKey: { hex: bytesToHex(v4Powlock) }
    });
    assert.equal(analyzedPow.scriptType, 'adam_powlock');
    assert.equal(analyzedPow.lockHeight, 9500);
    assert.equal(analyzedPow.ownerScripthash, ownerSh);
    assert.notEqual(analyzedPow.scripthash, ownerSh);

    const db = new ElectrumDb(':memory:');
    try {
      const g0 = fakeTxid(9600);
      const b1 = fakeTxid(9601);
      const regTxid = fakeTxid(9602);
      const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpc.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 1;
        if (method === 'getblockhash' && params[0] === 0) return g0;
        if (method === 'getrawmempool') return {};
        throw new Error(`Unexpected ${method}`);
      };
      rpc.batch = async (items) => {
        const m = items[0]?.method;
        if (m === 'getblockhash') return items.map((it) => (it.params?.[0] === 0 ? g0 : b1)) as any;
        if (m === 'getblock') {
          return items.map((it) =>
            it.params?.[0] === g0
              ? { hash: g0, height: 0, version: 1, merkleroot: g0, time: 1700000000, tx: [fakeTxid(9699)] }
              : {
                  hash: b1,
                  height: 1,
                  version: 1,
                  merkleroot: regTxid,
                  time: 1700000030,
                  tx: [regTxid],
                  previousblockhash: g0
                }
          ) as any;
        }
        if (m === 'getblockheader') return items.map(() => '00'.repeat(80)) as any;
        if (m === 'getrawtransaction') {
          return [
            {
              txid: regTxid,
              vin: [{ coinbase: '00' }],
              vout: [
                { n: 0, value: 250, scriptPubKey: { hex: bytesToHex(v4Coinlock) } },
                { n: 1, value: 10, scriptPubKey: { hex: bytesToHex(v4Powlock) } }
              ]
            }
          ] as any;
        }
        throw new Error(`Unexpected batch ${m}`);
      };

      const indexer = new ChainIndexer({ db, rpc, mempool: new MempoolTracker() });
      const syncRes = await indexer.syncOnce();
      assert.equal(syncRes.blocksSynced, 2);
      assert.equal(syncRes.indexedHeight, 1);
      assert.ok(syncRes.dirtyScripthashes.has(ownerSh));

      const unspentViaOwner = db.listConfirmedUnspent(ownerSh);
      assert.equal(unspentViaOwner.length, 2);
      assert.deepEqual(
        unspentViaOwner.map((u) => ({
          vout: u.vout,
          scriptType: u.script_type,
          lockHeight: u.lock_height,
          ownerScripthash: u.owner_scripthash
        })),
        [
          { vout: 0, scriptType: 'adam_coinlock', lockHeight: 8500, ownerScripthash: ownerSh },
          { vout: 1, scriptType: 'adam_powlock', lockHeight: 9500, ownerScripthash: ownerSh }
        ]
      );
      assert.equal(db.getConfirmedHistory(ownerSh).length, 1);
      assert.equal(db.getConfirmedBalance(ownerSh), 26_000_000_000n);
    } finally {
      db.close();
    }
  });

  it('Core v2.3.1.0: classifies Native SegWit v0, Taproot v1, witness_unknown, pubkey, multisig, and MESCAL outputs and stores them in DB', () => {
    const p2wpkh = concatBytes(new Uint8Array([0x00, 0x14]), new Uint8Array(20).fill(0x11));
    const p2wsh = concatBytes(new Uint8Array([0x00, 0x20]), new Uint8Array(32).fill(0x22));
    const p2tr = concatBytes(new Uint8Array([0x51, 0x20]), new Uint8Array(32).fill(0x33));
    const witUnknown = concatBytes(new Uint8Array([0x52, 0x20]), new Uint8Array(32).fill(0x44));
    const p2pkCompressed = concatBytes(
      new Uint8Array([0x21, 0x02]),
      new Uint8Array(32).fill(0x55),
      new Uint8Array([0xac])
    );
    const p2pkUncompressed = concatBytes(
      new Uint8Array([0x41, 0x04]),
      new Uint8Array(64).fill(0x66),
      new Uint8Array([0xac])
    );

    assert.equal(
      analyzeTxOutput({ n: 0, value: 1, scriptPubKey: { hex: bytesToHex(p2wpkh) } }).scriptType,
      'witness_v0_keyhash'
    );
    assert.equal(
      analyzeTxOutput({ n: 1, value: 2, scriptPubKey: { hex: bytesToHex(p2wsh) } }).scriptType,
      'witness_v0_scripthash'
    );
    assert.equal(
      analyzeTxOutput({ n: 2, value: 3, scriptPubKey: { hex: bytesToHex(p2tr) } }).scriptType,
      'witness_v1_taproot'
    );
    assert.equal(
      analyzeTxOutput({ n: 3, value: 4, scriptPubKey: { hex: bytesToHex(witUnknown) } }).scriptType,
      'witness_unknown'
    );
    assert.equal(
      analyzeTxOutput({ n: 4, value: 5, scriptPubKey: { hex: bytesToHex(p2pkCompressed) } }).scriptType,
      'pubkey'
    );
    assert.equal(
      analyzeTxOutput({ n: 5, value: 6, scriptPubKey: { hex: bytesToHex(p2pkUncompressed) } }).scriptType,
      'pubkey'
    );
    assert.equal(
      analyzeTxOutput({
        n: 6,
        value: 7,
        scriptPubKey: { hex: '5121' + '02'.repeat(33) + '51ae', type: 'multisig' }
      }).scriptType,
      'multisig'
    );
    assert.equal(
      analyzeTxOutput({
        n: 7,
        value: 8,
        scriptPubKey: { hex: '76a914' + '00'.repeat(20) + '63', type: 'mescalcontract' }
      }).scriptType,
      'mescalcontract'
    );

    const db = new ElectrumDb(':memory:');
    try {
      const shWpkh = scriptToScripthash(p2wpkh);
      const txid = fakeTxid(9701);
      db.commitBlock(makeDummyBlock(0, fakeTxid(9700), '00'.repeat(32), [fakeTxid(9799)]));
      db.commitBlock({
        height: 1,
        hash: fakeTxid(9702),
        prevHash: fakeTxid(9700),
        merkleroot: txid,
        time: 1700000030,
        version: 1,
        isPos: false,
        headerHex: '01'.repeat(80),
        txids: [txid],
        txs: [
          {
            txid,
            txPos: 0,
            isCoinbase: false,
            isCoinstake: false,
            fee: 0n,
            inputs: [],
            outputs: [
              {
                vout: 0,
                value: 123_456_789n,
                scripthash: shWpkh,
                ownerScripthash: null,
                scriptHex: bytesToHex(p2wpkh),
                scriptType: 'witness_v0_keyhash',
                lockHeight: null
              }
            ],
            historyScripthashes: [shWpkh]
          }
        ]
      });
      const unspent = db.listConfirmedUnspent(shWpkh);
      assert.equal(unspent.length, 1);
      assert.equal(unspent[0]!.script_type, 'witness_v0_keyhash');
      assert.equal(unspent[0]!.value, 123_456_789n);
    } finally {
      db.close();
    }
  });

  it('Core v2.3.1.0: validates Bech32 (P2WPKH/P2WSH), Bech32m (Taproot/witness_unknown), and Base58Check addresses strictly per network', () => {
    const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
    const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3] as const;
    const polymod = (vals: number[]): number => {
      let chk = 1;
      for (const v of vals) {
        const top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v;
        for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= GEN[i]!;
      }
      return chk >>> 0;
    };
    const hrpExpand = (hrp: string): number[] => {
      const out: number[] = [];
      for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
      out.push(0);
      for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
      return out;
    };
    const toWords = (bytes: Uint8Array): number[] => {
      let acc = 0;
      let bits = 0;
      const out: number[] = [];
      for (const b of bytes) {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5) {
          bits -= 5;
          out.push((acc >> bits) & 31);
        }
      }
      if (bits > 0) out.push((acc << (5 - bits)) & 31);
      return out;
    };
    const encodeWitness = (hrp: string, version: number, prog: Uint8Array, isBech32m: boolean): string => {
      const data = [version, ...toWords(prog)];
      const enc = isBech32m ? 0x2bc830a3 : 1;
      const mod = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ enc;
      const checksum = Array.from({ length: 6 }, (_, i) => (mod >> (5 * (5 - i))) & 31);
      return `${hrp}1${[...data, ...checksum].map((w) => CHARSET[w]!).join('')}`;
    };

    const mainnet = getNetwork('mainnet');
    const testnet = getNetwork('testnet');
    const regtest = getNetwork('regtest');

    const prog20 = hash160(utf8ToBytes('segwit-v0-key'));
    const prog32 = sha256(utf8ToBytes('segwit-v0-script'));

    const mainWpkh = encodeWitness('kt', 0, prog20, false);
    const mainWsh = encodeWitness('kt', 0, prog32, false);
    const mainTap = xOnlyPubkeyToTaprootAddress(prog32, 'mainnet');
    const mainP2pkh = pubkeyHashToAddress(prog20, 'mainnet');
    const mainP2sh = scriptHashToAddress(prog20, 'mainnet');
    const mainWitV2 = encodeWitness('kt', 2, prog32, true);
    const regWpkh = encodeWitness('ktrt', 0, prog20, false);
    const testWpkh = encodeWitness('tk', 0, prog20, false);

    assert.equal(decodeBech32WitnessAddress(mainWpkh, 'kt')?.type, 'witness_v0_keyhash');
    assert.equal(decodeBech32WitnessAddress(mainWsh, 'kt')?.type, 'witness_v0_scripthash');
    assert.equal(decodeBech32WitnessAddress(mainTap, 'kt')?.type, 'witness_v1_taproot');
    assert.equal(decodeBech32WitnessAddress(mainWitV2, 'kt')?.type, 'witness_unknown');

    assert.equal(isValidKristaAddress(mainWpkh, mainnet), true);
    assert.equal(isValidKristaAddress(mainWsh, mainnet), true);
    assert.equal(isValidKristaAddress(mainTap, mainnet), true);
    assert.equal(isValidKristaAddress(mainP2pkh, mainnet), true);
    assert.equal(isValidKristaAddress(mainP2sh, mainnet), true);
    assert.equal(isValidKristaAddress(mainWpkh.toUpperCase(), mainnet), true);
    assert.equal(isValidKristaAddress(regWpkh, regtest), true);
    assert.equal(isValidKristaAddress(testWpkh, testnet), true);

    // Wrong network rejected
    assert.equal(isValidKristaAddress(mainWpkh, regtest), false);
    assert.equal(isValidKristaAddress(regWpkh, mainnet), false);
    assert.equal(isValidKristaAddress(mainP2pkh, testnet), false);

    // Mixed case, bad checksum, and wrong Bech32/Bech32m encoding version rejected
    const mixedCase = mainWpkh.slice(0, 4).toUpperCase() + mainWpkh.slice(4);
    assert.equal(isValidKristaAddress(mixedCase, mainnet), false);
    const badChecksum = mainWpkh.slice(0, -1) + (mainWpkh.endsWith('q') ? 'p' : 'q');
    assert.equal(isValidKristaAddress(badChecksum, mainnet), false);
    const wrongBech32mForV0 = encodeWitness('kt', 0, prog20, true);
    assert.equal(isValidKristaAddress(wrongBech32mForV0, mainnet), false);
    const wrongBech32ForV1 = encodeWitness('kt', 1, prog32, false);
    assert.equal(isValidKristaAddress(wrongBech32ForV1, mainnet), false);
    const badLenV0 = encodeWitness('kt', 0, new Uint8Array(16).fill(1), false);
    assert.equal(isValidKristaAddress(badLenV0, mainnet), false);
  });

  it('Core v2.3.1.0: chunks batchSettled requests to <= maxBatchSize, uses vsize/weight in MempoolTracker, and serves v2.3.1 RPC extensions', async () => {
    // 1) RPC batch chunking <= maxBatchSize (Core S3 MAX_RPC_BATCH_SIZE=1000)
    const origFetch = globalThis.fetch;
    const seenBatchSizes: number[] = [];
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? 'null'));
      if (Array.isArray(parsed)) {
        seenBatchSizes.push(parsed.length);
        return new Response(
          JSON.stringify(parsed.map((item) => ({ id: item.id, result: item.params?.[0], error: null }))),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      seenBatchSizes.push(1);
      return new Response(
        JSON.stringify({ id: parsed.id, result: parsed.params?.[0], error: null }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }) as typeof fetch;

    try {
      const chunkRpc = new KristaRpcClient({
        url: 'http://127.0.0.1:27929/',
        user: 'u',
        pass: 'p',
        maxBatchSize: 2
      });
      const res = await chunkRpc.batch<number>([
        { method: 'getblockhash', params: [10] },
        { method: 'getblockhash', params: [11] },
        { method: 'getblockhash', params: [12] },
        { method: 'getblockhash', params: [13] },
        { method: 'getblockhash', params: [14] }
      ]);
      assert.deepEqual(res, [10, 11, 12, 13, 14]);
      assert.deepEqual(seenBatchSizes, [2, 2, 1]);
    } finally {
      globalThis.fetch = origFetch;
    }

    // 2) MempoolTracker uses vsize / weight over raw size in getFeeHistogram()
    const db = new ElectrumDb(':memory:');
    try {
      const txVsize = fakeTxid(9801);
      const txWeight = fakeTxid(9802);
      const mp = new MempoolTracker();
      const mpRpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      mpRpc.call = async () => ({
        [txVsize]: { size: 400, vsize: 120, fee: 0.000012 }, // 1200 sat / 120 vb = 10 sat/vb
        [txWeight]: { size: 400, weight: 800, fee: 0.00001 } // ceil(800/4)=200 vb, 1000/200 = 5 sat/vb
      });
      mpRpc.batchSettled = async (items) =>
        items.map((it) => ({
          ok: true as const,
          result: { txid: it.params?.[0], vin: [], vout: [] }
        })) as any;

      await mp.sync(mpRpc, db);
      assert.deepEqual(mp.getFeeHistogram(), [
        [10, 120],
        [5, 200]
      ]);

      // 3) Config validation for ELECTRUM_MAX_RPC_BATCH_SIZE and SegWit defaults
      const defaultCfg = loadConfigFromEnv({ KRISTA_NETWORK: 'regtest', ELECTRUM_DB_PATH: ':memory:' });
      assert.equal(defaultCfg.maxRpcBatchSize, 500);
      assert.equal(defaultCfg.maxLineBytes, 1024 * 1024);
      assert.equal(defaultCfg.maxBroadcastHexChars, 600_000);
      assert.throws(
        () => loadConfigFromEnv({ ELECTRUM_MAX_RPC_BATCH_SIZE: '1001' }),
        /exceeds maximum/i
      );

      // 4) KRISTA v2.3.1.0 protocol extensions & caching
      const protoRpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      const rpcCalls: string[] = [];
      protoRpc.call = async (method: string, params: unknown[] = []) => {
        rpcCalls.push(`${method}:${JSON.stringify(params)}`);
        if (method === 'getrewardledgerinfo') {
          return {
            active: true,
            activationHeight: 1,
            tipHeight: 205,
            tipBlockHash: fakeTxid(9900),
            flushThreshold: 4.2,
            flushFloor: 0.01,
            inactivityFlushBlocks: 2880,
            minInactivityFlush: 0.0001,
            dustPruneBlocks: 259200,
            maxFlushesPerBlock: 16,
            accountCount: 3,
            totalAccrued: 1.5,
            pendingThresholdQueue: 0,
            pendingInactivityQueue: 0
          };
        }
        if (method === 'getaccruedreward') {
          return {
            address: params[0],
            hasEntry: true,
            balance: 1.25,
            flushThreshold: 4.2,
            progressPct: 29.76,
            firstCreditHeight: 201,
            lastCreditHeight: 205,
            blocksSinceLastCredit: 0,
            blocksUntilInactivityFlush: 2880,
            eligibleForNextFlush: false
          };
        }
        if (method === 'getadammininginfo') {
          return {
            blocks: 205,
            next_height: 206,
            model_d_active: true,
            block_reward: 100,
            validator_share_per_seat: 0.279,
            blocks_per_day: 2880,
            adaptive_pow: { active: true },
            tracks: {
              masternode: { seats: 0 },
              coin_lock: { seats: 5 },
              zerocoin_pow: { seats: 5 }
            }
          };
        }
        throw new Error(`Unexpected RPC ${method}`);
      };

      const indexer = new ChainIndexer({ db, rpc: protoRpc, mempool: mp });
      const protocol = new ElectrumProtocolHandler({ config: defaultCfg, db, rpc: protoRpc, mempool: mp, indexer });
      const client: ClientSessionState = {
        id: 'v23-client',
        subscribedHeaders: false,
        lastTipKey: null,
        subscribedScripthashes: new Map(),
        sendJson: () => {}
      };

      const featuresRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server.features', params: [] })
      )) as { result: { krista_protocol: number; krista_core_target: string; segwit: boolean; reward_ledger: boolean } };
      assert.equal(featuresRes.result.krista_protocol, 71009);
      assert.equal(featuresRes.result.krista_core_target, '2.3.1.0');
      assert.equal(featuresRes.result.segwit, true);
      assert.equal(featuresRes.result.reward_ledger, true);

      // Invalid/wrong-network address must fail with -32602 WITHOUT calling kristatechd
      const callsBeforeBad = rpcCalls.length;
      const badAddrRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'krista.address.get_accrued_reward',
          params: [pubkeyHashToAddress(hash160(utf8ToBytes('wrong-net')), 'mainnet')]
        })
      )) as { error: { code: number } };
      assert.equal(badAddrRes.error.code, -32602);
      assert.equal(rpcCalls.length, callsBeforeBad);

      // Valid regtest address populates exact satoshi fields and caches
      const validRegAddr = pubkeyHashToAddress(hash160(utf8ToBytes('reg-accrued')), 'regtest');
      const accrued1 = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'krista.address.get_accrued_reward', params: [validRegAddr] })
      )) as { result: { balanceSatoshis: number; flushThresholdSatoshis: number } };
      assert.equal(accrued1.result.balanceSatoshis, 125_000_000);
      assert.equal(accrued1.result.flushThresholdSatoshis, 420_000_000);
      const callsAfterAccrued1 = rpcCalls.length;
      await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'krista.address.get_accrued_reward', params: [validRegAddr] })
      );
      assert.equal(rpcCalls.length, callsAfterAccrued1); // cache hit

      const ledgerRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'krista.reward_ledger.info', params: [] })
      )) as { result: { active: boolean; totalAccruedSatoshis: number; flushThresholdSatoshis: number } };
      assert.equal(ledgerRes.result.active, true);
      assert.equal(ledgerRes.result.totalAccruedSatoshis, 150_000_000);
      assert.equal(ledgerRes.result.flushThresholdSatoshis, 420_000_000);

      const miningRes = (await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'krista.mining.info', params: [] })
      )) as { result: { tracks: { coin_lock: { seats: number }; zerocoin_pow: { seats: number } } } };
      assert.equal(miningRes.result.tracks.coin_lock.seats, 5);
      assert.equal(miningRes.result.tracks.zerocoin_pow.seats, 5);

      // Tip notification invalidates caches
      protocol.notifyTip({
        height: 206,
        hash: fakeTxid(9901),
        headerHex: '00'.repeat(80),
        merkleroot: fakeTxid(9902),
        time: 1700000100
      });
      const callsBeforeRefresh = rpcCalls.length;
      await protocol.handleRawPayload(
        client,
        JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'krista.reward_ledger.info', params: [] })
      );
      assert.equal(rpcCalls.length, callsBeforeRefresh + 1);
    } finally {
      db.close();
    }
  });

  it('pins Mainnet genesis hash and minimum daemon protocolversion 71009', async () => {
    // 1) Rejects mismatched Mainnet genesis hash
    const dbBadGenesis = new ElectrumDb(':memory:');
    try {
      const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpc.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 0;
        if (method === 'getblockhash' && params[0] === 0) return fakeTxid(777);
        throw new Error(`Unexpected RPC ${method}`);
      };
      const indexer = new ChainIndexer({ db: dbBadGenesis, rpc, mempool: new MempoolTracker(), networkId: 'mainnet' });
      await assert.rejects(() => indexer.syncOnce(), /Mainnet genesis hash mismatch/i);
    } finally {
      dbBadGenesis.close();
    }

    // 2) Rejects outdated daemon protocolversion (< 71009)
    const dbOldProto = new ElectrumDb(':memory:');
    try {
      const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpc.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 0;
        if (method === 'getblockhash' && params[0] === 0) return EXPECTED_MAINNET_GENESIS_HASH;
        if (method === 'getnetworkinfo') return { protocolversion: MIN_MAINNET_PROTOCOL_VERSION - 1 };
        throw new Error(`Unexpected RPC ${method}`);
      };
      const indexer = new ChainIndexer({ db: dbOldProto, rpc, mempool: new MempoolTracker(), networkId: 'mainnet' });
      await assert.rejects(() => indexer.syncOnce(), /Unsupported daemon protocolversion/i);
    } finally {
      dbOldProto.close();
    }

    // 3) Accepts expected Mainnet genesis + protocolversion >= 71009 and indexes genesis block
    const dbOk = new ElectrumDb(':memory:');
    try {
      const genTx = '353f48a54a3bc01a9a9136366a1c83c06daaef2ab5382bd4861417fac6e08d0e';
      const rpc = new KristaRpcClient({ url: 'http://127.0.0.1:1/', user: 'u', pass: 'p' });
      rpc.call = async (method: string, params: unknown[] = []) => {
        if (method === 'getblockcount') return 0;
        if (method === 'getblockhash' && params[0] === 0) return EXPECTED_MAINNET_GENESIS_HASH;
        if (method === 'getnetworkinfo') return { protocolversion: MIN_MAINNET_PROTOCOL_VERSION };
        if (method === 'getrawmempool') return [];
        throw new Error(`Unexpected RPC ${method}`);
      };
      rpc.batch = async (items) => {
        const m = items[0]?.method;
        if (m === 'getblockhash') return [EXPECTED_MAINNET_GENESIS_HASH] as any;
        if (m === 'getblock') {
          return [
            {
              hash: EXPECTED_MAINNET_GENESIS_HASH,
              height: 0,
              version: 1,
              merkleroot: genTx,
              time: 1795950515,
              tx: [genTx]
            }
          ] as any;
        }
        if (m === 'getblockheader') return ['00'.repeat(80)] as any;
        throw new Error(`Unexpected batch ${m}`);
      };
      const indexer = new ChainIndexer({ db: dbOk, rpc, mempool: new MempoolTracker(), networkId: 'mainnet' });
      const res = await indexer.syncOnce();
      assert.equal(res.indexedHeight, 0);
      assert.equal(dbOk.getBlockByHeight(0)?.hash, EXPECTED_MAINNET_GENESIS_HASH);
    } finally {
      dbOk.close();
    }
  });

  it('rejects untrusted WebSocket origins when ELECTRUM_TRUST_PROXY=true and no allowlist is set', async () => {
    const config = loadConfigFromEnv({
      KRISTA_NETWORK: 'regtest',
      ELECTRUM_DB_PATH: ':memory:',
      ELECTRUM_TCP_PORT: '0',
      ELECTRUM_WS_HOST: '127.0.0.1',
      ELECTRUM_WS_PORT: '0',
      ELECTRUM_TRUST_PROXY: 'true',
      ELECTRUM_POLL_MS: '60000'
    });
    const server = new ElectrumServer(config);
    const addrs = await server.start({ initialSync: false, startPoll: false });
    try {
      const evilStatus = await new Promise<number>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${addrs.wsPort}`, {
          headers: { Origin: 'https://evil.example' }
        });
        ws.on('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
        ws.on('open', () => {
          ws.close();
          reject(new Error('Expected external Origin WebSocket to be rejected under trustProxy=true'));
        });
        ws.on('error', () => {});
      });
      assert.equal(evilStatus, 403);

      const spoofedPrefixStatus = await new Promise<number>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${addrs.wsPort}`, {
          headers: { Origin: 'https://kristalteknoloji.com.attacker.example' }
        });
        ws.on('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
        ws.on('open', () => {
          ws.close();
          reject(new Error('Expected spoofed suffix Origin to be rejected'));
        });
        ws.on('error', () => {});
      });
      assert.equal(spoofedPrefixStatus, 403);

      const okPong = await new Promise<unknown>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${addrs.wsPort}`, {
          headers: { Origin: 'https://wallet.kristalteknoloji.com' }
        });
        ws.on('error', reject);
        ws.on('open', () => {
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'server.ping', params: [] }));
        });
        ws.on('message', (data) => {
          const parsed = JSON.parse(data.toString());
          ws.close();
          resolve(parsed);
        });
      });
      assert.deepEqual(okPong, { jsonrpc: '2.0', id: 1, result: null });
    } finally {
      await server.close();
    }
  });
});
