import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildCltvTimelockScript,
  buildP2pkhScript,
  computeBlockMerkleRoot,
  hash160,
  hexToBytes,
  scriptToScripthash,
  sha256,
  utf8ToBytes,
  verifyMerkleProof,
  bytesToHex
} from '@kristatech/sdk';
import {
  ChainIndexer,
  ElectrumDb,
  ElectrumProtocolHandler,
  KristaRpcClient,
  MempoolTracker,
  buildMerkleBranch,
  computeElectrumStatusHash,
  loadConfigFromEnv,
  type ClientSessionState
} from '../dist/index.js';

function fakeTxid(seed: number): string {
  return bytesToHex(sha256(utf8ToBytes(`tx-${seed}`)));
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
});
