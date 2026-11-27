import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  ElectrumWsTransport,
  HDWallet,
  buildAndSignTransaction,
  buildCltvTimelockScript,
  kristaToSatoshis,
  verifyMerkleProof,
  type Utxo
} from '@kristatech/sdk';
import { ElectrumServer, loadConfigFromEnv } from '../dist/index.js';

const KRISTATECHD_BIN =
  process.env.KRISTATECHD_BIN ?? '/home/bedri/Coin-Projects/KristaTech-KRISTA/src/kristatechd';
const RPC_USER = 'electrumtest';
const RPC_PASS = 'electrumpass';
const TEST_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

function allocatePort(host = '127.0.0.1'): Promise<{ port: number; server: net.Server }> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, host, () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('Failed to bind ephemeral TCP port'));
        return;
      }
      resolve({ port: addr.port, server });
    });
  });
}

async function allocateTwoFreePorts(): Promise<[number, number]> {
  const a = await allocatePort();
  const b = await allocatePort();
  await Promise.all([
    new Promise<void>((res) => a.server.close(() => res())),
    new Promise<void>((res) => b.server.close(() => res()))
  ]);
  return [a.port, b.port];
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForCondition<T>(
  check: () => T | undefined | null | false,
  timeoutMs: number,
  label: string
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = check();
    if (val !== undefined && val !== null && val !== false) {
      return val;
    }
    await sleep(50);
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

async function rpcCall<T = unknown>(
  rpcPort: number,
  method: string,
  params: unknown[] = []
): Promise<T> {
  const auth = Buffer.from(`${RPC_USER}:${RPC_PASS}`, 'utf8').toString('base64');
  const res = await fetch(`http://127.0.0.1:${rpcPort}/`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${auth}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({ jsonrpc: '1.0', id: method, method, params })
  });
  const body = (await res.json()) as {
    result?: T;
    error?: { code: number; message: string } | null;
  };
  if (body.error) {
    throw new Error(`RPC ${method} (${body.error.code}): ${body.error.message}`);
  }
  return body.result as T;
}

async function sendTcpLines(
  host: string,
  port: number,
  lines: string[]
): Promise<unknown[]> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, host);
    socket.setEncoding('utf8');
    const results: unknown[] = [];
    let buf = '';
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('TCP Electrum client timed out'));
    }, 10_000);

    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });

    socket.on('data', (chunk: string) => {
      buf += chunk;
      let idx: number;
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        results.push(JSON.parse(line));
        if (results.length >= lines.length) {
          clearTimeout(timer);
          socket.end();
          resolve(results);
          return;
        }
      }
    });

    socket.on('connect', () => {
      for (const l of lines) {
        socket.write(`${l}\n`);
      }
    });
  });
}

describe('KRISTA Electrum Server Live Regtest Integration (@kristatech/sdk <-> ElectrumServer <-> kristatechd)', () => {
  let tmpDir = '';
  let rpcPort = 0;
  let daemon: ChildProcess | null = null;
  let electrum: ElectrumServer | null = null;
  let tcpPort = 0;
  let wsPort = 0;
  let stderrLog = '';

  const rpc = <T = unknown>(method: string, params: unknown[] = []): Promise<T> =>
    rpcCall<T>(rpcPort, method, params);

  const cleanupSync = () => {
    if (daemon && daemon.exitCode === null) {
      try {
        daemon.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };

  before(async () => {
    assert.ok(fs.existsSync(KRISTATECHD_BIN), `Missing kristatechd at ${KRISTATECHD_BIN}`);
    const [p2pPort, allocRpcPort] = await allocateTwoFreePorts();
    rpcPort = allocRpcPort;
    tmpDir = fs.mkdtempSync(path.join('/tmp', 'krista-electrum-test-'));
    const dataDir = path.join(tmpDir, 'node');
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(path.join(dataDir, 'kristatech.conf'), '', 'utf8');

    process.on('exit', cleanupSync);

    daemon = spawn(
      KRISTATECHD_BIN,
      [
        '-regtest',
        `-datadir=${dataDir}`,
        '-server=1',
        '-listen=0',
        '-txindex=1',
        `-port=${p2pPort}`,
        `-rpcport=${rpcPort}`,
        '-rpcbind=127.0.0.1',
        '-rpcallowip=127.0.0.1',
        `-rpcuser=${RPC_USER}`,
        `-rpcpassword=${RPC_PASS}`,
        '-fallbackfee=0.0001',
        '-printtoconsole=0'
      ],
      { stdio: ['ignore', 'ignore', 'pipe'] }
    );

    daemon.stderr?.on('data', (c: Buffer) => {
      stderrLog += c.toString('utf8');
    });

    const deadline = Date.now() + 30_000;
    let ready = false;
    while (Date.now() < deadline) {
      if (daemon.exitCode !== null) {
        throw new Error(`kristatechd exited early (${daemon.exitCode}): ${stderrLog.slice(0, 400)}`);
      }
      try {
        const info = await rpc<{ chain: string }>('getblockchaininfo');
        if (info.chain === 'regtest') {
          ready = true;
          break;
        }
      } catch {
        // booting
      }
      await sleep(200);
    }
    assert.ok(ready, 'Timed out waiting for kristatechd RPC');

    // Mine 110 classic PoW blocks (< UPGRADE_ADAM=200 on regtest, maturity=10)
    await rpc('generate', [110]);

    const config = loadConfigFromEnv({
      KRISTA_NETWORK: 'regtest',
      KRISTA_RPC_URL: `http://127.0.0.1:${rpcPort}/`,
      KRISTA_RPC_USER: RPC_USER,
      KRISTA_RPC_PASS: RPC_PASS,
      ELECTRUM_DB_PATH: path.join(tmpDir, 'electrum.sqlite'),
      ELECTRUM_TCP_PORT: '0',
      ELECTRUM_WS_PORT: '0',
      ELECTRUM_POLL_MS: '250'
    });
    electrum = new ElectrumServer(config);
    const addrs = await electrum.start({ initialSync: true, startPoll: true });
    tcpPort = addrs.tcpPort!;
    wsPort = addrs.wsPort!;
    assert.ok(tcpPort > 0 && wsPort > 0);
  });

  after(async () => {
    process.removeListener('exit', cleanupSync);
    if (electrum) {
      await electrum.close();
      electrum = null;
    }
    if (daemon && daemon.exitCode === null) {
      try {
        await rpc('stop');
      } catch {
        // ignore
      }
      const stopDeadline = Date.now() + 10_000;
      while (daemon.exitCode === null && Date.now() < stopDeadline) {
        await sleep(100);
      }
      if (daemon.exitCode === null) {
        daemon.kill('SIGKILL');
      }
    }
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('serves /health, tips, fee estimation, live WS push alerts, P2PKH spend & SPV Merkle proofs', async () => {
    const healthRes = await fetch(`http://127.0.0.1:${wsPort}/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as {
      ok: boolean;
      network: string;
      indexedHeight: number;
      synced: boolean;
    };
    assert.equal(health.ok, true);
    assert.equal(health.network, 'regtest');
    assert.equal(health.synced, true);
    assert.ok(health.indexedHeight >= 110);

    const transport = new ElectrumWsTransport({
      url: `ws://127.0.0.1:${wsPort}`,
      network: 'regtest'
    });

    try {
      const tip = await transport.getTip();
      assert.equal(tip.height, health.indexedHeight);
      assert.equal(tip.hash.length, 64);

      const feeEst = await transport.estimateFee();
      assert.ok(feeEst.minRelaySatPerKb >= 10_000n);

      const status = await transport.call<{ network: string; synced: boolean }>('krista.server.status');
      assert.equal(status.network, 'regtest');
      assert.equal(status.synced, true);

      const wallet = HDWallet.fromMnemonic(TEST_MNEMONIC, 'regtest');
      const alice = wallet.deriveP2pkh(0);
      const bob = wallet.deriveP2pkh(1);

      const headerEvents: number[] = [];
      const statusEvents: Array<string | null> = [];
      const unsubHeaders = await transport.subscribeHeaders((t) => headerEvents.push(t.height));
      const unsubAlice = await transport.subscribeAddress(alice.address, (s) => statusEvents.push(s));

      assert.equal(statusEvents[0], null);

      // Fund Alice -> verify live mempool push
      const fundTxid = await rpc<string>('sendtoaddress', [alice.address, 50]);
      await electrum!.syncOnce();
      await waitForCondition(
        () => statusEvents.length >= 2 && statusEvents[statusEvents.length - 1] !== null,
        5000,
        'mempool scripthash notification for alice'
      );

      const aliceMpBal = await transport.getBalance(alice.address);
      assert.equal(aliceMpBal.confirmedSatoshis, 0n);
      assert.equal(aliceMpBal.unconfirmedSatoshis, kristaToSatoshis('50'));

      // Confirm Alice's funding tx -> verify block header + confirmed status push
      await rpc('generate', [1]);
      await electrum!.syncOnce();
      await waitForCondition(
        () => headerEvents.some((h) => h >= tip.height + 1),
        5000,
        'new block header notification'
      );
      await waitForCondition(
        () => statusEvents.length >= 3,
        5000,
        'confirmed scripthash notification for alice'
      );

      unsubHeaders();
      unsubAlice();

      const aliceUtxos = await transport.listUnspent(alice.address);
      assert.equal(aliceUtxos.length, 1);
      assert.equal(aliceUtxos[0]!.txid, fundTxid);
      assert.equal(aliceUtxos[0]!.satoshis, kristaToSatoshis('50'));

      // Build & sign TX with SDK and broadcast through ElectrumWsTransport
      const currentTip = await transport.getTip();
      const signed = buildAndSignTransaction({
        network: 'regtest',
        utxos: aliceUtxos.map((u) => ({ ...u, privateKey: alice.privateKey })),
        destinations: [{ address: bob.address, satoshis: kristaToSatoshis('20') }],
        changeAddress: alice.address,
        currentHeight: currentTip.height
      });

      const broadcastTxid = await transport.broadcastTransaction(signed.hex);
      assert.equal(broadcastTxid, signed.txid);

      // Mempool should reflect outgoing from Alice and incoming to Bob immediately
      const bobMpBal = await transport.getBalance(bob.address);
      assert.equal(bobMpBal.unconfirmedSatoshis, kristaToSatoshis('20'));
      const aliceAfterSendMp = await transport.listUnspent(alice.address);
      // Old 50 KRISTA UTXO hidden because spent in mempool; change UTXO visible at height=null
      assert.equal(aliceAfterSendMp.length, 1);
      assert.equal(aliceAfterSendMp[0]!.txid, signed.txid);

      await rpc('generate', [1]);
      await electrum!.syncOnce();

      const bobConfirmed = await transport.getBalance(bob.address);
      assert.equal(bobConfirmed.confirmedSatoshis, kristaToSatoshis('20'));
      assert.equal(bobConfirmed.unconfirmedSatoshis, 0n);

      // Verify SPV Merkle proof via ElectrumWsTransport + @kristatech/sdk
      const proof = await transport.getMerkleProof(signed.txid);
      const headerInfo = await transport.call<{ merkleroot: string }>('krista.block.header_info', [
        proof.blockHeight
      ]);
      assert.equal(verifyMerkleProof(proof, headerInfo.merkleroot), true);
    } finally {
      await transport.close();
    }
  });

  it('discovers & protects PoL TX_CLTV_TIMELOCK UTXOs under owner P2PKH address and unlocks after maturity', async () => {
    const transport = new ElectrumWsTransport({
      url: `ws://127.0.0.1:${wsPort}`,
      network: 'regtest'
    });

    try {
      const wallet = HDWallet.fromMnemonic(TEST_MNEMONIC, 'regtest');
      const funder = wallet.deriveP2pkh(2);
      const polOwner = wallet.deriveP2pkh(3);
      const finalDest = wallet.deriveP2pkh(4);

      await rpc('sendtoaddress', [funder.address, 40]);
      await rpc('generate', [1]);
      await electrum!.syncOnce();

      const funderUtxos = await transport.listUnspent(funder.address);
      const tip = await transport.getTip();
      const lockHeight = tip.height + 5;
      const cltvScript = buildCltvTimelockScript(lockHeight, polOwner.pubkeyHash);

      const lockTx = buildAndSignTransaction({
        network: 'regtest',
        utxos: funderUtxos.map((u) => ({ ...u, privateKey: funder.privateKey })),
        destinations: [{ scriptPubKey: cltvScript, satoshis: kristaToSatoshis('25') }],
        changeAddress: funder.address,
        currentHeight: tip.height
      });

      const lockTxid = await transport.broadcastTransaction(lockTx.hex);
      await rpc('generate', [1]);
      await electrum!.syncOnce();

      // Standard P2PKH address query must discover the CLTV UTXO via dual-scripthash indexing!
      const ownerUtxos: Utxo[] = await transport.listUnspent(polOwner.address);
      const cltvUtxo = ownerUtxos.find((u) => u.txid === lockTxid);
      assert.ok(cltvUtxo, 'Electrum server failed to surface CLTV output under owner P2PKH address');
      assert.equal(cltvUtxo.scriptType, 'cltv_timelock');
      assert.equal(cltvUtxo.lockHeight, lockHeight);

      const lockedBal = await transport.getBalance(polOwner.address);
      assert.equal(lockedBal.lockedSatoshis, kristaToSatoshis('25'));
      assert.equal(lockedBal.spendableSatoshis, 0n);

      // Advance past lockHeight
      const blocksToUnlock = lockHeight - (await transport.getTip()).height + 1;
      await rpc('generate', [blocksToUnlock]);
      await electrum!.syncOnce();

      const unlockedBal = await transport.getBalance(polOwner.address);
      assert.equal(unlockedBal.lockedSatoshis, 0n);
      assert.equal(unlockedBal.spendableSatoshis, kristaToSatoshis('25'));

      const spendTip = await transport.getTip();
      const spendCltv = buildAndSignTransaction({
        network: 'regtest',
        utxos: (await transport.listUnspent(polOwner.address)).map((u) => ({
          ...u,
          privateKey: polOwner.privateKey
        })),
        destinations: [{ address: finalDest.address, satoshis: kristaToSatoshis('10') }],
        changeAddress: finalDest.address,
        currentHeight: spendTip.height
      });

      await transport.broadcastTransaction(spendCltv.hex);
      await rpc('generate', [1]);
      await electrum!.syncOnce();

      const destBal = await transport.getBalance(finalDest.address);
      assert.ok(destBal.confirmedSatoshis > kristaToSatoshis('24'));
    } finally {
      await transport.close();
    }
  });

  it('supports Taproot ktrt1p... spends, raw TCP JSON-RPC + batching, and atomic chain reorgs', async () => {
    const transport = new ElectrumWsTransport({
      url: `ws://127.0.0.1:${wsPort}`,
      network: 'regtest'
    });

    try {
      // 1) Taproot round-trip via ElectrumWsTransport
      const wallet = HDWallet.fromMnemonic(TEST_MNEMONIC, 'regtest');
      const tapSrc = wallet.deriveTaproot(0);
      const tapDest = wallet.deriveTaproot(1);

      await rpc('sendtoaddress', [tapSrc.address, 30]);
      await rpc('generate', [1]);
      await electrum!.syncOnce();

      const tapUtxos = await transport.listUnspent(tapSrc.address);
      assert.equal(tapUtxos.length, 1);
      assert.equal(tapUtxos[0]!.scriptType, 'witness_v1_taproot');

      const curTip = await transport.getTip();
      const tapTx = buildAndSignTransaction({
        network: 'regtest',
        utxos: tapUtxos.map((u) => ({
          ...u,
          privateKey: tapSrc.privateKey,
          isTweakedKey: false
        })),
        destinations: [{ address: tapDest.address, satoshis: kristaToSatoshis('12.5') }],
        changeAddress: tapSrc.address,
        currentHeight: curTip.height
      });
      await transport.broadcastTransaction(tapTx.hex);
      await rpc('generate', [1]);
      await electrum!.syncOnce();

      const tapDestBal = await transport.getBalance(tapDest.address);
      assert.equal(tapDestBal.confirmedSatoshis, kristaToSatoshis('12.5'));

      // 2) Raw TCP Electrum 1.4 client + JSON-RPC batching
      const tcpResponses = (await sendTcpLines('127.0.0.1', tcpPort, [
        JSON.stringify([
          { jsonrpc: '2.0', id: 1, method: 'server.version', params: ['raw-tcp', '1.4'] },
          { jsonrpc: '2.0', id: 2, method: 'server.features', params: [] },
          { jsonrpc: '2.0', id: 3, method: 'blockchain.headers.subscribe', params: [] }
        ]),
        JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'blockchain.block.header', params: [1] }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 5,
          method: 'blockchain.transaction.id_from_pos',
          params: [1, 0, true]
        })
      ])) as [
        Array<{ id: number; result: unknown }>,
        { id: number; result: string },
        { id: number; result: { tx_hash: string; merkle: string[] } }
      ];

      assert.equal(tcpResponses[0].length, 3);
      assert.deepEqual(tcpResponses[0][0]!.result, ['kristatech-electrum-server 0.1.0', '1.4']);
      assert.equal(typeof tcpResponses[1].result, 'string');
      assert.ok(tcpResponses[1].result.length >= 160);
      assert.equal(tcpResponses[2].result.tx_hash.length, 64);

      // 3) Live chain reorg via invalidateblock -> rollbackBlock + new competing chain
      await electrum!.syncOnce();
      const oldTip = electrum!.db.getTip()!;
      assert.ok(oldTip.height >= 115);

      await rpc('invalidateblock', [oldTip.hash]);
      await rpc('generate', [2]);

      const reorgSync = await electrum!.syncOnce();
      assert.ok(reorgSync.reorgRolledBack >= 1);
      assert.ok(electrum!.db.getReorgCount() >= 1);

      const newDaemonBest = await rpc<string>('getbestblockhash');
      const syncedTip = electrum!.db.getTip()!;
      assert.equal(syncedTip.hash, newDaemonBest);
      assert.equal(syncedTip.height, oldTip.height + 1);
    } finally {
      await transport.close();
    }
  });
});
