#!/usr/bin/env node
import { loadConfigFromEnv } from './config.js';
import { ElectrumServer } from './server.js';

async function main(): Promise<void> {
  const config = loadConfigFromEnv(process.env, process.argv.slice(2));
  const server = new ElectrumServer(config);

  server.indexer.setListeners({
    onTipChanged: (tip) => {
      server.protocol.notifyTip(tip);
      console.log(`[Electrum] New tip height=${tip.height} hash=${tip.hash}`);
    },
    onScripthashesDirty: (dirty) => {
      server.protocol.notifyDirtyScripthashes(dirty);
    },
    onError: (err) => {
      console.error(`[Electrum] Sync error: ${err.message}`);
    }
  });

  const addrs = await server.start();
  console.log(
    `[Electrum] Running (${config.network.id}) TCP=${addrs.tcpPort ?? 'off'} WS=${addrs.wsPort ?? 'off'} TLS=${addrs.tlsPort ?? 'off'} DB=${config.dbPath}`
  );

  const shutdown = async (signal: string) => {
    console.log(`[Electrum] Received ${signal}, shutting down...`);
    await server.close();
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error('[Electrum] Fatal startup error:', err);
  process.exit(1);
});
