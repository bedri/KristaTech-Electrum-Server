#!/usr/bin/env node
import { loadConfigFromEnv } from './config.js';
import { ElectrumServer } from './server.js';

function formatSafeError(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.replace(/:\/\/[^/\s@]+@/g, '://***@');
}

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
      console.error(`[Electrum] Sync error: ${formatSafeError(err)}`);
    }
  });

  const addrs = await server.start();
  console.log(
    `[Electrum] Running (${config.network.id}) TCP=${addrs.tcpPort ?? 'off'} WS=${addrs.wsPort ?? 'off'} TLS=${addrs.tlsPort ?? 'off'} DB=${config.dbPath}`
  );

  let shuttingDown = false;
  const shutdown = async (signal: string, exitCode = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[Electrum] Received ${signal}, shutting down...`);
    try {
      await server.close();
    } catch (err) {
      console.error(`[Electrum] Shutdown error: ${formatSafeError(err)}`);
    }
    process.exit(exitCode);
  };

  process.on('SIGINT', () => void shutdown('SIGINT', 0));
  process.on('SIGTERM', () => void shutdown('SIGTERM', 0));
  process.on('unhandledRejection', (reason) => {
    console.error(`[Electrum] Unhandled rejection: ${formatSafeError(reason)}`);
  });
  process.on('uncaughtException', (err) => {
    console.error(`[Electrum] Uncaught exception: ${formatSafeError(err)}`);
    void shutdown('uncaughtException', 1);
  });
}

main().catch((err) => {
  console.error(`[Electrum] Fatal startup error: ${formatSafeError(err)}`);
  process.exit(1);
});
