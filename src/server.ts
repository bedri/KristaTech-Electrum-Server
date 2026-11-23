import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { WebSocket, WebSocketServer } from 'ws';
import type { ElectrumConfig } from './config.js';
import { ElectrumDb } from './db.js';
import { ChainIndexer } from './indexer.js';
import { MempoolTracker } from './mempool.js';
import { type ClientSessionState, ElectrumProtocolHandler } from './protocol.js';
import { KristaRpcClient } from './rpc.js';

const MAX_LINE_BYTES = 4 * 1024 * 1024;

export interface ServerAddresses {
  tcpPort: number | null;
  wsPort: number | null;
  tlsPort: number | null;
}

export class ElectrumServer {
  readonly config: ElectrumConfig;
  readonly db: ElectrumDb;
  readonly rpc: KristaRpcClient;
  readonly mempool: MempoolTracker;
  readonly indexer: ChainIndexer;
  readonly protocol: ElectrumProtocolHandler;

  private tcpServer: net.Server | null = null;
  private tlsServer: tls.Server | null = null;
  private httpServer: http.Server | null = null;
  private wss: WebSocketServer | null = null;
  private nextClientId = 1;
  private activeSockets = new Set<net.Socket | WebSocket>();

  constructor(config: ElectrumConfig) {
    this.config = config;
    this.db = new ElectrumDb(config.dbPath);
    this.rpc = new KristaRpcClient({
      url: config.rpcUrl,
      user: config.rpcUser,
      pass: config.rpcPass,
      timeoutMs: config.rpcTimeoutMs
    });
    this.mempool = new MempoolTracker();
    this.indexer = new ChainIndexer({
      db: this.db,
      rpc: this.rpc,
      mempool: this.mempool,
      batchSize: config.syncBatchSize,
      pollIntervalMs: config.pollIntervalMs
    });
    this.protocol = new ElectrumProtocolHandler({
      config: this.config,
      db: this.db,
      rpc: this.rpc,
      mempool: this.mempool,
      indexer: this.indexer
    });

    this.indexer.setListeners({
      onTipChanged: (tip) => this.protocol.notifyTip(tip),
      onScripthashesDirty: (dirty) => this.protocol.notifyDirtyScripthashes(dirty)
    });
  }

  private createSession(sendFn: (payload: unknown) => void): ClientSessionState {
    return {
      id: `client-${this.nextClientId++}`,
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: sendFn
    };
  }

  private createLineQueue(session: ClientSessionState): (line: string) => void {
    let tail = Promise.resolve();
    return (line: string) => {
      tail = tail
        .then(async () => {
          const resp = await this.protocol.handleRawPayload(session, line);
          if (resp !== undefined) {
            session.sendJson(resp);
          }
        })
        .catch(() => {
          // ignore send/parse failures after disconnect
        });
    };
  }

  private attachLineSocket(socket: net.Socket): void {
    if (this.activeSockets.size >= this.config.maxConnections) {
      socket.destroy();
      return;
    }

    socket.setEncoding('utf8');
    socket.setNoDelay(true);
    this.activeSockets.add(socket);

    const session = this.createSession((payload) => {
      if (!socket.destroyed && socket.writable) {
        socket.write(`${JSON.stringify(payload)}\n`);
      }
    });
    this.protocol.registerClient(session);
    const enqueueLine = this.createLineQueue(session);

    let buffer = '';
    socket.on('data', (chunk: string) => {
      buffer += chunk;
      if (buffer.length > MAX_LINE_BYTES) {
        session.sendJson({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Request payload too large' }
        });
        socket.destroy();
        return;
      }

      let nlIdx: number;
      while ((nlIdx = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, nlIdx).trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!line) continue;
        enqueueLine(line);
      }
    });

    const cleanup = () => {
      this.activeSockets.delete(socket);
      this.protocol.unregisterClient(session);
    };
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  }

  private attachWebSocket(ws: WebSocket): void {
    if (this.activeSockets.size >= this.config.maxConnections) {
      ws.close(1013, 'Server busy');
      return;
    }

    this.activeSockets.add(ws);
    const session = this.createSession((payload) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(`${JSON.stringify(payload)}\n`);
      }
    });
    this.protocol.registerClient(session);
    const enqueueLine = this.createLineQueue(session);

    ws.on('message', (data) => {
      const text = typeof data === 'string' ? data : data.toString('utf8');
      if (text.length > MAX_LINE_BYTES) {
        ws.close(1009, 'Payload too large');
        return;
      }
      const lines = text.split('\n').map((s) => s.trim()).filter(Boolean);
      for (const line of lines) {
        enqueueLine(line);
      }
    });

    const cleanup = () => {
      this.activeSockets.delete(ws);
      this.protocol.unregisterClient(session);
    };
    ws.on('close', cleanup);
    ws.on('error', cleanup);
  }

  async start(options: { initialSync?: boolean; startPoll?: boolean } = {}): Promise<ServerAddresses> {
    if (options.initialSync !== false) {
      await this.indexer.syncOnce();
    }

    if (this.config.tcpPort !== null) {
      this.tcpServer = net.createServer((socket) => this.attachLineSocket(socket));
      await new Promise<void>((resolve, reject) => {
        this.tcpServer!.once('error', reject);
        this.tcpServer!.listen(this.config.tcpPort!, this.config.tcpHost, () => {
          this.tcpServer!.removeListener('error', reject);
          resolve();
        });
      });
    }

    if (
      this.config.tlsPort !== null &&
      this.config.tlsCertPath &&
      this.config.tlsKeyPath
    ) {
      const cert = fs.readFileSync(this.config.tlsCertPath);
      const key = fs.readFileSync(this.config.tlsKeyPath);
      this.tlsServer = tls.createServer({ cert, key }, (socket) => this.attachLineSocket(socket));
      await new Promise<void>((resolve, reject) => {
        this.tlsServer!.once('error', reject);
        this.tlsServer!.listen(this.config.tlsPort!, this.config.tcpHost, () => {
          this.tlsServer!.removeListener('error', reject);
          resolve();
        });
      });
    }

    if (this.config.wsPort !== null) {
      this.httpServer = http.createServer((req, res) => {
        if (req.url === '/health' && (req.method === 'GET' || req.method === 'HEAD')) {
          const status = this.protocol.getHealthStatus();
          res.writeHead(status.ok ? 200 : 503, {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store'
          });
          if (req.method === 'HEAD') {
            res.end();
          } else {
            res.end(JSON.stringify(status));
          }
          return;
        }
        res.writeHead(426, { 'Content-Type': 'text/plain' });
        res.end('KristaTech Electrum WebSocket Endpoint (connect via ws:// / wss:// or GET /health)');
      });

      this.wss = new WebSocketServer({
        server: this.httpServer,
        maxPayload: MAX_LINE_BYTES,
        perMessageDeflate: { threshold: 1024 }
      });
      this.wss.on('connection', (ws) => this.attachWebSocket(ws));

      await new Promise<void>((resolve, reject) => {
        this.httpServer!.once('error', reject);
        this.httpServer!.listen(this.config.wsPort!, this.config.wsHost, () => {
          this.httpServer!.removeListener('error', reject);
          resolve();
        });
      });
    }

    if (options.startPoll !== false) {
      this.indexer.start();
    }

    return this.getAddresses();
  }

  getAddresses(): ServerAddresses {
    const pickPort = (srv: net.Server | tls.Server | http.Server | null): number | null => {
      if (!srv) return null;
      const addr = srv.address();
      return addr && typeof addr !== 'string' ? addr.port : null;
    };
    return {
      tcpPort: pickPort(this.tcpServer),
      wsPort: pickPort(this.httpServer),
      tlsPort: pickPort(this.tlsServer)
    };
  }

  async syncOnce() {
    return this.indexer.syncOnce();
  }

  async close(): Promise<void> {
    this.indexer.stop();

    for (const sock of this.activeSockets) {
      if (sock instanceof WebSocket) {
        sock.terminate();
      } else {
        sock.destroy();
      }
    }
    this.activeSockets.clear();

    const closePromises: Promise<void>[] = [];
    if (this.wss) {
      closePromises.push(new Promise((res) => this.wss!.close(() => res())));
    }
    if (this.httpServer) {
      closePromises.push(new Promise((res) => this.httpServer!.close(() => res())));
    }
    if (this.tcpServer) {
      closePromises.push(new Promise((res) => this.tcpServer!.close(() => res())));
    }
    if (this.tlsServer) {
      closePromises.push(new Promise((res) => this.tlsServer!.close(() => res())));
    }
    await Promise.all(closePromises);
    this.db.close();
  }
}
