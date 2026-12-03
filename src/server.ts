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

const MAX_LINES_PER_WS_FRAME = 16;

export interface ServerAddresses {
  tcpPort: number | null;
  wsPort: number | null;
  tlsPort: number | null;
}

interface WsClientMeta {
  isAlive: boolean;
  lastActivityMs: number;
  session: ClientSessionState;
}

function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase();
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1' || clean === '[::1]';
}

function normalizeIp(raw: string | undefined): string {
  if (!raw) return 'unknown';
  const clean = raw.trim();
  return clean.startsWith('::ffff:') ? clean.slice(7) : clean;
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
  private wsHeartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private nextClientId = 1;
  private activeSockets = new Set<net.Socket | WebSocket>();
  private connectionsByIp = new Map<string, number>();
  private wsMeta = new Map<WebSocket, WsClientMeta>();

  constructor(config: ElectrumConfig) {
    this.config = config;
    this.db = new ElectrumDb(config.dbPath);
    this.rpc = new KristaRpcClient({
      url: config.rpcUrl,
      user: config.rpcUser,
      pass: config.rpcPass,
      timeoutMs: config.rpcTimeoutMs,
      maxConcurrency: config.maxRpcConcurrency,
      maxBatchSize: config.maxRpcBatchSize
    });
    this.mempool = new MempoolTracker({ maxMempoolTxs: config.maxMempoolTxs });
    this.indexer = new ChainIndexer({
      db: this.db,
      rpc: this.rpc,
      mempool: this.mempool,
      batchSize: config.syncBatchSize,
      pollIntervalMs: config.pollIntervalMs,
      networkId: config.network.id,
      maxReorgDepth: config.maxReorgDepth
    });
    this.protocol = new ElectrumProtocolHandler({
      config: this.config,
      db: this.db,
      rpc: this.rpc,
      mempool: this.mempool,
      indexer: this.indexer,
      onError: (err) => {
        console.error(`[Electrum] RPC/Protocol error: ${err.message}`);
      }
    });

    this.indexer.setListeners({
      onTipChanged: (tip) => this.protocol.notifyTip(tip),
      onScripthashesDirty: (dirty) => this.protocol.notifyDirtyScripthashes(dirty)
    });
  }

  private getClientIp(
    remoteAddress: string | undefined,
    headers?: http.IncomingHttpHeaders
  ): string {
    if (this.config.trustProxy && headers) {
      const xRealIp = typeof headers['x-real-ip'] === 'string' ? headers['x-real-ip'].trim() : '';
      if (xRealIp && net.isIP(xRealIp) !== 0) {
        return normalizeIp(xRealIp);
      }
      const xff =
        typeof headers['x-forwarded-for'] === 'string'
          ? headers['x-forwarded-for'].split(',')[0]?.trim() ?? ''
          : '';
      if (xff && net.isIP(xff) !== 0) {
        return normalizeIp(xff);
      }
    }
    return normalizeIp(remoteAddress);
  }

  private canAcceptConnection(ip: string): boolean {
    if (this.activeSockets.size >= this.config.maxConnections) {
      return false;
    }
    const perIp = this.connectionsByIp.get(ip) ?? 0;
    return perIp < this.config.maxConnectionsPerIp;
  }

  private trackConnection(sock: net.Socket | WebSocket, ip: string): () => void {
    this.activeSockets.add(sock);
    this.connectionsByIp.set(ip, (this.connectionsByIp.get(ip) ?? 0) + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.activeSockets.delete(sock);
      const count = (this.connectionsByIp.get(ip) ?? 0) - 1;
      if (count <= 0) {
        this.connectionsByIp.delete(ip);
      } else {
        this.connectionsByIp.set(ip, count);
      }
    };
  }

  private isAllowedOrigin(originHeader: string | undefined): boolean {
    if (!originHeader || originHeader.trim() === '') {
      return true;
    }
    const origin = originHeader.trim();
    if (this.config.allowedOrigins && this.config.allowedOrigins.length > 0) {
      if (this.config.allowedOrigins.includes('*')) return true;
      return this.config.allowedOrigins.some(
        (allowed) => allowed.toLowerCase() === origin.toLowerCase()
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      return false;
    }

    if (
      parsed.protocol === 'tauri:' ||
      parsed.protocol === 'capacitor:' ||
      parsed.protocol === 'chrome-extension:' ||
      parsed.protocol === 'moz-extension:'
    ) {
      return true;
    }

    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      if (isLoopbackHost(this.config.wsHost) && !this.config.trustProxy) {
        return isLoopbackHost(parsed.hostname);
      }
      const hostname = parsed.hostname.toLowerCase();
      return (
        parsed.protocol === 'https:' &&
        (hostname === 'kristalteknoloji.com' || hostname.endsWith('.kristalteknoloji.com'))
      );
    }

    return false;
  }

  private createSession(ip: string, sendFn: (payload: unknown) => void): ClientSessionState {
    return {
      id: `client-${this.nextClientId++}`,
      ip,
      closed: false,
      subscribedHeaders: false,
      lastTipKey: null,
      subscribedScripthashes: new Map(),
      sendJson: sendFn
    };
  }

  private createLineQueue(
    session: ClientSessionState,
    onDrainBelowWatermark?: () => void
  ): { enqueue: (line: string) => boolean; pendingCount: () => number } {
    let tail = Promise.resolve();
    let pending = 0;
    const resumeThreshold = Math.max(1, Math.floor(this.config.maxPendingRequestsPerClient / 2));

    const enqueue = (line: string): boolean => {
      if (session.closed || pending >= this.config.maxPendingRequestsPerClient) {
        return false;
      }
      pending++;
      tail = tail
        .then(async () => {
          if (session.closed) return;
          const resp = await this.protocol.handleRawPayload(session, line);
          if (resp !== undefined && !session.closed) {
            session.sendJson(resp);
          }
        })
        .catch(() => {
          // ignore send/parse failures after disconnect
        })
        .finally(() => {
          pending = Math.max(0, pending - 1);
          if (!session.closed && pending <= resumeThreshold) {
            onDrainBelowWatermark?.();
          }
        });
      return true;
    };

    return {
      enqueue,
      pendingCount: () => pending
    };
  }

  private attachLineSocket(socket: net.Socket): void {
    const ip = this.getClientIp(socket.remoteAddress);
    if (!this.canAcceptConnection(ip)) {
      socket.destroy();
      return;
    }

    socket.setEncoding('utf8');
    socket.setNoDelay(true);
    socket.setTimeout(this.config.idleTimeoutMs);
    const releaseSlot = this.trackConnection(socket, ip);

    const session = this.createSession(ip, (payload) => {
      if (session.closed || socket.destroyed || !socket.writable) return;
      if (socket.writableLength > this.config.maxWriteBufferBytes) {
        session.closed = true;
        socket.destroy();
        return;
      }
      socket.write(`${JSON.stringify(payload)}\n`);
      if (socket.writableLength > this.config.maxWriteBufferBytes) {
        session.closed = true;
        socket.destroy();
      }
    });
    this.protocol.registerClient(session);

    const pauseThreshold = Math.max(1, Math.floor(this.config.maxPendingRequestsPerClient / 2));
    const queue = this.createLineQueue(session, () => {
      if (!socket.destroyed && socket.isPaused()) {
        socket.resume();
      }
    });

    let buffer = '';
    socket.on('data', (chunk: string) => {
      if (session.closed) return;
      buffer += chunk;
      if (Buffer.byteLength(buffer, 'utf8') > this.config.maxLineBytes) {
        session.sendJson({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Request payload too large' }
        });
        session.closed = true;
        socket.destroy();
        return;
      }

      let nlIdx: number;
      while ((nlIdx = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, nlIdx).trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!line) continue;
        if (!queue.enqueue(line)) {
          session.sendJson({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32005, message: 'Too many pending requests' }
          });
          session.closed = true;
          socket.destroy();
          return;
        }
        if (queue.pendingCount() >= pauseThreshold && !socket.isPaused()) {
          socket.pause();
        }
      }
    });

    const cleanup = () => {
      session.closed = true;
      releaseSlot();
      this.protocol.unregisterClient(session);
    };
    socket.on('timeout', () => {
      session.closed = true;
      socket.destroy();
    });
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  }

  private attachWebSocket(ws: WebSocket, req: http.IncomingMessage): void {
    const ip = this.getClientIp(req.socket.remoteAddress, req.headers);
    const originHeader =
      typeof req.headers.origin === 'string' ? req.headers.origin : undefined;

    let session!: ClientSessionState;
    let releaseSlot = () => {};

    const cleanup = () => {
      if (session) session.closed = true;
      this.wsMeta.delete(ws);
      releaseSlot();
      if (session) this.protocol.unregisterClient(session);
    };

    ws.on('close', cleanup);
    ws.on('error', cleanup);

    if (!this.isAllowedOrigin(originHeader)) {
      ws.close(1008, 'Forbidden Origin');
      return;
    }

    if (!this.canAcceptConnection(ip)) {
      ws.close(1013, 'Server busy');
      return;
    }

    releaseSlot = this.trackConnection(ws, ip);
    session = this.createSession(ip, (payload) => {
      if (session.closed || ws.readyState !== WebSocket.OPEN) return;
      if (ws.bufferedAmount > this.config.maxWriteBufferBytes) {
        session.closed = true;
        ws.terminate();
        return;
      }
      ws.send(`${JSON.stringify(payload)}\n`);
      if (ws.bufferedAmount > this.config.maxWriteBufferBytes) {
        session.closed = true;
        ws.terminate();
      }
    });

    this.wsMeta.set(ws, {
      isAlive: true,
      lastActivityMs: Date.now(),
      session
    });
    this.protocol.registerClient(session);
    const queue = this.createLineQueue(session);

    ws.on('pong', () => {
      const meta = this.wsMeta.get(ws);
      if (meta) {
        meta.isAlive = true;
        meta.lastActivityMs = Date.now();
      }
    });

    ws.on('message', (data) => {
      if (session.closed) return;
      const meta = this.wsMeta.get(ws);
      if (meta) {
        meta.isAlive = true;
        meta.lastActivityMs = Date.now();
      }

      const rawByteLen =
        typeof data === 'string'
          ? Buffer.byteLength(data, 'utf8')
          : Buffer.isBuffer(data)
            ? data.byteLength
            : Array.isArray(data)
              ? data.reduce((sum, b) => sum + b.byteLength, 0)
              : data.byteLength;
      if (rawByteLen > this.config.maxLineBytes) {
        session.closed = true;
        ws.close(1009, 'Payload too large');
        return;
      }

      const text =
        typeof data === 'string'
          ? data
          : Buffer.isBuffer(data)
            ? data.toString('utf8')
            : Array.isArray(data)
              ? Buffer.concat(data).toString('utf8')
              : Buffer.from(data).toString('utf8');

      if (Buffer.byteLength(text, 'utf8') > this.config.maxLineBytes) {
        session.closed = true;
        ws.close(1009, 'Payload too large');
        return;
      }

      const lines = text.split('\n').map((s) => s.trim()).filter(Boolean);
      if (
        lines.length > MAX_LINES_PER_WS_FRAME ||
        queue.pendingCount() + lines.length > this.config.maxPendingRequestsPerClient
      ) {
        session.closed = true;
        ws.close(1008, 'Too many pending requests');
        return;
      }

      for (const line of lines) {
        if (!queue.enqueue(line)) {
          session.closed = true;
          ws.close(1008, 'Too many pending requests');
          return;
        }
      }
    });
  }

  async start(options: { initialSync?: boolean; startPoll?: boolean } = {}): Promise<ServerAddresses> {
    try {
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
        this.tcpServer.on('error', (err) => {
          console.error('[Electrum] TCP server error:', err.message);
        });
      }

      if (this.config.tlsPort !== null) {
        if (!this.config.tlsCertPath || !this.config.tlsKeyPath) {
          throw new Error('TLS port enabled without certificate or key path');
        }
        const cert = fs.readFileSync(this.config.tlsCertPath);
        const key = fs.readFileSync(this.config.tlsKeyPath);
        this.tlsServer = tls.createServer(
          {
            cert,
            key,
            minVersion: 'TLSv1.2',
            handshakeTimeout: 10_000
          },
          (socket) => this.attachLineSocket(socket)
        );
        this.tlsServer.on('tlsClientError', (_err, tlsSocket) => {
          tlsSocket.destroy();
        });
        await new Promise<void>((resolve, reject) => {
          this.tlsServer!.once('error', reject);
          this.tlsServer!.listen(this.config.tlsPort!, this.config.tlsHost, () => {
            this.tlsServer!.removeListener('error', reject);
            resolve();
          });
        });
        this.tlsServer.on('error', (err) => {
          console.error('[Electrum] TLS server error:', err.message);
        });
      }

      if (this.config.wsPort !== null) {
        this.httpServer = http.createServer((req, res) => {
          const securityHeaders = {
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer'
          };
          if (req.url === '/health' && (req.method === 'GET' || req.method === 'HEAD')) {
            const status = this.protocol.getPublicHealthStatus();
            res.writeHead(status.ok ? 200 : 503, {
              ...securityHeaders,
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
          res.writeHead(426, {
            ...securityHeaders,
            'Content-Type': 'text/plain'
          });
          res.end(
            'KristaTech Electrum WebSocket Endpoint (connect via ws:// / wss:// or GET /health)'
          );
        });
        this.httpServer.headersTimeout = 10_000;
        this.httpServer.requestTimeout = 15_000;
        this.httpServer.keepAliveTimeout = 5_000;
        this.httpServer.maxHeadersCount = 64;

        this.wss = new WebSocketServer({
          server: this.httpServer,
          maxPayload: this.config.maxLineBytes,
          perMessageDeflate: false,
          verifyClient: (info, done) => {
            const origin =
              typeof info.req.headers.origin === 'string'
                ? info.req.headers.origin
                : info.origin;
            if (!this.isAllowedOrigin(origin)) {
              done(false, 403, 'Forbidden Origin');
              return;
            }
            const ip = this.getClientIp(info.req.socket.remoteAddress, info.req.headers);
            if (!this.canAcceptConnection(ip)) {
              done(false, 503, 'Too many connections');
              return;
            }
            done(true);
          }
        });
        this.wss.on('error', (err) => {
          console.error('[Electrum] WebSocketServer error:', err.message);
        });
        this.wss.on('connection', (ws, req) => this.attachWebSocket(ws, req));

        this.wsHeartbeatTimer = setInterval(() => {
          for (const [ws, meta] of this.wsMeta.entries()) {
            if (!meta.isAlive) {
              meta.session.closed = true;
              ws.terminate();
              continue;
            }
            meta.isAlive = false;
            try {
              ws.ping();
            } catch {
              meta.session.closed = true;
              ws.terminate();
            }
          }
        }, this.config.wsHeartbeatMs);
        if (typeof this.wsHeartbeatTimer.unref === 'function') {
          this.wsHeartbeatTimer.unref();
        }

        await new Promise<void>((resolve, reject) => {
          this.httpServer!.once('error', reject);
          this.httpServer!.listen(this.config.wsPort!, this.config.wsHost, () => {
            this.httpServer!.removeListener('error', reject);
            resolve();
          });
        });
        this.httpServer.on('error', (err) => {
          console.error('[Electrum] HTTP server error:', err.message);
        });
      }

      if (options.startPoll !== false) {
        this.indexer.start();
      }

      return this.getAddresses();
    } catch (err) {
      await this.close().catch(() => {});
      throw err;
    }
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

    if (this.wsHeartbeatTimer) {
      clearInterval(this.wsHeartbeatTimer);
      this.wsHeartbeatTimer = null;
    }

    for (const meta of this.wsMeta.values()) {
      meta.session.closed = true;
    }
    this.wsMeta.clear();

    for (const sock of this.activeSockets) {
      if (sock instanceof WebSocket) {
        sock.terminate();
      } else {
        sock.destroy();
      }
    }
    this.activeSockets.clear();
    this.connectionsByIp.clear();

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
    await this.indexer.stopAndDrain();
    this.db.close();
  }
}
