export class KristaRpcError extends Error {
  readonly code: number;
  readonly method: string;
  readonly isTransportError: boolean;

  constructor(code: number, message: string, method: string, isTransportError = false) {
    super(`KRISTA RPC [${method}] (${code}): ${message}`);
    this.name = 'KristaRpcError';
    this.code = code;
    this.method = method;
    this.isTransportError = isTransportError;
  }
}

export interface RpcBatchItem {
  method: string;
  params?: unknown[];
}

export type RpcBatchSettledResult<T = any> =
  | { ok: true; result: T }
  | { ok: false; error: KristaRpcError };

export class KristaRpcClient {
  private readonly url: string;
  private readonly authHeader: string;
  private readonly timeoutMs: number;
  private readonly maxConcurrency: number;
  private readonly maxBatchSize: number;
  private inFlight = 0;
  private readonly waiters: Array<() => void> = [];
  private nextId = 1;

  constructor(options: {
    url: string;
    user: string;
    pass: string;
    timeoutMs?: number;
    maxConcurrency?: number;
    maxBatchSize?: number;
  }) {
    this.url = options.url;
    this.authHeader =
      'Basic ' + Buffer.from(`${options.user}:${options.pass}`, 'utf8').toString('base64');
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxConcurrency = Math.max(1, Math.floor(options.maxConcurrency ?? 16));
    this.maxBatchSize = Math.min(1000, Math.max(1, Math.floor(options.maxBatchSize ?? 500)));
  }

  private async acquire(): Promise<void> {
    if (this.inFlight < this.maxConcurrency) {
      this.inFlight++;
      return;
    }
    await new Promise<void>((resolve) => {
      this.waiters.push(resolve);
    });
  }

  private release(): void {
    const next = this.waiters.shift();
    if (next) {
      next();
    } else {
      this.inFlight--;
    }
  }

  async call<T = any>(method: string, params: unknown[] = []): Promise<T> {
    await this.acquire();
    try {
      const id = this.nextId++;
      const res = await fetch(this.url, {
        method: 'POST',
        headers: {
          Authorization: this.authHeader,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ jsonrpc: '1.0', id, method, params }),
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs)
      });

      const body = (await res.json().catch(() => null)) as {
        result?: T;
        error?: { code: number; message: string } | null;
      } | null;

      if (!body) {
        throw new KristaRpcError(-32603, `HTTP ${res.status} empty RPC response`, method, true);
      }
      if (body.error) {
        throw new KristaRpcError(body.error.code, body.error.message, method, false);
      }
      if (!res.ok) {
        throw new KristaRpcError(-32603, `HTTP ${res.status}`, method, true);
      }
      return body.result as T;
    } finally {
      this.release();
    }
  }

  async batchSettled<T = any>(
    items: ReadonlyArray<RpcBatchItem>
  ): Promise<RpcBatchSettledResult<T>[]> {
    if (items.length === 0) return [];
    if (items.length > this.maxBatchSize) {
      const combined: RpcBatchSettledResult<T>[] = [];
      for (let start = 0; start < items.length; start += this.maxBatchSize) {
        const chunk = items.slice(start, start + this.maxBatchSize);
        const chunkResults = await this.batchSettled<T>(chunk);
        combined.push(...chunkResults);
      }
      return combined;
    }
    if (items.length === 1) {
      const single = items[0]!;
      try {
        const result = await this.call<T>(single.method, single.params ?? []);
        return [{ ok: true, result }];
      } catch (err) {
        if (err instanceof KristaRpcError && !err.isTransportError) {
          return [{ ok: false, error: err }];
        }
        throw err;
      }
    }

    await this.acquire();
    try {
      const baseId = this.nextId;
      this.nextId += items.length;
      const payload = items.map((item, idx) => ({
        jsonrpc: '1.0',
        id: baseId + idx,
        method: item.method,
        params: item.params ?? []
      }));

      const res = await fetch(this.url, {
        method: 'POST',
        headers: {
          Authorization: this.authHeader,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs)
      });

      const body = (await res.json().catch(() => null)) as Array<{
        id: number;
        result?: T;
        error?: { code: number; message: string } | null;
      }> | null;

      if (!Array.isArray(body)) {
        throw new KristaRpcError(
          -32603,
          `HTTP ${res.status} invalid batch RPC response`,
          'batch',
          true
        );
      }

      const byId = new Map<number, (typeof body)[number]>();
      for (const entry of body) {
        byId.set(entry.id, entry);
      }

      return items.map((item, idx) => {
        const id = baseId + idx;
        const entry = byId.get(id);
        if (!entry) {
          return {
            ok: false,
            error: new KristaRpcError(-32603, 'Missing batch RPC item response', item.method, false)
          };
        }
        if (entry.error) {
          return {
            ok: false,
            error: new KristaRpcError(entry.error.code, entry.error.message, item.method, false)
          };
        }
        return { ok: true, result: entry.result as T };
      });
    } finally {
      this.release();
    }
  }

  async batch<T = any>(items: ReadonlyArray<RpcBatchItem>): Promise<T[]> {
    const settled = await this.batchSettled<T>(items);
    return settled.map((item) => {
      if (!item.ok) {
        throw item.error;
      }
      return item.result;
    });
  }
}
