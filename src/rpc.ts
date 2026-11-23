export class KristaRpcError extends Error {
  readonly code: number;
  readonly method: string;

  constructor(code: number, message: string, method: string) {
    super(`KRISTA RPC [${method}] (${code}): ${message}`);
    this.name = 'KristaRpcError';
    this.code = code;
    this.method = method;
  }
}

export interface RpcBatchItem {
  method: string;
  params?: unknown[];
}

export class KristaRpcClient {
  private readonly url: string;
  private readonly authHeader: string;
  private readonly timeoutMs: number;
  private nextId = 1;

  constructor(options: { url: string; user: string; pass: string; timeoutMs?: number }) {
    this.url = options.url;
    this.authHeader =
      'Basic ' + Buffer.from(`${options.user}:${options.pass}`, 'utf8').toString('base64');
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  async call<T = any>(method: string, params: unknown[] = []): Promise<T> {
    const id = this.nextId++;
    const res = await fetch(this.url, {
      method: 'POST',
      headers: {
        Authorization: this.authHeader,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ jsonrpc: '1.0', id, method, params }),
      signal: AbortSignal.timeout(this.timeoutMs)
    });

    const body = (await res.json().catch(() => null)) as {
      result?: T;
      error?: { code: number; message: string } | null;
    } | null;

    if (!body) {
      throw new KristaRpcError(-32603, `HTTP ${res.status} empty RPC response`, method);
    }
    if (body.error) {
      throw new KristaRpcError(body.error.code, body.error.message, method);
    }
    if (!res.ok) {
      throw new KristaRpcError(-32603, `HTTP ${res.status}`, method);
    }
    return body.result as T;
  }

  async batch<T = any>(items: ReadonlyArray<RpcBatchItem>): Promise<T[]> {
    if (items.length === 0) return [];
    if (items.length === 1) {
      const single = items[0]!;
      return [await this.call<T>(single.method, single.params ?? [])];
    }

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
      signal: AbortSignal.timeout(this.timeoutMs)
    });

    const body = (await res.json().catch(() => null)) as Array<{
      id: number;
      result?: T;
      error?: { code: number; message: string } | null;
    }> | null;

    if (!Array.isArray(body)) {
      throw new KristaRpcError(-32603, `HTTP ${res.status} invalid batch RPC response`, 'batch');
    }

    const byId = new Map<number, (typeof body)[number]>();
    for (const entry of body) {
      byId.set(entry.id, entry);
    }

    return items.map((item, idx) => {
      const id = baseId + idx;
      const entry = byId.get(id);
      if (!entry) {
        throw new KristaRpcError(-32603, 'Missing batch RPC item response', item.method);
      }
      if (entry.error) {
        throw new KristaRpcError(entry.error.code, entry.error.message, item.method);
      }
      return entry.result as T;
    });
  }
}
