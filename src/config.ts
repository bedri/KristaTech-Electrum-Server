import fs from 'node:fs';
import { getNetwork, type NetworkId, type NetworkParams } from '@kristatech/sdk';

export interface ElectrumConfig {
  readonly network: NetworkParams;
  readonly rpcUrl: string;
  readonly rpcUser: string;
  readonly rpcPass: string;
  readonly rpcTimeoutMs: number;
  readonly maxRpcConcurrency: number;
  readonly maxRpcBatchSize: number;
  readonly dbPath: string;
  readonly tcpHost: string;
  readonly tcpPort: number | null;
  readonly wsHost: string;
  readonly wsPort: number | null;
  readonly tlsHost: string;
  readonly tlsPort: number | null;
  readonly tlsCertPath?: string;
  readonly tlsKeyPath?: string;
  readonly pollIntervalMs: number;
  readonly syncBatchSize: number;
  readonly maxReorgDepth: number;
  readonly maxMempoolTxs: number;
  readonly banner: string;
  readonly donationAddress: string;
  readonly maxConnections: number;
  readonly maxConnectionsPerIp: number;
  readonly maxSubsPerClient: number;
  readonly maxPendingRequestsPerClient: number;
  readonly maxLineBytes: number;
  readonly maxWriteBufferBytes: number;
  readonly idleTimeoutMs: number;
  readonly wsHeartbeatMs: number;
  readonly rateLimitCostPerMinute: number;
  readonly trustProxy: boolean;
  readonly allowedOrigins?: readonly string[];
  readonly exposeDetailedStatus: boolean;
  readonly maxBroadcastHexChars: number;
  readonly maxHistoryLimit: number;
}

const DISABLED_PORT_VALUES = new Set(['off', 'none', 'disabled', 'false', '-1']);

function parseOptionalPort(raw: string | undefined, fallback: number | null): number | null {
  if (raw === undefined || raw.trim() === '') return fallback;
  const clean = raw.trim().toLowerCase();
  if (DISABLED_PORT_VALUES.has(clean)) {
    return null;
  }
  if (!/^\d+$/.test(clean)) {
    throw new Error(`Invalid port value: ${raw}`);
  }
  const n = Number.parseInt(clean, 10);
  if (!Number.isSafeInteger(n) || n < 0 || n > 65535) {
    throw new Error(`Invalid port value: ${raw}`);
  }
  return n === 0 ? 0 : n;
}

function parsePositiveInt(raw: string | undefined, fallback: number, max?: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const clean = raw.trim();
  if (!/^\d+$/.test(clean)) {
    throw new Error(`Expected positive integer, got: ${raw}`);
  }
  const n = Number.parseInt(clean, 10);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new Error(`Expected positive integer, got: ${raw}`);
  }
  if (max !== undefined && n > max) {
    throw new Error(`Value ${n} exceeds maximum allowed (${max})`);
  }
  return n;
}

function parseBooleanFlag(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return fallback;
  const clean = raw.trim().toLowerCase();
  if (clean === 'true' || clean === '1' || clean === 'yes' || clean === 'on') return true;
  if (clean === 'false' || clean === '0' || clean === 'no' || clean === 'off') return false;
  throw new Error(`Expected boolean value, got: ${raw}`);
}

function parseAllowedOrigins(raw: string | undefined): string[] | undefined {
  if (raw === undefined || raw.trim() === '') return undefined;
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return items.length > 0 ? items : undefined;
}

function isLoopbackHostname(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase();
  return clean === '127.0.0.1' || clean === 'localhost' || clean === '::1' || clean === '[::1]';
}

function normalizeNetworkId(raw: string | undefined): NetworkId {
  const clean = (raw ?? 'mainnet').trim().toLowerCase();
  if (clean === 'mainnet' || clean === 'testnet' || clean === 'regtest') {
    return clean;
  }
  throw new Error(`Unsupported KRISTA_NETWORK: ${raw}`);
}

export function loadConfigFromEnv(
  env: Record<string, string | undefined> = process.env,
  argv: string[] = []
): ElectrumConfig {
  const cliMap = new Map<string, string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--rpc-pass' || arg?.startsWith('--rpc-pass=')) {
      throw new Error(
        'Passing --rpc-pass on the command line is disallowed; use KRISTA_RPC_PASS or KRISTA_RPC_COOKIE instead'
      );
    }
    if (arg && arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx !== -1) {
        cliMap.set(arg.slice(2, eqIdx), arg.slice(eqIdx + 1));
      } else if (i + 1 < argv.length && argv[i + 1] && !argv[i + 1]!.startsWith('--')) {
        cliMap.set(arg.slice(2), argv[++i]!);
      }
    }
  }

  const pick = (cliKey: string, envKey: string): string | undefined =>
    cliMap.get(cliKey) ?? env[envKey];

  const networkId = normalizeNetworkId(pick('network', 'KRISTA_NETWORK'));
  const network = getNetwork(networkId);
  const defaultRpcPort = networkId === 'mainnet' ? 27979 : networkId === 'testnet' ? 27919 : 27929;

  const rpcUrl = (pick('rpc-url', 'KRISTA_RPC_URL') ?? `http://127.0.0.1:${defaultRpcPort}/`).trim();
  let parsedRpcUrl: URL;
  try {
    parsedRpcUrl = new URL(rpcUrl);
  } catch {
    throw new Error(`Invalid KRISTA_RPC_URL: ${rpcUrl}`);
  }
  if (parsedRpcUrl.protocol !== 'http:' && parsedRpcUrl.protocol !== 'https:') {
    throw new Error(`Unsupported KRISTA_RPC_URL protocol: ${parsedRpcUrl.protocol}`);
  }
  const allowInsecureRpc = parseBooleanFlag(
    pick('allow-insecure-rpc', 'KRISTA_ALLOW_INSECURE_RPC'),
    false
  );
  if (
    parsedRpcUrl.protocol === 'http:' &&
    !isLoopbackHostname(parsedRpcUrl.hostname) &&
    !allowInsecureRpc
  ) {
    throw new Error(
      `Refusing cleartext http:// Basic Auth to non-loopback RPC host '${parsedRpcUrl.hostname}'; use https:// or set KRISTA_ALLOW_INSECURE_RPC=true`
    );
  }

  let rpcUser = pick('rpc-user', 'KRISTA_RPC_USER') ?? 'kristatech';
  let rpcPass = env.KRISTA_RPC_PASS ?? '';
  const rpcCookiePath = pick('rpc-cookie', 'KRISTA_RPC_COOKIE')?.trim();
  if (!rpcPass && rpcCookiePath) {
    const cookieContent = fs.readFileSync(rpcCookiePath, 'utf8').trim();
    const colonIdx = cookieContent.indexOf(':');
    if (colonIdx <= 0) {
      throw new Error(`Invalid KRISTA_RPC_COOKIE format in ${rpcCookiePath}`);
    }
    rpcUser = cookieContent.slice(0, colonIdx);
    rpcPass = cookieContent.slice(colonIdx + 1);
  }

  const tlsCertPath = pick('tls-cert', 'ELECTRUM_TLS_CERT')?.trim() || undefined;
  const tlsKeyPath = pick('tls-key', 'ELECTRUM_TLS_KEY')?.trim() || undefined;
  if ((tlsCertPath && !tlsKeyPath) || (!tlsCertPath && tlsKeyPath)) {
    throw new Error('Both ELECTRUM_TLS_CERT and ELECTRUM_TLS_KEY must be provided together');
  }

  const tlsPortRaw = pick('tls-port', 'ELECTRUM_TLS_PORT');
  const tlsPort =
    tlsPortRaw !== undefined && tlsPortRaw.trim() !== ''
      ? parseOptionalPort(tlsPortRaw, null)
      : tlsCertPath && tlsKeyPath
        ? 50002
        : null;

  if (tlsPort !== null && (!tlsCertPath || !tlsKeyPath)) {
    throw new Error(
      'ELECTRUM_TLS_PORT is enabled but ELECTRUM_TLS_CERT / ELECTRUM_TLS_KEY are missing'
    );
  }

  const tcpHost = pick('tcp-host', 'ELECTRUM_TCP_HOST') ?? '127.0.0.1';
  const tlsHost = pick('tls-host', 'ELECTRUM_TLS_HOST') ?? tcpHost;

  return {
    network,
    rpcUrl,
    rpcUser,
    rpcPass,
    rpcTimeoutMs: parsePositiveInt(pick('rpc-timeout', 'KRISTA_RPC_TIMEOUT_MS'), 30_000),
    maxRpcConcurrency: parsePositiveInt(
      pick('max-rpc-concurrency', 'ELECTRUM_MAX_RPC_CONCURRENCY'),
      16
    ),
    maxRpcBatchSize: parsePositiveInt(
      pick('max-rpc-batch-size', 'ELECTRUM_MAX_RPC_BATCH_SIZE'),
      500,
      1000
    ),
    dbPath: pick('db', 'ELECTRUM_DB_PATH') ?? `./data/electrum-${networkId}.sqlite`,
    tcpHost,
    tcpPort: parseOptionalPort(pick('tcp-port', 'ELECTRUM_TCP_PORT'), 50001),
    wsHost: pick('ws-host', 'ELECTRUM_WS_HOST') ?? '127.0.0.1',
    wsPort: parseOptionalPort(pick('ws-port', 'ELECTRUM_WS_PORT'), 50003),
    tlsHost,
    tlsPort,
    tlsCertPath,
    tlsKeyPath,
    pollIntervalMs: parsePositiveInt(pick('poll-ms', 'ELECTRUM_POLL_MS'), 2000),
    syncBatchSize: parsePositiveInt(pick('batch-size', 'ELECTRUM_SYNC_BATCH_SIZE'), 25),
    maxReorgDepth: parsePositiveInt(pick('max-reorg-depth', 'ELECTRUM_MAX_REORG_DEPTH'), 100),
    maxMempoolTxs: parsePositiveInt(pick('max-mempool-txs', 'ELECTRUM_MAX_MEMPOOL_TXS'), 10_000),
    banner:
      pick('banner', 'ELECTRUM_BANNER') ??
      `Welcome to KristaTech (${network.name}) Electrum SPV Server!`,
    donationAddress: pick('donation-address', 'ELECTRUM_DONATION_ADDRESS') ?? network.developerFundAddress,
    maxConnections: parsePositiveInt(pick('max-connections', 'ELECTRUM_MAX_CONNECTIONS'), 1024),
    maxConnectionsPerIp: parsePositiveInt(
      pick('max-connections-per-ip', 'ELECTRUM_MAX_CONNECTIONS_PER_IP'),
      20
    ),
    maxSubsPerClient: parsePositiveInt(pick('max-subs', 'ELECTRUM_MAX_SUBS_PER_CLIENT'), 500),
    maxPendingRequestsPerClient: parsePositiveInt(
      pick('max-pending', 'ELECTRUM_MAX_PENDING_PER_CLIENT'),
      32
    ),
    maxLineBytes: parsePositiveInt(
      pick('max-line-bytes', 'ELECTRUM_MAX_LINE_BYTES'),
      1024 * 1024,
      2 * 1024 * 1024
    ),
    maxWriteBufferBytes: parsePositiveInt(
      pick('max-write-buffer-bytes', 'ELECTRUM_MAX_WRITE_BUFFER_BYTES'),
      4 * 1024 * 1024
    ),
    idleTimeoutMs: parsePositiveInt(pick('idle-timeout-ms', 'ELECTRUM_IDLE_TIMEOUT_MS'), 600_000),
    wsHeartbeatMs: parsePositiveInt(pick('ws-heartbeat-ms', 'ELECTRUM_WS_HEARTBEAT_MS'), 30_000),
    rateLimitCostPerMinute: parsePositiveInt(
      pick('rate-limit-cost', 'ELECTRUM_RATE_LIMIT_COST_PER_MIN'),
      1000
    ),
    trustProxy: parseBooleanFlag(pick('trust-proxy', 'ELECTRUM_TRUST_PROXY'), false),
    allowedOrigins: parseAllowedOrigins(pick('allowed-origins', 'ELECTRUM_ALLOWED_ORIGINS')),
    exposeDetailedStatus: parseBooleanFlag(
      pick('expose-detailed-status', 'ELECTRUM_EXPOSE_DETAILED_STATUS'),
      false
    ),
    maxBroadcastHexChars: parsePositiveInt(
      pick('max-broadcast-hex-chars', 'ELECTRUM_MAX_BROADCAST_HEX_CHARS'),
      600_000
    ),
    maxHistoryLimit: parsePositiveInt(
      pick('max-history-limit', 'ELECTRUM_MAX_HISTORY_LIMIT'),
      50_000
    )
  };
}
