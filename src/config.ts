import { getNetwork, type NetworkId, type NetworkParams } from '@kristatech/sdk';

export interface ElectrumConfig {
  readonly network: NetworkParams;
  readonly rpcUrl: string;
  readonly rpcUser: string;
  readonly rpcPass: string;
  readonly rpcTimeoutMs: number;
  readonly dbPath: string;
  readonly tcpHost: string;
  readonly tcpPort: number | null;
  readonly wsHost: string;
  readonly wsPort: number | null;
  readonly tlsPort: number | null;
  readonly tlsCertPath?: string;
  readonly tlsKeyPath?: string;
  readonly pollIntervalMs: number;
  readonly syncBatchSize: number;
  readonly banner: string;
  readonly donationAddress: string;
  readonly maxConnections: number;
  readonly maxSubsPerClient: number;
}

function parseOptionalPort(raw: string | undefined, fallback: number | null): number | null {
  if (raw === undefined || raw.trim() === '') return fallback;
  const n = Number.parseInt(raw.trim(), 10);
  if (Number.isNaN(n) || n < 0 || n > 65535) {
    throw new Error(`Invalid port value: ${raw}`);
  }
  return n === 0 ? 0 : n;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const n = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`Expected positive integer, got: ${raw}`);
  }
  return n;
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
  const defaultRpcPort = networkId === 'mainnet' ? 27998 : networkId === 'testnet' ? 27988 : 27938;

  const tlsCertPath = pick('tls-cert', 'ELECTRUM_TLS_CERT');
  const tlsKeyPath = pick('tls-key', 'ELECTRUM_TLS_KEY');
  const tlsPortRaw = pick('tls-port', 'ELECTRUM_TLS_PORT');
  const tlsPort =
    tlsCertPath && tlsKeyPath
      ? parseOptionalPort(tlsPortRaw, 50002)
      : tlsPortRaw !== undefined
        ? parseOptionalPort(tlsPortRaw, null)
        : null;

  return {
    network,
    rpcUrl: (pick('rpc-url', 'KRISTA_RPC_URL') ?? `http://127.0.0.1:${defaultRpcPort}/`).trim(),
    rpcUser: pick('rpc-user', 'KRISTA_RPC_USER') ?? 'kristatech',
    rpcPass: pick('rpc-pass', 'KRISTA_RPC_PASS') ?? '',
    rpcTimeoutMs: parsePositiveInt(pick('rpc-timeout', 'KRISTA_RPC_TIMEOUT_MS'), 30_000),
    dbPath: pick('db', 'ELECTRUM_DB_PATH') ?? `./data/electrum-${networkId}.sqlite`,
    tcpHost: pick('tcp-host', 'ELECTRUM_TCP_HOST') ?? '127.0.0.1',
    tcpPort: parseOptionalPort(pick('tcp-port', 'ELECTRUM_TCP_PORT'), 50001),
    wsHost: pick('ws-host', 'ELECTRUM_WS_HOST') ?? '127.0.0.1',
    wsPort: parseOptionalPort(pick('ws-port', 'ELECTRUM_WS_PORT'), 50003),
    tlsPort,
    tlsCertPath,
    tlsKeyPath,
    pollIntervalMs: parsePositiveInt(pick('poll-ms', 'ELECTRUM_POLL_MS'), 2000),
    syncBatchSize: parsePositiveInt(pick('batch-size', 'ELECTRUM_SYNC_BATCH_SIZE'), 25),
    banner:
      pick('banner', 'ELECTRUM_BANNER') ??
      `Welcome to KristaTech (${network.name}) Electrum SPV Server!`,
    donationAddress: pick('donation-address', 'ELECTRUM_DONATION_ADDRESS') ?? network.developerFundAddress,
    maxConnections: parsePositiveInt(pick('max-connections', 'ELECTRUM_MAX_CONNECTIONS'), 1024),
    maxSubsPerClient: parsePositiveInt(pick('max-subs', 'ELECTRUM_MAX_SUBS_PER_CLIENT'), 500)
  };
}
