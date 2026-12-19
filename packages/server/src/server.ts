import express, { type Express, type Request, type Response, type NextFunction } from "express";
import cors, { type CorsOptions } from "cors";
import compression from "compression";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createServer as createHttpServer,
  type Server as HttpServer,
  type RequestListener,
  type IncomingMessage,
} from "node:http";
import { WebSocketServer, type WebSocket } from "ws";
import {
  Asset,
  BASE_FEE,
  Keypair,
  Operation,
  StrKey,
  Transaction,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";
import { StellarClient } from "@lumen/core";
import type { Signer } from "@lumen/types";
import type { WalletRegistry } from "@lumen/core";
import type { Redis } from "ioredis";
import { CosignerService } from "./cosigner/service.js";
import { FeeSponsorService } from "./fee-sponsor/service.js";
import { PolicyEngine } from "./policy/engine.js";
import { FailoverStellarClient, type StellarEndpoint } from "./stellar/router.js";
import {
  NetworkRegistry,
  type NetworkConfig,
  type NetworkRegistryOptions,
} from "./stellar/network-registry.js";
import { FraudDetector, type FraudDetectorConfig } from "./security/fraud-detector.js";
import {
  createTokenBucketRateLimiter,
  type BucketConfig,
} from "./middleware/rate-limiter.js";
import { createIdempotencyMiddleware } from "./middleware/idempotency.js";
import { createAntiReplayMiddleware } from "./middleware/anti-replay.js";
import { createRbacMiddleware, parseClaims, ROLE_PERMISSIONS, type RbacConfig } from "./middleware/rbac.js";
import {
  createTenantAuthMiddleware,
  hashApiKey,
  type TenantStore,
} from "./middleware/auth.js";
import {
  createSep10Router,
  createRedisChallengeStore,
  type Sep10Config,
  type Sep10ChallengeStore,
} from "./auth/sep10.js";
import type { SequenceAllocator } from "./fee-sponsor/sequence-allocator.js";
import {
  CosignRequestSchema,
  CosignBatchRequestSchema,
  CosignAuthEntryRequestSchema,
  FeeBumpRequestSchema,
  PolicyRequestSchema,
  WebhookRequestSchema,
  WebhookPatchSchema,
  WalletPatchSchema,
  WalletCloseSchema,
  SponsorReserveExposureQuerySchema,
} from "./validation.js";
import swaggerUi from "swagger-ui-express";
import { openApiSpec } from "./openapi.js";
import { ValidationError, PolicyError, errorHandler, wrapHandler } from "./errors.js";
import { logger, httpLogger } from "./logger.js";
import {
  register,
  cosignRequestsTotal,
  feeBumpRequestsTotal,
  policyEvaluationDurationSeconds,
  resolveRouteLabel,
} from "./metrics.js";

import { SponsorMonitorService } from "./fee-sponsor/monitor.js";
import { SponsorRefillService } from "./fee-sponsor/refill.js";
import { SponsorReserveService } from "./fee-sponsor/reserves.js";
import { LedgerIngestionWorker, type LedgerTransactionUpdate } from "./ledger/ingest.js";
import { WebhookDispatcher } from "./webhook/dispatcher.js";
import { createGraphQLGateway } from "./graphql/index.js";
import { createWalletWebSocketServer } from "./websocket/index.js";
import { MerkleAuditLog, parseAuditRecord } from "./audit/merkle-log.js";
import { createAuditExportHandler } from "./audit/export.js";

/** A single policy decision broadcast on the audit stream. */
export interface AuditEvent {
  /** ISO timestamp of when the decision was made. */
  timestamp: string;
  /** Whether the transaction was approved or rejected by policy. */
  decision: "approved" | "rejected";
  /** Wallet address the decision applies to, when known. */
  wallet?: string;
  /** Transaction hash, when known. */
  txHash?: string;
  /** Fee (in stroops) associated with the transaction, when known. */
  fee?: string;
  /** Human-readable reason for the decision (typically on rejections). */
  reason?: string;
}

export interface ServerResult {
  /** Configured Express application. */
  app: Express;
  /** Node HTTP server wrapping the Express application. */
  server: HttpServer;
  /** Stellar/Horizon/RPC client used by server services. */
  client: StellarClient;
  /**
   * #519 — tenant-scoped network registry, when configured. Resolves each
   * tenant/API key to its own Horizon/RPC/passphrase/sponsor configuration.
   */
  networkRegistry?: NetworkRegistry;
  /** Latency-aware failover router, when multiple endpoints are configured. */
  stellarRouter?: FailoverStellarClient;
  /** Real-time anomaly/fraud detector used by the co-signer service. */
  fraudDetector: FraudDetector;
  cosignerService: CosignerService;
  feeSponsorService: FeeSponsorService;
  sponsorMonitorService: SponsorMonitorService;
  ledgerIngestionWorker?: LedgerIngestionWorker;
  policyEngine: PolicyEngine;
  webhookDispatcher: WebhookDispatcher;
  /** WebSocket server backing the real-time audit stream. */
  auditWebSocketServer: WebSocketServer;
  /** Wallet event WebSocket backing the real-time wallet subscription stream. */
  walletWebSocketServer: WebSocketServer;
  /** Broadcasts a policy decision to all connected audit stream clients. */
  broadcastAuditEvent: (event: AuditEvent) => void;
  /** Broadcasts a wallet-scoped event to all subscribers for that wallet. */
  broadcastWalletEvent: (walletAddress: string, event: string, payload?: Record<string, unknown>) => void;
  /** Hash-chained audit decisions and Merkle-root verification. */
  auditLog: MerkleAuditLog;
  /**
   * Re-applies reloadable configuration (log level, rate limits, CORS
   * allowlist) atomically. Invalid values are rejected, logged, and the
   * previous values are retained. Returns whether the reload succeeded.
   */
  reloadConfig: () => Promise<boolean>;
  /**
   * Stops accepting new connections and drains in-flight requests.
   * Resolves once the HTTP server has closed (or the grace period elapses).
   */
  shutdown: (gracePeriodMs?: number) => Promise<void>;
}

export interface ServerOpts {
  /** Port used by the HTTP server. Defaults to 3000. */
  port?: number;
  /** Stellar network preset used for Horizon/RPC defaults. */
  network?: "testnet" | "mainnet" | "local";
  horizonUrl?: string;
  rpcUrl?: string;
  /**
   * Pool of Horizon and Soroban RPC endpoints used by the latency-aware
   * failover router. When more than one endpoint is provided, a
   * FailoverStellarClient is instantiated and used for routing.
   */
  stellarEndpoints?: StellarEndpoint[];
  /**
   * Interval (ms) between background health/latency pings of the router.
   */
  stellarHealthCheckIntervalMs?: number;
  /**
   * Optional fraud detector configuration (velocity/geo-IP thresholds).
   */
  fraudDetectorConfig?: FraudDetectorConfig;
  /**
   * Optional pre-built fraud detector instance.
   */
  fraudDetector?: FraudDetector;
  /**
   * Signer used by the co-signer service.
   * Dev/testnet → EnvSigner.  Production → AwsKmsSigner or equivalent.
   */
  cosignerSigner: Signer;
  /**
   * Signer used by the fee-sponsor service.
   * Dev/testnet → EnvSigner.  Production → AwsKmsSigner or equivalent.
   */
  feePayerSigner: Signer;
  minSponsorBalance?: number;
  sponsorPollIntervalMs?: number;
  /** Transfer XLM from a configured treasury when the sponsor balance is low. */
  sponsorRefillTransfer?: (amountXlm: number) => Promise<void>;
  sponsorTargetBalanceXlm?: number;
  sponsorRefillCooldownMs?: number;
  /** Persist finalized Horizon transaction status and actual charged fee. */
  updateLedgerTransaction?: (update: LedgerTransactionUpdate) => Promise<void>;
  webhookDispatcher?: WebhookDispatcher;
  /**
   * Optional CORS configuration passed to the `cors` npm package.
   * Cross-origin access is disabled by default.
   */
  cors?: CorsOptions;
  /**
   * Static CORS origin allowlist. When omitted, `CORS_ORIGINS` (comma list)
   * is read from the environment. `*` is rejected when credentials or an API
   * key are configured.
   */
  corsOrigins?: string[];
  /** Loads the current allowlist of CORS origins; refreshed every 60 seconds. */
  corsOriginProvider?: () => Promise<string[]>;
  /**
   * Optional PolicyEngine instance.
   */
  policyEngine?: PolicyEngine;
  /**
   * Optional API key to protect server endpoints.
   * When set, requires 'Authorization: Bearer <api-key>' on all routes except /health and /metrics.
   */
  apiKey?: string;
  /**
   * Rate limiting window in milliseconds for /cosign and /fee-bump endpoints.
   */
  windowMs?: number;
  /**
   * Maximum requests allowed within windowMs for /cosign and /fee-bump endpoints.
   */
  max?: number;
  /**
   * Rate limit options for /cosign and /fee-bump endpoints.
   */
  rateLimit?: {
    windowMs?: number;
    max?: number;
  };
  rateLimitWindowMs?: number;
  rateLimitMax?: number;
  /**
   * Optional WalletRegistry to persist and list registered wallet addresses.
   * When provided, POST /wallet/create registers the new wallet and
   * GET /wallets lists all registered wallets.
   */
  walletRegistry?: WalletRegistry;
  /**
   * Optional readiness probe for downstream dependencies (Redis, PostgreSQL, ...).
   * Used by the /health endpoint so container healthchecks can verify the
   * server is healthy within 30 seconds.
   */
  readinessCheck?: () => Promise<Record<string, boolean>>;
  /**
   * Optional Redis client used by the token bucket rate limiter and the
   * idempotency middleware. When omitted, an in-memory fallback is used.
   */
  redis?: Redis;
  /** Optional publisher for hourly Merkle roots; Redis stores roots by default when configured. */
  publishAuditRoot?: (root: string, timestamp: string) => Promise<void>;
  /**
   * Token bucket configuration for per-client-IP rate limiting.
   * `capacity` is the maximum burst size; `refillRate` is the steady-state
   * number of tokens replenished per second.
   */
  ipRateLimit?: BucketConfig;
  /**
   * Token bucket configuration for per-wallet-address rate limiting.
   */
  walletRateLimit?: BucketConfig;
  /**
   * Optional RBAC configuration (JWT secret / role claim) for admin routes.
   */
  rbac?: RbacConfig;
  /**
   * Optional multi-tenant API key store. When provided, requests are
   * authenticated against tenant API keys and subject to per-tenant quotas.
   */
  tenantStore?: TenantStore;
  /**
   * Optional distributed sequence number allocator (Redis Redlock) shared by
   * the fee-sponsor and co-signer services.
   */
  sequenceAllocator?: SequenceAllocator;
  /**
   * Optional SEP-10 web authentication configuration. When provided, the
   * `/auth` router (challenge + token) is mounted.
   *
   * #641 — consumed-challenge state is shared across server instances via
   * Redis when `redis` is configured (or `sep10.challengeStore` is supplied
   * explicitly). When Redis is configured but unavailable, challenge
   * consumption fails closed (the challenge is rejected) rather than allowing
   * a replay.
   */
  sep10?: Sep10Config;
  /**
   * #519 — multi-network registry. When provided, each tenant/API key resolves
   * to its own Horizon/RPC/passphrase/sponsor configuration so a single
   * process can serve testnet and mainnet tenants in isolation. When omitted,
   * the legacy single-network configuration (`network`/`horizonUrl`/`rpcUrl`)
   * is used for every request.
   */
  networkRegistry?: NetworkRegistry | NetworkRegistryOptions;
  /**
   * Grace period (ms) used by the shutdown hook to drain in-flight requests.
   * Defaults to 15000.
   */
  shutdownGracePeriodMs?: number;
  /**
   * Maximum time (ms) the server waits to receive the complete request
   * headers from a client before closing the connection. Protects against
   * slowloris-style clients that trickle headers. Must be greater than
   * `keepAliveTimeout` and less than `requestTimeout`.
   * Defaults to `LUMEN_HTTP_HEADERS_TIMEOUT_MS` or 10000.
   */
  headersTimeout?: number;
  /**
   * Maximum time (ms) allowed for receiving the entire request (headers and
   * body) before the connection is closed. Must be greater than
   * `headersTimeout`.
   * Defaults to `LUMEN_HTTP_REQUEST_TIMEOUT_MS` or 30000.
   */
  requestTimeout?: number;
  /**
   * Time (ms) an idle keep-alive connection is kept open before being
   * closed. Must be less than `headersTimeout`.
   * Defaults to `LUMEN_HTTP_KEEP_ALIVE_TIMEOUT_MS` or 5000.
   */
  keepAliveTimeout?: number;
}

/** Reads a positive integer timeout (ms) from an env var, falling back to a default. */
function resolveTimeoutMs(value: number | undefined, envName: string, fallback: number): number {
  const raw = value ?? process.env[envName];
  if (raw === undefined || raw === "") return fallback;
  const parsed = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid ${envName}: expected a positive number of milliseconds`);
  }
  return parsed;
}

/**
 * Parses and validates a CORS origin allowlist. Throws on malformed entries
 * and on the unsafe `*` wildcard when credentials/API keys are in use.
 */
function parseCorsOrigins(raw: string | string[] | undefined, allowWildcard: boolean): string[] {
  if (raw === undefined) return [];
  const entries = (Array.isArray(raw) ? raw : raw.split(","))
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

  const origins: string[] = [];
  for (const entry of entries) {
    if (entry === "*") {
      if (!allowWildcard) {
        throw new Error(
          "CORS_ORIGINS cannot contain '*' when credentials or API keys are configured",
        );
      }
      origins.push(entry);
      continue;
    }
    if (entry.startsWith("*.")) {
      const suffix = entry.slice(2);
      if (suffix.length === 0 || suffix.includes("/") || suffix.includes(":")) {
        throw new Error(`Invalid CORS wildcard origin: ${entry}`);
      }
      origins.push(entry.toLowerCase());
      continue;
    }
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new Error(`Invalid CORS origin: ${entry}`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`CORS origin must use http(s): ${entry}`);
    }
    origins.push(parsed.origin.toLowerCase());
  }
  return origins;
}

/** Returns true when a request origin matches the allowlist. */
function isOriginAllowed(origin: string, origins: string[]): boolean {
  let requestOrigin: string;
  let hostname: string;
  try {
    const parsed = new URL(origin);
    requestOrigin = parsed.origin.toLowerCase();
    hostname = parsed.hostname.toLowerCase();
  } catch {
    return false;
  }

  return origins.some((entry) => {
    const normalized = entry.trim().toLowerCase();
    if (normalized === "*") return true;
    if (normalized.startsWith("*.")) {
      const suffix = normalized.slice(1);
      return hostname.endsWith(suffix) && hostname !== suffix.slice(1);
    }
    return normalized.includes("://") ? normalized === requestOrigin : hostname === normalized;
  });
}

function getTransactionHash(xdr: string, networkPassphrase: string): string {
  const envelopeHash = createHash("sha256").update(xdr).digest("hex");
  try {
    const transaction = TransactionBuilder.fromXDR(xdr, networkPassphrase);
    return transaction instanceof Transaction ? transaction.hash().toString("hex") : envelopeHash;
  } catch {
    return envelopeHash;
  }
}

/** Parses an optional numeric env var, returning undefined when unset/invalid. */
function parseOptionalNumber(raw: string | undefined): number | undefined {
  if (raw === undefined || raw.trim() === "") return undefined;
  const value = Number(raw);
  return Number.isFinite(value) && value >= 0 ? value : undefined;
}

function getPackageVersion(): string {
  try {
    const currentDir = path.dirname(fileURLToPath(import.meta.url));
    const candidatePaths = [
      path.resolve(currentDir, "../package.json"),
      path.resolve(currentDir, "../../package.json"),
      path.resolve(process.cwd(), "package.json"),
      path.resolve(process.cwd(), "packages/server/package.json"),
    ];
    for (const p of candidatePaths) {
      if (fs.existsSync(p)) {
        try {
          const pkg = JSON.parse(fs.readFileSync(p, "utf-8")) as { name?: string; version?: string };
          if (pkg.name === "@lumen/server" && typeof pkg.version === "string") {
            return pkg.version;
          }
        } catch {
          // ignore parsing error and continue
        }
      }
    }
  } catch {
    // fallback
  }
  return process.env.npm_package_version || "0.1.0";
}

/**
 * #642/#643/#644 — parses a Stellar transaction envelope from a request body
 * field, throwing a ValidationError when it is missing or malformed.
 */
function parseTransactionXdr(xdrValue: unknown, networkPassphrase: string): Transaction {
  if (typeof xdrValue !== "string" || xdrValue.trim() === "") {
    throw new ValidationError("xdr must be a non-empty string");
  }
  try {
    const parsed = TransactionBuilder.fromXDR(xdrValue, networkPassphrase);
    if (!(parsed instanceof Transaction)) {
      throw new Error("not a Transaction");
    }
    return parsed;
  } catch {
    throw new ValidationError("xdr must be a valid Stellar transaction envelope");
  }
}

/** Reads an optional positive-integer version from a request body. */
function parseOptionalVersion(body: unknown): number | undefined {
  const versionValue =
    typeof body === "object" && body !== null && "version" in body
      ? (body as { version?: unknown }).version
      : undefined;
  if (versionValue === undefined) return undefined;
  if (typeof versionValue !== "number" || !Number.isInteger(versionValue) || versionValue < 1) {
    throw new ValidationError("version must be a positive integer");
  }
  return versionValue;
}

/** Creates the Lumen API server, service graph, and policy engine. */
export function createServer(opts: ServerOpts): ServerResult {
  const port = opts.port ?? 3000;

  const client = new StellarClient({
    network: opts.network,
    horizonUrl: opts.horizonUrl,
    rpcUrl: opts.rpcUrl,
  });

  // #519 — tenant-scoped network registry. When configured, each request
  // resolves its own NetworkConfig (Horizon/RPC/passphrase/sponsor) from the
  // authenticated tenant; otherwise the legacy single-network client is used.
  const networkRegistry: NetworkRegistry | undefined =
    opts.networkRegistry instanceof NetworkRegistry
      ? opts.networkRegistry
      : opts.networkRegistry
        ? new NetworkRegistry(opts.networkRegistry)
        : undefined;

  // Per-network StellarClient cache so tenants on the same network share a
  // client while tenants on different networks never share one.
  const networkClients = new Map<string, StellarClient>();
  const getClientForNetwork = (config: NetworkConfig): StellarClient => {
    const key = `${config.network}|${config.horizonUrl}|${config.rpcUrl}`;
    let cached = networkClients.get(key);
    if (!cached) {
      cached = new StellarClient({
        network: config.network,
        horizonUrl: config.horizonUrl,
        rpcUrl: config.rpcUrl,
      });
      networkClients.set(key, cached);
    }
    return cached;
  };

  /**
   * Resolves the network configuration for a request. When a registry is
   * configured, the tenant id (set by the tenant auth middleware) selects the
   * network; unknown tenants fall back to the default network. When no
   * registry is configured, the legacy single-network client is returned.
   */
  const resolveNetworkForRequest = (
    req: Request,
  ): { config: NetworkConfig; client: StellarClient } => {
    if (!networkRegistry) {
      return {
        config: {
          network: client.config.network,
          horizonUrl: client.config.horizonUrl,
          rpcUrl: client.config.rpcUrl,
          networkPassphrase: client.networkPassphrase,
          sponsorPublicKey: opts.feePayerSigner.publicKey(),
        },
        client,
      };
    }

    const tenant = (req as Request & { tenant?: { id?: string } }).tenant;
    const config = networkRegistry.resolve(tenant?.id);
    return { config, client: getClientForNetwork(config) };
  };

  // #240 — latency-aware failover router across multiple Horizon/RPC endpoints.
  let stellarRouter: FailoverStellarClient | undefined;
  if (opts.stellarEndpoints && opts.stellarEndpoints.length > 1) {
    stellarRouter = new FailoverStellarClient({
      endpoints: opts.stellarEndpoints,
      healthCheckIntervalMs: opts.stellarHealthCheckIntervalMs,
    });
    stellarRouter.start();
  }

  // #241 — real-time anomaly/fraud detection.
  const fraudDetector =
    opts.fraudDetector ?? new FraudDetector(opts.fraudDetectorConfig ?? {});

  const policyEngine = opts.policyEngine ?? new PolicyEngine();
  const webhookDispatcher = opts.webhookDispatcher ?? new WebhookDispatcher();

  const cosignerService = new CosignerService({
    client,
    signer: opts.cosignerSigner,
    policyEngine,
    webhookDispatcher,
    fraudDetector,
    sequenceAllocator: opts.sequenceAllocator,
  });

  const feeSponsorService = new FeeSponsorService({
    client,
    signer: opts.feePayerSigner,
    webhookDispatcher,
    sequenceAllocator: opts.sequenceAllocator,
  });

  const sponsorRefillService = opts.sponsorRefillTransfer
    ? new SponsorRefillService({
        transfer: opts.sponsorRefillTransfer,
        targetBalanceXlm: opts.sponsorTargetBalanceXlm ?? opts.minSponsorBalance ?? 50,
        cooldownMs: opts.sponsorRefillCooldownMs,
      })
    : undefined;

  const sponsorMonitorService = new SponsorMonitorService({
    client,
    sponsorPublicKey: opts.feePayerSigner.publicKey(),
    minBalanceXlm: opts.minSponsorBalance,
    pollIntervalMs: opts.sponsorPollIntervalMs,
    webhookDispatcher,
    onLowBalance: sponsorRefillService
      ? async (balance, threshold) => {
          await sponsorRefillService.refillIfLow(balance, threshold);
        }
      : undefined,
  });

  const sponsorReserveService = new SponsorReserveService({
    client,
    sponsorPublicKey: opts.feePayerSigner.publicKey(),
  });

  const app = express();
  app.use((req, res, next) => {
    httpLogger(req as unknown as IncomingMessage, res, next);
  });
  app.use(express.json());

  // #509 — response compression. Bodies below the threshold are left as-is so
  // tiny payloads are not inflated by gzip framing overhead.
  app.use(compression({ threshold: 1024 }));

  // #509 — weak ETags for GET read endpoints. The hash is computed over the
  // uncompressed body (registered before compression flushes) and conditional
  // requests are answered with 304 + no body.
  app.use((req: Request, res: Response, next: NextFunction) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      next();
      return;
    }

    const originalSend = res.send.bind(res);
    res.send = ((body?: unknown) => {
      if (typeof body === "string" || Buffer.isBuffer(body)) {
        const payload = Buffer.isBuffer(body) ? body : Buffer.from(body);
        const etag = `W/"${createHash("sha1").update(payload).digest("hex")}"`;
        res.setHeader("ETag", etag);
        res.setHeader("Cache-Control", "no-cache");

        const ifNoneMatch = req.headers["if-none-match"];
        const candidates = Array.isArray(ifNoneMatch)
          ? ifNoneMatch
          : ifNoneMatch !== undefined
            ? [ifNoneMatch]
            : [];
        const matched = candidates.some((value) =>
          value
            .split(",")
            .map((token) => token.trim())
            .some((token) => token === "*" || token === etag || token === etag.slice(2)),
        );
        if (matched && res.statusCode >= 200 && res.statusCode < 300) {
          res.status(304);
          res.removeHeader("Content-Type");
          res.removeHeader("Content-Length");
          return originalSend();
        }
      }
      return originalSend(body as never);
    }) as typeof res.send;

    next();
  });

  const redis = opts.redis;
  const appendAuditRecordScript = `
local previous = redis.call('LINDEX', KEYS[1], -1)
if previous then
  if cjson.decode(previous)['hash'] ~= ARGV[1] then return 0 end
elseif ARGV[1] ~= '' then
  return 0
end
redis.call('RPUSH', KEYS[1], ARGV[2])
return 1
`;
  const auditLog = new MerkleAuditLog(
    redis
      ? {
          load: async () =>
            (await redis.lrange("lumen:audit:records", 0, -1)).map(parseAuditRecord),
          append: async (record) => {
            const result = await redis.eval(
              appendAuditRecordScript,
              1,
              "lumen:audit:records",
              record.prevHash,
              JSON.stringify(record),
            );
            return result === 1;
          },
        }
      : undefined,
  );
  void auditLog.ready().catch((error: unknown) => {
    logger.error({ error }, "Failed to load or verify stored audit log");
  });
  // #508 — CORS allowlist sourced from configuration and validated at startup.
  // `*` is unsafe when credentials or API keys are in use, so fail fast.
  const credentialsInUse = Boolean(opts.apiKey || opts.tenantStore || opts.cors?.credentials);
  const allowWildcard = !credentialsInUse;
  const staticCorsOrigins = parseCorsOrigins(
    opts.corsOrigins ?? process.env.CORS_ORIGINS,
    allowWildcard,
  );

  const corsOriginProvider =
    opts.corsOriginProvider ?? (redis ? () => redis.smembers("lumen:cors:origins") : undefined);
  let corsOriginCache: { origins: string[]; expiresAt: number } | undefined;
  let currentCorsOrigins: string[] = staticCorsOrigins;

  const resolveCorsOrigins = async (): Promise<string[]> => {
    if (!corsOriginProvider) return currentCorsOrigins;
    if (!corsOriginCache || corsOriginCache.expiresAt <= Date.now()) {
      const origins = parseCorsOrigins(await corsOriginProvider(), allowWildcard);
      corsOriginCache = { origins, expiresAt: Date.now() + 60_000 };
    }
    return corsOriginCache.origins;
  };

  const corsOptions: CorsOptions = {
    ...opts.cors,
    origin: (origin, callback) => {
      if (!origin) {
        callback(null, true);
        return;
      }

      void resolveCorsOrigins()
        .then((origins) => {
          const allowed = isOriginAllowed(origin, origins);
          callback(allowed ? null : new Error("Origin is not allowed by CORS"), allowed);
        })
        .catch((error: unknown) =>
          callback(error instanceof Error ? error : new Error(String(error))),
        );
    },
  };
  app.use(cors(corsOptions));

  app.use((req: Request, res: Response, next: NextFunction) => {
    if (req.id) {
      res.setHeader("x-request-id", req.id as string);
    }
    next();
  });

  // Multi-tenant API key authentication + tiered quota enforcement.
  // Falls back to the legacy single global API key when no tenant store is
  // configured. /health and /metrics remain public.
  const tenantAuth = createTenantAuthMiddleware({
    tenantStore: opts.tenantStore,
    legacyApiKey: opts.apiKey,
    redis: opts.redis,
  });
  app.use(tenantAuth);

  // Token bucket rate limiting (sliding-window, burst + steady-state refill).
  // Backward-compatible options map windowMs/max onto bucket capacity/refill.
  const legacyWindowMs =
    opts.rateLimit?.windowMs ?? opts.rateLimitWindowMs ?? opts.windowMs ?? 60 * 1000;
  const legacyMax = opts.rateLimit?.max ?? opts.rateLimitMax ?? opts.max ?? 100;

  const ipRateLimit: BucketConfig = opts.ipRateLimit ?? {
    capacity: legacyMax,
    refillRate: legacyMax / (legacyWindowMs / 1000),
  };
  const walletRateLimit: BucketConfig = opts.walletRateLimit ?? {
    capacity: legacyMax,
    refillRate: legacyMax / (legacyWindowMs / 1000),
  };

  const rateLimiter = createTokenBucketRateLimiter({
    redis: opts.redis,
    ip: ipRateLimit,
    wallet: walletRateLimit,
  });

  // #510 — reloadable settings. These are re-read on SIGHUP; invalid values are
  // rejected and the previous values retained.
  let currentIpRateLimit: BucketConfig = ipRateLimit;
  let currentWalletRateLimit: BucketConfig = walletRateLimit;
  let currentLogLevel: string = logger.level;

  const reloadConfig = async (): Promise<boolean> => {
    try {
      const nextLogLevel = process.env.LOG_LEVEL ?? currentLogLevel;
      const nextCorsOrigins = parseCorsOrigins(
        process.env.CORS_ORIGINS ?? currentCorsOrigins,
        allowWildcard,
      );

      const nextIpRateLimit: BucketConfig = {
        capacity: Number(process.env.RATE_LIMIT_IP_CAPACITY ?? currentIpRateLimit.capacity),
        refillRate: Number(process.env.RATE_LIMIT_IP_REFILL ?? currentIpRateLimit.refillRate),
      };
      const nextWalletRateLimit: BucketConfig = {
        capacity: Number(process.env.RATE_LIMIT_WALLET_CAPACITY ?? currentWalletRateLimit.capacity),
        refillRate: Number(process.env.RATE_LIMIT_WALLET_REFILL ?? currentWalletRateLimit.refillRate),
      };

      for (const [name, bucket] of [
        ["RATE_LIMIT_IP", nextIpRateLimit],
        ["RATE_LIMIT_WALLET", nextWalletRateLimit],
      ] as const) {
        if (
          !Number.isFinite(bucket.capacity) ||
          !Number.isFinite(bucket.refillRate) ||
          bucket.capacity <= 0 ||
          bucket.refillRate <= 0
        ) {
          throw new Error(`Invalid ${name} configuration`);
        }
      }

      // Apply atomically only after every value has validated.
      logger.level = nextLogLevel;
      currentLogLevel = nextLogLevel;
      currentIpRateLimit = nextIpRateLimit;
      currentWalletRateLimit = nextWalletRateLimit;
      currentCorsOrigins = nextCorsOrigins;
      corsOriginCache = undefined;
      rateLimiter.updateConfig?.({ ip: nextIpRateLimit, wallet: nextWalletRateLimit });

      logger.info(
        { logLevel: nextLogLevel, corsOrigins: nextCorsOrigins.length },
        "Configuration reloaded",
      );
      return true;
    } catch (error) {
      logger.error({ error }, "Configuration reload rejected; keeping previous values");
      return false;
    }
  };

  const idempotency = createIdempotencyMiddleware({ redis: opts.redis });
  // #519 — anti-replay keys are scoped by the resolved network passphrase so
  // a replay on one network cannot collide with a different network's keys.
  const antiReplay = createAntiReplayMiddleware({
    redis: opts.redis,
    networkPassphrase: client.networkPassphrase,
    resolveNetworkPassphrase: (req: Request) =>
      resolveNetworkForRequest(req).config.networkPassphrase,
  });
  const rbac = createRbacMiddleware(opts.rbac);

  app.use("/docs", swaggerUi.serve, swaggerUi.setup(openApiSpec));

  // #235 — SEP-10 web authentication (challenge + token issuance).
  // #641 — consumed-challenge state is shared across server instances through
  // Redis when configured. When Redis is configured but unavailable, the
  // Redis-backed store fails closed (challenge consumption is rejected) so a
  // challenge can never be replayed across instances.
  if (opts.sep10) {
    const sep10ChallengeStore: Sep10ChallengeStore | undefined =
      opts.sep10.challengeStore ??
      (redis
        ? createRedisChallengeStore(redis, {
            keyPrefix: opts.sep10.challengeStoreKeyPrefix,
            failClosed: true,
          })
        : undefined);

    app.use(
      "/auth",
      createSep10Router({
        ...opts.sep10,
        client,
        signer: opts.sep10.signer ?? opts.cosignerSigner,
        challengeStore: sep10ChallengeStore,
      }),
    );
  }

  let activeRequests = 0;

  app.use((_req: Request, _res: Response, next: NextFunction) => {
    activeRequests++;
    _res.on("finish", () => {
      activeRequests--;
    });
    next();
  });

  // #516 — the public health view is intentionally minimal: it must never leak
  // hostnames, versions, or dependency error details.
  app.get(
    "/health",
    wrapHandler(async (req, res) => {
      // #519 — probe the network resolved for this request's tenant.
      const { config: requestNetwork, client: requestClient } = resolveNetworkForRequest(req);
      let horizonConnected = false;
      try {
        await requestClient.horizon.root();
        horizonConnected = true;
      } catch {
        horizonConnected = false;
      }

      let dependencies: Record<string, boolean> = {};
      if (opts.readinessCheck) {
        try {
          dependencies = await opts.readinessCheck();
        } catch (error) {
          logger.error({ error }, "Readiness check failed");
          dependencies = { readiness: false };
        }
      }

      const dependenciesHealthy = Object.values(dependencies).every(Boolean);
      const healthy = horizonConnected && dependenciesHealthy;

      res.status(healthy ? 200 : 503).json({
        status: healthy ? "ok" : "degraded",
        horizonConnected,
        dependencies,
        network: requestNetwork.network,
        version: getPackageVersion(),
      });
    }),
  );

  app.get(
    "/health/deep",
    rbac.requirePermission("admin:read"),
    wrapHandler(async (_req: Request, res: Response) => {
      const report = await runDeepHealthCheck({
        client,
        cosignerSigner: opts.cosignerSigner,
        feeSponsorService,
        sponsorMonitorService,
        readinessCheck: opts.readinessCheck,
        minSponsorBalance: opts.minSponsorBalance,
      });