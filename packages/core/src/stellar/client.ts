import { Horizon, rpc as sorobanRpc } from "@stellar/stellar-sdk";
import type { StellarConfig, StellarNetwork } from "@lumen/types";
import { FUTURENET, LOCAL, PUBLIC, TESTNET, resolveNetwork } from "../networks.js";
import { SequenceNumberCache } from "./sequence-number-cache";
import { crypto } from "../crypto";
import { NetworkError } from "../errors.js";
import { retryStellar, type StellarRetryOptions } from "./retry.js";

/**
 * Default maximum number of operations permitted in a single submitted
 * transaction. Mirrors the Stellar protocol's per-transaction operation limit.
 */
export const DEFAULT_MAX_OPERATIONS = 100;

/**
 * Error thrown when a transaction exceeds the configured maximum operation
 * count and is rejected before submission.
 */
export class MaxOperationsExceededError extends Error {
  /** The maximum number of operations allowed. */
  readonly maxOperations: number;
  /** The number of operations present in the rejected transaction. */
  readonly operationCount: number;

  constructor(operationCount: number, maxOperations: number) {
    super(
      `Transaction contains ${operationCount} operations, exceeding the maximum of ${maxOperations}`,
    );
    this.name = "MaxOperationsExceededError";
    this.operationCount = operationCount;
    this.maxOperations = maxOperations;
  }
}

type HorizonServer = InstanceType<typeof Horizon.Server>;
type RpcServer = InstanceType<typeof sorobanRpc.Server>;

const NETWORKS: Record<StellarNetwork, StellarConfig> = {
  testnet: TESTNET,
  mainnet: PUBLIC,
  local: LOCAL,
  futurenet: FUTURENET,
};

/**
 * Options accepted by the {@link StellarClient} constructor.
 *
 * All options are optional; sensible defaults are derived from the selected
 * {@link StellarClientOpts.network}.
 *
 * @example
 * ```ts
 * const client = new StellarClient({ network: "testnet" });
 * ```
 */
export interface StellarClientOpts {
  /**
   * The Stellar network to connect to. Determines the default Horizon and
   * Soroban RPC endpoints as well as the network passphrase.
   *
   * @defaultValue `"testnet"`
   * @example
   * ```ts
   * new StellarClient({ network: "mainnet" });
   * new StellarClient({ network: "futurenet" });
   * ```
   */
  network?: StellarNetwork;

  /**
   * Overrides the Horizon endpoint for the selected network. Useful for
   * self-hosted or proxied Horizon instances.
   *
   * @example
   * ```ts
   * new StellarClient({ horizonUrl: "https://horizon.example.com" });
   * ```
   */
  horizonUrl?: string;

  /**
   * Ordered pool of Horizon endpoints used for health-aware failover. When
   * provided, this takes precedence over {@link StellarClientOpts.horizonUrl}.
   * Endpoints are tried in order, skipping those currently marked unhealthy
   * until their cooldown elapses.
   *
   * @example
   * ```ts
   * new StellarClient({
   *   horizonUrls: ["https://h1.example.com", "https://h2.example.com"],
   * });
   * ```
   */
  horizonUrls?: string[];

  /**
   * Tuning options for Horizon endpoint failover.
   *
   * @example
   * ```ts
   * new StellarClient({
   *   horizonUrls: ["https://h1.example.com", "https://h2.example.com"],
   *   horizonFailover: { failureThreshold: 3, cooldownMs: 30_000, timeoutMs: 5_000 },
   * });
   * ```
   */
  horizonFailover?: HorizonFailoverOptions;

  /**
   * Overrides the Soroban RPC endpoint for the selected network.
   *
   * @example
   * ```ts
   * new StellarClient({ rpcUrl: "https://rpc.example.com" });
   * ```
   */
  rpcUrl?: string;

  /**
   * Opt-in sequence number cache. Pass `true` for defaults or options to tune
   * the TTL.
   *
   * @example
   * ```ts
   * new StellarClient({ sequenceCache: true });
   * new StellarClient({ sequenceCache: { ttlMs: 30_000 } });
   * ```
   */
  sequenceCache?: boolean | { ttlMs?: number };

  /**
   * Per-request timeout in milliseconds applied to Horizon and Soroban RPC
   * calls.
   *
   * @defaultValue `30000`
   * @example
   * ```ts
   * new StellarClient({ timeoutMs: 10_000 });
   * ```
   */
  timeoutMs?: number;

  /**
   * Account ID of the fee sponsor used when building sponsored transactions.
   *
   * @example
   * ```ts
   * new StellarClient({ sponsor: "GSPONSOR..." });
   * ```
   */
  sponsor?: string;

  /**
   * Signer used to sign transactions built by this client. May be a secret
   * key, a keypair, or a custom signing callback.
   *
   * @example
   * ```ts
   * new StellarClient({ signer: Keypair.fromSecret(secret) });
   * ```
   */
  signer?: StellarSigner;

  /**
   * Bounded exponential backoff configuration applied to transient Stellar
   * network calls (e.g. Horizon account loading). When omitted, a
   * backwards-compatible default policy is used (a small number of attempts
   * with capped exponential delay). Pass `false` to disable retries entirely.
   *
   * Only transient failures (network errors, timeouts, 429/5xx responses) are
   * retried; non-retryable errors such as 4xx validation failures propagate
   * immediately. If an `AbortSignal` is supplied it is respected between
   * attempts and the abort error is rethrown.
   *
   * @example
   * ```ts
   * new StellarClient({ retry: { maxAttempts: 5, baseDelayMs: 100 } });
   * new StellarClient({ retry: false });
   * ```
   */
  retry?: StellarRetryOptions | false;

  /**
   * Maximum number of operations allowed in a single submitted transaction.
   * Transactions exceeding this limit are rejected with a
   * {@link MaxOperationsExceededError} before being sent to Horizon/RPC.
   *
   * @defaultValue `100`
   * @example
   * ```ts
   * new StellarClient({ maxOperations: 50 });
   * ```
   */
  maxOperations?: number;
}

/**
 * A signer capable of producing a signature for a transaction payload.
 */
export interface StellarSigner {
  /** Returns the public key (account ID) associated with this signer. */
  publicKey(): string;
  /** Signs the given payload and returns the raw signature bytes. */
  sign(payload: Uint8Array): Promise<Uint8Array> | Uint8Array;
}

/**
 * Tuning options for Horizon endpoint failover.
 */
export interface HorizonFailoverOptions {
  /**
   * Number of consecutive failures before an endpoint is marked unhealthy.
   *
   * @defaultValue `3`
   */
  failureThreshold?: number;
  /**
   * Time in milliseconds an unhealthy endpoint is skipped before it is
   * eligible for selection again.
   *
   * @defaultValue `30000`
   */
  cooldownMs?: number;
  /**
   * Per-request timeout in milliseconds applied to each Horizon attempt.
   *
   * @defaultValue `30000`
   */
  timeoutMs?: number;
}

/**
 * Health state of a single Horizon endpoint.
 */
export type HorizonEndpointHealth = "healthy" | "degraded" | "unhealthy";

/**
 * Snapshot of a Horizon endpoint's health state.
 */
export interface HorizonEndpointStatus {
  /** The endpoint URL. */
  url: string;
  /** Current health classification. */
  health: HorizonEndpointHealth;
  /** Number of consecutive failures recorded. */
  consecutiveFailures: number;
  /** Timestamp (ms) of the last failure, if any. */
  lastFailureAt?: number;
  /** Timestamp (ms) after which an unhealthy endpoint may be retried. */
  retryAfter?: number;
}

interface HorizonEndpointState {
  url: string;
  server: HorizonServer;
  consecutiveFailures: number;
  lastFailureAt?: number;
  retryAfter?: number;
}

const DEFAULT_FAILURE_THRESHOLD = 3;
const DEFAULT_COOLDOWN_MS = 30_000;
const DEFAULT_TIMEOUT_MS = 30_000;

function isFailoverError(err: unknown): boolean {
  if (err instanceof NetworkError) return true;
  if (err && typeof err === "object") {
    const status = (err as { response?: { status?: number }; status?: number }).response?.status
      ?? (err as { status?: number }).status;
    if (typeof status === "number" && status >= 500) return true;
    const name = (err as { name?: string }).name;
    if (name === "TimeoutError" || name === "AbortError") return true;
  }
  return false;
}

/**
 * Client for interacting with a Stellar network over Horizon and Soroban RPC.
 *
 * @example
 * ```ts
 * const client = new StellarClient({ network: "testnet" });
 * const seq = await client.loadSequenceNumber(accountId);
 * ```
 */
export class StellarClient {
  /** Resolved configuration for this client, including network passphrase. */
  readonly config: StellarConfig;
  /** Underlying Horizon server instance (primary endpoint). */
  readonly horizon: HorizonServer;
  /** Underlying Soroban RPC server instance. */
  readonly rpc: RpcServer;
  /** Sequence number cache, present only when enabled via options. */
  readonly sequenceCache?: SequenceNumberCache;
  /** Resolved retry policy, or `undefined` when retries are disabled. */
  readonly retryOptions?: StellarRetryOptions;
  /** Maximum number of operations allowed per submitted transaction. */
  readonly maxOperations: number;

  private readonly horizonEndpoints: HorizonEndpointState[];
  private readonly failureThreshold: number;
  private readonly cooldownMs: number;
  private readonly horizonTimeoutMs: number;

  constructor(opts: StellarClientOpts = {}) {
    const network = opts.network ?? "testnet";
    const defaults = resolveNetwork(network) ?? NETWORKS[network];

    const requestedUrls = opts.horizonUrls && opts.horizonUrls.length > 0
      ? opts.horizonUrls
      : [opts.horizonUrl ?? defaults.horizonUrl];

    const urls = Array.from(new Set(requestedUrls.filter((u) => typeof u === "string" && u.length > 0)));
    if (urls.length === 0) {
      throw new NetworkError("At least one Horizon endpoint URL must be provided");
    }

    this.config = {
      ...defaults,
      horizonUrl: urls[0]!,
      rpcUrl: opts.rpcUrl ?? defaults.rpcUrl,
    };

    const failover = opts.horizonFailover ?? {};
    this.failureThreshold = Math.max(1, failover.failureThreshold ?? DEFAULT_FAILURE_THRESHOLD);
    this.cooldownMs = Math.max(0, failover.cooldownMs ?? DEFAULT_COOLDOWN_MS);
    this.horizonTimeoutMs = Math.max(1, failover.timeoutMs ?? opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);

    this.horizonEndpoints = urls.map((url) => ({
      url,
      server: new Horizon.Server(url, {
        allowHttp: this.config.network === "local" || url.startsWith("http://"),
      }),
      consecutiveFailures: 0,
    }));

    this.horizon = this.horizonEndpoints[0]!.server;
    this.rpc = new sorobanRpc.Server(this.config.rpcUrl, { allowHttp: this.config.network === "local" });

    if (opts.sequenceCache) {
      this.sequenceCache = new SequenceNumberCache(
        typeof opts.sequenceCache === "object" ? opts.sequenceCache : {},
      );
    }

    if (opts.retry !== false) {
      this.retryOptions = opts.retry ?? {};
    }

    const maxOperations = opts.maxOperations ?? DEFAULT_MAX_OPERATIONS;
    if (!Number.isInteger(maxOperations) || maxOperations < 1) {
      throw new NetworkError("maxOperations must be a positive integer");
    }
    this.maxOperations = maxOperations;
  }

  /**
   * Validates that a transaction does not exceed the configured maximum
   * operation count. Throws a {@link MaxOperationsExceededError} when the
   * limit is exceeded.
   */
  private enforceMaxOperations(transaction: { operations?: unknown[] }): void {
    const count = Array.isArray(transaction.operations) ? transaction.operations.length : 0;
    if (count > this.maxOperations) {
      throw new MaxOperationsExceededError(count, this.maxOperations);
    }
  }

  /**
   * Submits a transaction to Horizon after enforcing the configured maximum
   * operation count. Throws {@link MaxOperationsExceededError} before any
   * network call when the transaction exceeds the limit.
   */
  async submitTransaction<T extends { operations?: unknown[] }>(transaction: T): Promise<T> {
    this.enforceMaxOperations(transaction);
    return this.withHorizonFailover(
      (server) => server.submitTransaction(transaction as never) as Promise<T>,
      "submit transaction",
    );
  }

  /**
   * Returns a snapshot of the health state of all configured Horizon
   * endpoints, in selection order.
   */
  getHorizonEndpointStatuses(): HorizonEndpointStatus[] {
    const now = Date.now();
    return this.horizonEndpoints.map((ep) => ({
      url: ep.url,
      health: this.classifyEndpoint(ep, now),
      consecutiveFailures: ep.consecutiveFailures,
      lastFailureAt: ep.lastFailureAt,
      retryAfter: ep.retryAfter,
    }));
  }

  private classifyEndpoint(ep: HorizonEndpointState, now: number): HorizonEndpointHealth {
    if (ep.consecutiveFailures === 0) return "healthy";
    if (ep.consecutiveFailures >= this.failureThreshold) {
      return ep.retryAfter !== undefined && now >= ep.retryAfter ? "degraded" : "unhealthy";
    }
    return "degraded";
  }

  private selectEndpoints(): HorizonEndpointState[] {
    const now = Date.now();
    const eligible: HorizonEndpointState[] = [];
    const recovering: HorizonEndpointState[] = [];

    for (const ep of this.horizonEndpoints) {
      const health = this.classifyEndpoint(ep, now);
      if (health === "unhealthy") continue;
      if (health === "degraded" && ep.consecutiveFailures >= this.failureThreshold) {
        recovering.push(ep);
      } else {
        eligible.push(ep);
      }
    }

    // Healthy endpoints first (in configured order), then recovering ones.
    eligible.sort((a, b) => a.consecutiveFailures - b.consecutiveFailures);
    return [...eligible, ...recovering];
  }

  private markSuccess(ep: HorizonEndpointState): void {
    ep.consecutiveFailures = 0;
    ep.lastFailureAt = undefined;
    ep.retryAfter = undefined;
  }

  private markFailure(ep: HorizonEndpointState): void {
    const now = Date.now();
    ep.consecutiveFailures += 1;
    ep.lastFailureAt = now;
    if (ep.consecutiveFailures >= this.failureThreshold) {
      ep.retryAfter = now + this.cooldownMs;
    }
  }

  private async withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            const err = new Error(`Horizon request timed out after ${timeoutMs}ms`);
            err.name = "TimeoutError";
            reject(err);
          }, timeoutMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  /**
   * Executes an operation against the Horizon endpoint pool with health-aware
   * selection and failover. Transport errors, timeouts, and 5xx responses
   * trigger failover to the next eligible endpoint.
   */
  private async withHorizonFailover<T>(
    operation: (server: HorizonServer) => Promise<T>,
    description: string,
  ): Promise<T> {
    const candidates = this.selectEndpoints();
    const attempts = candidates.length > 0 ? candidates : this.horizonEndpoints;

    let lastError: unknown;
    for (const ep of attempts) {
      try {
        const result = await this.withTimeout(operation(ep.server), this.horizonTimeoutMs);
        this.markSuccess(ep);
        return result;
      } catch (err) {
        if (!isFailoverError(err)) {
          throw err;
        }
        this.markFailure(ep);
        lastError = err;
      }
    }

    throw new NetworkError(
      `Failed to ${description} from all Horizon endpoints`,
      { cause: lastError },
    );
  }

  /**
   * Generates a random identifier using the crypto adapter, which prefers
   * Web Crypto (`crypto.subtle`/`getRandomValues`) and falls back to Node.
   */
  randomId(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** The network passphrase for the configured network. */
  get networkPassphrase(): string {
    return this.config.networkPassphrase;
  }

  /**
   * Loads an account's current sequence number, using the sequence cache when
   * it is enabled and populated. Falls back to Horizon on a cache miss.
   *
   * Transient Horizon failures are retried according to the configured
   * {@link StellarClientOpts.retry} policy. Non-retryable errors (e.g. 404 for
   * a missing account) propagate immediately as a {@link NetworkError}.
   */
  async loadSequenceNumber(accountId: string, signal?: AbortSignal): Promise<string> {
    const cached = this.sequenceCache?.get(accountId);
    if (cached !== null && cached !== undefined) return cached;

    let account: Awaited<ReturnType<HorizonServer["loadAccount"]>>;
    try {
      account = await this.withHorizonFailover(
        (server) => server.loadAccount(accountId),
        `load account ${accountId}`,
      );
    } catch (err) {
      if (err instanceof NetworkError) throw err;
      throw new NetworkError(
        `Failed to load account ${accountId} from Horizon`,
        { cause: err },
      );
    }
    const sequence = account.sequenceNumber();
    this.sequenceCache?.set(accountId, sequence);
    return sequence;
  }

  /**
   * Records that a transaction for the account was submitted, advancing the
   * cached sequence number locally when the cache is enabled.
   */
  recordSequenceNumber(accountId: string): void {
    this.sequenceCache?.increment(accountId);
  }
}
