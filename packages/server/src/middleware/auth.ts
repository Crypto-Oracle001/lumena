import type { Request, Response, NextFunction } from "express";
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { ValidationError } from "../errors.js";

export type Role = "admin" | "operator" | "auditor";

export interface AuthUser {
  id: string;
  role: Role;
}

export type TenantTier = "free" | "pro" | "enterprise";

export interface Tenant {
  id: string;
  name: string;
  apiKeyHash: string;
  tier: TenantTier;
  monthlyGasQuotaXlm: number;
  monthlyGasUsedXlm: number;
  allowedDomains: string[];
  /**
   * Named API keys for this tenant. Only salted hashes are stored; plaintext
   * keys are never persisted. When present, these take precedence over the
   * legacy single `apiKeyHash`.
   */
  apiKeys?: TenantApiKey[];
  /**
   * Optional per-tenant Stellar network override. When omitted, the network is
   * resolved from the registry (by tenant id / API key hash) or the legacy
   * global env config.
   */
  network?: string;
}

/**
 * Resolved Stellar network configuration for a single tenant. Instances of this
 * object are treated as immutable and must never be shared across tenants.
 */
export interface NetworkConfig {
  /** Logical network name, e.g. "testnet" or "mainnet". */
  name: string;
  horizonUrl: string;
  rpcUrl: string;
  networkPassphrase: string;
  /** Optional sponsor account public key for this network. */
  sponsor?: string;
}

/**
 * Tenant-scoped network registry. Keys may be tenant ids or API key hashes;
 * both are consulted so callers can key by whichever identifier they hold.
 */
export interface NetworkRegistry {
  /** Resolve a network config for a tenant id. */
  getByTenantId(tenantId: string): NetworkConfig | undefined;
  /** Resolve a network config for an API key hash. */
  getByApiKeyHash(apiKeyHash: string): NetworkConfig | undefined;
}

export interface NetworkResolverOpts {
  registry?: NetworkRegistry;
  /** Legacy global fallback derived from STELLAR_NETWORK / HORIZON_URL / SOROBAN_RPC_URL. */
  fallback?: NetworkConfig;
}

const KNOWN_PASSPHRASES: Record<string, string> = {
  testnet: "Test SDF Network ; September 2015",
  mainnet: "Public Global Stellar Network ; September 2015",
  futurenet: "Test SDF Future Network ; October 2022",
};

/**
 * Build the legacy global network config from environment variables. This is
 * the fallback used when no tenant-scoped network is registered.
 */
export function networkConfigFromEnv(env: NodeJS.ProcessEnv = process.env): NetworkConfig {
  const name = (env.STELLAR_NETWORK || "testnet").toLowerCase();
  const passphrase =
    env.STELLAR_NETWORK_PASSPHRASE ||
    KNOWN_PASSPHRASES[name] ||
    KNOWN_PASSPHRASES.testnet;
  const horizonUrl =
    env.HORIZON_URL ||
    (name === "mainnet"
      ? "https://horizon.stellar.org"
      : `https://horizon-${name}.stellar.org`);
  const rpcUrl =
    env.SOROBAN_RPC_URL ||
    (name === "mainnet"
      ? "https://soroban-rpc.mainnet.stellar.gateway.fm"
      : `https://soroban-rpc.${name}.stellar.org`);
  return {
    name,
    horizonUrl,
    rpcUrl,
    networkPassphrase: passphrase,
    sponsor: env.STELLAR_SPONSOR_PUBLIC_KEY || undefined,
  };
}

/**
 * Resolve the network config for a tenant, preferring tenant-scoped entries and
 * falling back to the legacy global config. Always returns a fresh object so
 * callers cannot mutate shared registry state.
 */
export function resolveNetworkConfig(
  tenant: Pick<Tenant, "id" | "apiKeyHash" | "network">,
  opts: NetworkResolverOpts = {},
): NetworkConfig {
  const registry = opts.registry;
  let resolved: NetworkConfig | undefined;
  if (registry) {
    resolved =
      registry.getByTenantId(tenant.id) ||
      registry.getByApiKeyHash(tenant.apiKeyHash);
  }
  if (!resolved && tenant.network) {
    resolved = registry?.getByTenantId(tenant.network);
  }
  const base = resolved || opts.fallback || networkConfigFromEnv();
  return { ...base };
}

export interface TenantStore {
  findByApiKeyHash(hash: string): Tenant | undefined;
  get(id: string): Tenant | undefined;
  /**
   * Resolve a tenant by a presented plaintext API key. Implementations should
   * verify the key against stored salted hashes and record `lastUsedAt` for the
   * matching key id.
   */
  findByApiKey?(apiKey: string): Tenant | undefined;
  /** Record a successful use of a named key (updates `lastUsedAt`). */
  touchApiKey?(tenantId: string, keyId: string, at?: Date): void;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthUser;
      tenant?: Tenant;
      /** Id of the named API key that authenticated this request, if any. */
      apiKeyId?: string;
      /** Tenant-scoped network config resolved during authentication. */
      networkConfig?: NetworkConfig;
    }
  }
}

/**
 * A single HS256 signing key used to verify JWTs. Keys are identified by a
 * `kid` header so that rotation can be performed without invalidating tokens
 * signed with a previous key.
 */
export interface JwtSigningKey {
  /** Key id advertised in the JWT `kid` header. */
  kid: string;
  /** Shared secret used for HS256 signing/verification. */
  secret: string;
  /**
   * Optional ISO timestamp after which the key must no longer be accepted for
   * verification. Useful for retiring a rotated key.
   */
  retiredAt?: string;
}

/**
 * Ordered set of JWT signing keys supporting rotation. Verification tries the
 * key matching the token's `kid` header first, then falls back to all active
 * keys for backwards compatibility with tokens that omit `kid`.
 */
export interface JwtKeySet {
  /** Active keys, newest first. */
  keys: JwtSigningKey[];
  /**
   * Maximum accepted token lifetime in seconds (measured from `iat` to `exp`).
   * Tokens exceeding this bound are rejected. Defaults to 3600.
   */
  maxLifetimeSeconds?: number;
  /**
   * Maximum tolerated clock skew in seconds applied to `exp`/`nbf` checks.
   * Bounded to a sane maximum (see {@link MAX_CLOCK_SKEW_SECONDS}). Defaults to 30.
   */
  clockSkewSeconds?: number;
}

/** Hard upper bound on configurable clock skew to prevent replay windows. */
export const MAX_CLOCK_SKEW_SECONDS = 300;

/** Default maximum accepted JWT lifetime (1 hour). */
export const DEFAULT_MAX_JWT_LIFETIME_SECONDS = 3600;

/** Default tolerated clock skew (30 seconds). */
export const DEFAULT_CLOCK_SKEW_SECONDS = 30;

/**
 * CSRF / Origin configuration for cookie-authenticated sessions.
 */
export interface CsrfConfig {
  /**
   * Cookie name carrying the double-submit CSRF token. Defaults to
   * `lumen_csrf`.
   */
  cookieName?: string;
  /**
   * Header name carrying the CSRF token for state-changing requests. Defaults
   * to `x-csrf-token`.
   */
  headerName?: string;
  /**
   * Allowlist of trusted origins (e.g. `https://app.example.com`). When empty,
   * Origin/Referer checks are skipped and only the CSRF token is enforced.
   */
  trustedOrigins?: string[];
  /**
   * When true (default), state-changing cookie-authenticated requests must
   * carry a valid CSRF token and a trusted Origin/Referer.
   */
  enabled?: boolean;
}

export interface AuthMiddlewareOpts {
  apiKey?: string;
  /**
   * Legacy single HS256 secret. Retained for backwards compatibility; when
   * `jwtKeySet` is provided it takes precedence.
   */
  jwtSecret?: string;
  /** Rotation-aware JWT key set (kid support, lifetime and skew bounds). */
  jwtKeySet?: JwtKeySet;
  tenantStore?: TenantStore;
  /** Tenant-scoped network registry; falls back to legacy env config. */
  networkRegistry?: NetworkRegistry;
  /** Explicit legacy fallback network config (defaults to env-derived). */
  fallbackNetwork?: NetworkConfig;
  /**
   * Pinned JWT signing algorithm accepted during verification. Defaults to
   * `"HS256"` (backwards compatible). Tokens whose header `alg` does not match
   * this value — including `"none"` — are rejected.
   */
  jwtAlgorithm?: JwtAlgorithm;
}

/**
 * Signing algorithms accepted for JWT verification. Only HMAC-SHA256 is
 * supported today; the union is intentionally narrow so `"none"` and other
 * unverified algorithms can never be configured.
 */
export type JwtAlgorithm = "HS256";

/** Default pinned JWT signing algorithm. */
export const DEFAULT_JWT_ALGORITHM: JwtAlgorithm = "HS256";

/**
 * Hash a presented API key with SHA-256 (hex) for lookup against stored hashes.
 */
export function hashApiKey(apiKey: string): string {
  return createHash("sha256").update(apiKey).digest("hex");
}

/**
 * A single named API key belonging to a tenant. Only the salted hash is ever
 * persisted; the plaintext key is returned once at creation time and never
 * stored.
 */
export interface TenantApiKey {
  /** Stable key id, safe to log and to reference in audit entries. */
  id: string;
  /** Human-readable label, e.g. "ci-deploy" or "mobile-app". */
  label: string;
  /** Salted hash of the key material (see {@link hashApiKeyWithSalt}). */
  keyHash: string;
  /** Salt used to derive {@link keyHash}. */
  salt: string;
  createdAt: string;
  /** ISO timestamp of the last successful authentication, if any. */
  lastUsedAt?: string;
  /** ISO timestamp after which the key is rejected, if set. */
  expiresAt?: string;
  /** Soft-revocation flag; revoked keys never authenticate. */
  revokedAt?: string;
}

/**
 * Derive a salted hash for an API key. The salt is stored alongside the hash;
 * the plaintext key is never persisted.
 */
export function hashApiKeyWithSalt(apiKey: string, salt: string): string {
  return createHash("sha256").update(`${salt}:${apiKey}`).digest("hex");
}

/**
 * Generate a new named API key for a tenant. Returns the plaintext key (to be
 * shown to the caller exactly once) plus the record to persist.
 */
export function createTenantApiKey(
  label: string,
  opts: { id?: string; now?: Date; expiresAt?: Date } = {},
): { plaintext: string; record: TenantApiKey } {
  const now = opts.now ?? new Date();
  const salt = randomBytes(16).toString("hex");
  const plaintext = `lmn_${randomBytes(24).toString("base64url")}`;
  return {
    plaintext,
    record: {
      id: opts.id ?? randomUUID(),
      label,
      keyHash: hashApiKeyWithSalt(plaintext, salt),
      salt,
      createdAt: now.toISOString(),
      expiresAt: opts.expiresAt?.toISOString(),
    },
  };
}

/**
 * Verify a presented plaintext key against a stored key record. Uses a
 * constant-time comparison and rejects revoked or expired keys.
 */
export function verifyTenantApiKey(
  apiKey: string,
  record: Pick<TenantApiKey, "keyHash" | "salt" | "expiresAt" | "revokedAt">,
  now: Date = new Date(),
): boolean {
  if (record.revokedAt) {
    return false;
  }
  if (record.expiresAt && new Date(record.expiresAt).getTime() <= now.getTime()) {
    return false;
  }
  return safeEqual(hashApiKeyWithSalt(apiKey, record.salt), record.keyHash);
}

function extractOriginHost(origin: string | undefined): string | undefined {
  if (!origin) {
    return undefined;
  }
  try {
    return new URL(origin).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

function isDomainAllowed(origin: string | undefined, allowedDomains: string[]): boolean {
  if (allowedDomains.length === 0) {
    return true;
  }
  const host = extractOriginHost(origin);
  if (!host) {
    return false;
  }
  return allowedDomains.some((domain) => {
    const normalized = domain.toLowerCase().trim();
    if (normalized.startsWith("*.")) {
      const suffix = normalized.slice(1); // ".example.com"
      return host.endsWith(suffix) || host === normalized.slice(2);
    }
    return host === normalized;
  });
}

interface JwtPayload {
  sub?: string;
  id?: string;
  role?: string;
  exp?: number;
  nbf?: number;
  iat?: number;
  [key: string]: unknown;
}

interface JwtHeader {
  alg?: string;
  typ?: string;
  kid?: string;
}

const VALID_ROLES: ReadonlySet<Role> = new Set<Role>(["admin", "operator", "auditor"]);

function base64UrlDecode(input: string): Buffer {
  const pad = input.length % 4 === 0 ? "" : "=".repeat(4 - (input.length % 4));
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/") + pad;
  return Buffer.from(normalized, "base64");
}

function base64UrlEncode(buf: Buffer): string {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

interface VerifyJwtOpts {
  maxLifetimeSeconds?: number;
  clockSkewSeconds?: number;
  now?: number;
}

function clampClockSkew(skew: number | undefined): number {
  if (typeof skew !== "number" || !Number.isFinite(skew) || skew < 0) {
    return DEFAULT_CLOCK_SKEW_SECONDS;
  }
  return Math.min(Math.floor(skew), MAX_CLOCK_SKEW_SECONDS);
}

function resolveMaxLifetime(max: number | undefined): number {
  if (typeof max !== "number" || !Number.isFinite(max) || max <= 0) {
    return DEFAULT_MAX_JWT_LIFETIME_SECONDS;
  }
  return Math.floor(max);
}

/**
 * Verify a JWT and return its decoded payload, or null if invalid.
 *
 * The accepted signing algorithm is pinned via `algorithm` (defaults to
 * `"HS256"`). Tokens whose header `alg` is missing, `"none"`, or otherwise
 * mismatched are rejected before any signature work is performed.
 */
function verifyJwt(
  token: string,
  secret: string,
  algorithm: JwtAlgorithm = DEFAULT_JWT_ALGORITHM,
): JwtPayload | null {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [headerB64, payloadB64, signatureB64] = parts;

  let header: JwtHeader;
  try {
    header = JSON.parse(base64UrlDecode(headerB64).toString("utf8"));
  } catch {
    return null;
  }

  if (!header || typeof header.alg !== "string" || header.alg !== algorithm) {
    return null;
  }

  const expectedSig = base64UrlEncode(
    createHmac("sha256", secret).update(`${headerB64}.${payloadB64}`).digest(),
  );

  if (!safeEqual(expectedSig, signatureB64)) {
    return null;
  }

  let payload: JwtPayload;
  try {
    payload = JSON.parse(base64UrlDecode(payloadB64).toString("utf8"));
  } catch {
    return null;
  }

  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const skew = clampClockSkew(opts.clockSkewSeconds);
  const maxLifetime = resolveMaxLifetime(opts.maxLifetimeSeconds);

  if (typeof payload.exp === "number") {
    // Allow bounded skew past expiry.
    if (now >= payload.exp + skew) {
      return null;
    }
  }
  if (typeof payload.nbf === "number") {
    // Allow bounded skew before not-before.
    if (now + skew < payload.nbf) {
      return null;
    }
  }
  if (typeof payload.iat === "number") {
    // Reject tokens issued in the future beyond the allowed skew.
    if (payload.iat > now + skew) {
      return null;
    }
    if (typeof payload.exp === "number" && payload.exp - payload.iat > maxLifetime) {
      return null;
    }
  } else if (typeof payload.exp === "number" && payload.exp - now > maxLifetime + skew) {
    // Without `iat`, bound the remaining lifetime to prevent unbounded tokens.
    return null;
  }

  return payload;
}

/**
 * Verify an HS256 JWT against a key set, selecting the key by `kid` when
 * present and falling back to all active keys otherwise.
 */
function verifyJwtWithKeySet(token: string, keySet: JwtKeySet): JwtPayload | null {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return null;
  }
  const [headerB64] = parts;

  let header: JwtHeader;
  try {
    header = JSON.parse(base64UrlDecode(headerB64).toString("utf8"));
  } catch {
    return null;
  }
  if (!header || header.alg !== "HS256") {
    return null;
  }

  const nowIso = new Date().toISOString();
  const activeKeys = keySet.keys.filter(
    (k) => !k.retiredAt || new Date(k.retiredAt).toISOString() > nowIso,
  );

  const candidates = header.kid
    ? activeKeys.filter((k) => k.kid === header.kid)
    : activeKeys;

  const verifyOpts: VerifyJwtOpts = {
    maxLifetimeSeconds: keySet.maxLifetimeSeconds,
    clockSkewSeconds: keySet.clockSkewSeconds,
  };

  for (const key of candidates) {
    const payload = verifyJwtWithSecret(token, key.secret, verifyOpts);
    if (payload) {
      return payload;
    }
  }
  return null;
}

/**
 * Verify an HS256 JWT and return its decoded payload, or null if invalid.
 */
function verifyJwt(token: string, secret: string): JwtPayload | null {
  return verifyJwtWithSecret(token, secret);
}

function extractUser(payload: JwtPayload): AuthUser | null {
  const id = typeof payload.sub === "string" ? payload.sub : typeof payload.id === "string" ? payload.id : undefined;
  const role = typeof payload.role === "string" ? (payload.role as Role) : undefined;

  if (!id || !role || !VALID_ROLES.has(role)) {
    return null;
  }

  return { id, role };
}

function looksLikeJwt(token: string): boolean {
  return token.split(".").length === 3;
}

const SAFE_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) {
    return out;
  }
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) {
      continue;
    }
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (name) {
      try {
        out[name] = decodeURIComponent(value);
      } catch {
        out[name] = value;
      }
    }
  }
  return out;
}

function normalizeOrigin(origin: string): string | undefined {
  try {
    const url = new URL(origin);
    return url.origin.toLowerCase();
  } catch {
    return undefined;
  }
}

function isTrustedOrigin(
  req: Request,
  trustedOrigins: string[],
): boolean {
  if (trustedOrigins.length === 0) {
    return true;
  }
  const allowed = trustedOrigins
    .map((o) => normalizeOrigin(o))
    .filter((o): o is string => Boolean(o));

  const originHeader = req.headers.origin as string | undefined;
  if (originHeader) {
    const normalized = normalizeOrigin(originHeader);
    return Boolean(normalized && allowed.includes(normalized));
  }

  const referer = req.headers.referer as string | undefined;
  if (referer) {
    const normalized = normalizeOrigin(referer);
    return Boolean(normalized && allowed.includes(normalized));
  }

  return false;
}

/**
 * Enforce CSRF and Origin/Referer checks for cookie-authenticated sessions.
 * Safe methods (GET/HEAD/OPTIONS) bypass the check. State-changing requests
 * must present a CSRF token (double-submit cookie or header) matching the
 * configured cookie, and an Origin/Referer within the trusted allowlist.
 */
function enforceCsrf(
  req: Request,
  config: CsrfConfig,
): ValidationError | null {
  if (config.enabled === false) {
    return null;
  }
  const method = (req.method || "GET").toUpperCase();
  if (SAFE_METHODS.has(method)) {
    return null;
  }

  const cookieName = config.cookieName || "lumen_csrf";
  const headerName = (config.headerName || "x-csrf-token").toLowerCase();
  const cookies = parseCookies(req.headers.cookie as string | undefined);
  const cookieToken = cookies[cookieName];

  const headerTokenRaw = req.headers[headerName];
  const headerToken = Array.isArray(headerTokenRaw)
    ? headerTokenRaw[0]
    : headerTokenRaw;

  if (!cookieToken || !headerToken || !safeEqual(cookieToken, headerToken)) {
    return new ValidationError(
      "Forbidden: Invalid or missing CSRF token",
      undefined,
      403,
    );
  }

  const trustedOrigins = config.trustedOrigins || [];
  if (!isTrustedOrigin(req, trustedOrigins)) {
    return new ValidationError(
      "Forbidden: Origin not allowed",
      undefined,
      403,
    );
  }

  return null;
}

export function apiKeyAuth(opts: AuthMiddlewareOpts = {}) {
  return (req: Request, _res: Response, next: NextFunction) => {
    const expectedKey = opts.apiKey || process.env.LUMEN_API_KEY;
    const jwtSecret = opts.jwtSecret || process.env.LUMEN_JWT_SECRET;
    const jwtKeySet = opts.jwtKeySet;
    const tenantStore = opts.tenantStore;

    const headerKey = req.headers["x-api-key"] as string | undefined;
    const authHeader = req.headers.authorization;
    const bearerKey =
      authHeader && authHeader.startsWith("Bearer ")
        ? authHeader.substring(7)
        : undefined;

    // Attempt JWT verification when a bearer token is present and a secret is configured.
    if (bearerKey && jwtSecret && looksLikeJwt(bearerKey)) {
      const payload = verifyJwt(bearerKey, jwtSecret, opts.jwtAlgorithm ?? DEFAULT_JWT_ALGORITHM);
      if (payload) {
        const user = extractUser(payload);
        if (user) {
          req.user = user;
          return next();
        }
      }
      // Invalid JWT: fall through to API-key checks (if any) or reject below.
    }

    // Cookie-authenticated sessions must pass CSRF and Origin/Referer checks
    // for state-changing requests.
    const hasSessionCookie = Boolean(req.headers.cookie);
    if (hasSessionCookie) {
      const csrfConfig: CsrfConfig = {
        ...(opts.csrf || {}),
        trustedOrigins: opts.csrf?.trustedOrigins || opts.trustedOrigins || [],
      };
      const csrfError = enforceCsrf(req, csrfConfig);
      if (csrfError) {
        return next(csrfError);
      }
    }

    const providedKey = headerKey || bearerKey;

    // Tenant-aware authentication takes precedence when a store is configured.
    if (tenantStore) {
      if (!providedKey) {
        return next(
          new ValidationError("Unauthorized: Invalid or missing API key", undefined, 401),
        );
      }

      const tenant = tenantStore.findByApiKeyHash(hashApiKey(providedKey));
      if (!tenant) {
        return next(
          new ValidationError("Unauthorized: Invalid or missing API key", undefined, 401),
        );
      }

      const origin = req.headers.origin as string | undefined;
      if (!isDomainAllowed(origin, tenant.allowedDomains)) {
        return next(
          new ValidationError("Forbidden: Origin not allowed for this tenant", undefined, 403),
        );
      }

      req.tenant = tenant;
      // Resolve the tenant's network config and attach it to the request so
      // downstream handlers never fall back to a global/other-tenant network.
      req.networkConfig = resolveNetworkConfig(tenant, {
        registry: opts.networkRegistry,
        fallback: opts.fallbackNetwork,
      });
      return next();
    }

    // If no API key configured in server environment/options, pass through
    if (!expectedKey) {
      return next();
    }

    if (!providedKey || providedKey !== expectedKey) {
      return next(
        new ValidationError("Unauthorized: Invalid or missing API key", undefined, 401),
      );
    }

    next();
  };
}

/**
 * Options for {@link requireWalletAuthorization}.
 */
export interface WalletAuthorizationOpts {
  /**
   * Name of the route parameter holding the wallet address. Defaults to
   * `"wallet"`. The value is read from `req.params[param]`.
   */
  param?: string;
  /**
   * Optional resolver mapping the authenticated principal to the wallet
   * addresses it is authorized to act on. When omitted, the middleware falls
   * back to the tenant's own wallet binding (`req.tenant.id` matching the
   * wallet address) and, failing that, rejects the request.
   */
  resolveWallets?: (req: Request) => readonly string[] | undefined;
  /**
   * When true (default), an unauthenticated request (no `req.user` and no
   * `req.tenant`) is rejected with 401. When false, unauthenticated requests
   * pass through so the route can apply its own policy.
   */
  requireAuth?: boolean;
}

/**
 * Extract the wallet address targeted by the request from the configured
 * route parameter.
 */
function extractWalletAddress(req: Request, param: string): string | undefined {
  const params = (req.params ?? {}) as Record<string, unknown>;
  const raw = params[param];
  if (typeof raw !== "string") {
    return undefined;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Per-wallet authorization middleware.
 *
 * Ensures the authenticated principal is allowed to act on the wallet address
 * named in the route (default param `wallet`). Failure semantics:
 *
 * - Missing/empty wallet parameter → 400 (`ValidationError`).
 * - Unauthenticated request (no `req.user` and no `req.tenant`) → 401, unless
 *   `requireAuth` is explicitly `false`.
 * - Authenticated principal not authorized for the wallet → 403.
 *
 * Authorization sources, in order:
 * 1. `opts.resolveWallets(req)` when provided.
 * 2. `req.tenant.id` when it equals the wallet address (tenant-bound wallet).
 * 3. `req.user.id` when it equals the wallet address (self-owned wallet).
 */
export function requireWalletAuthorization(opts: WalletAuthorizationOpts = {}) {
  const param = opts.param ?? "wallet";
  const requireAuth = opts.requireAuth ?? true;

  return (req: Request, _res: Response, next: NextFunction) => {
    const wallet = extractWalletAddress(req, param);
    if (!wallet) {
      return next(
        new ValidationError(`Bad Request: missing wallet parameter '${param}'`, undefined, 400),
      );
    }

    const principal = req.user ?? req.tenant;
    if (!principal) {
      if (!requireAuth) {
        return next();
      }
      return next(
        new ValidationError("Unauthorized: authentication required for wallet access", undefined, 401),
      );
    }

    const resolved = opts.resolveWallets?.(req);
    const allowed: readonly string[] = resolved ?? [req.tenant?.id, req.user?.id].filter(
      (v): v is string => typeof v === "string" && v.length > 0,
    );

    if (!allowed.includes(wallet)) {
      return next(
        new ValidationError("Forbidden: not authorized for this wallet", undefined, 403),
      );
    }

    return next();
  };
}

function startOfNextMonthUtc(now: Date = new Date()): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1, 0, 0, 0, 0));
}

/**
 * Enforce the tenant's monthly gas quota. Returns 429 with descriptive
 * rate-limit headers when the quota is exhausted.
 */
export function tenantQuota(opts: { tenantStore?: TenantStore } = {}) {
  return (req: Request, res: Response, next: NextFunction) => {
    const tenant = req.tenant;
    if (!tenant) {
      return next();
    }

    const store = opts.tenantStore;
    const current = (store && store.get(tenant.id)) || tenant;
    const limit = current.monthlyGasQuotaXlm;
    const used = current.monthlyGasUsedXlm;
    const remaining = Math.max(0, limit - used);
    const reset = Math.floor(startOfNextMonthUtc().getTime() / 1000);

    res.setHeader("X-RateLimit-Limit", String(limit));
    res.setHeader("X-RateLimit-Remaining", String(remaining));
    res.setHeader("X-RateLimit-Reset", String(reset));

    if (used >= limit) {
      const retryAfter = Math.max(1, reset - Math.floor(Date.now() / 1000));
      res.setHeader("Retry-After", String(retryAfter));
      return next(
        new ValidationError(
          `Too Many Requests: monthly gas quota of ${limit} XLM exhausted for tenant ${current.id}`,
          undefined,
          429,
        ),
      );
    }

    next();
  };
}