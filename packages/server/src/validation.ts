import { Networks, StrKey, TransactionBuilder } from "@stellar/stellar-sdk";
import { z } from "zod";

/**
 * Maximum number of operations allowed in a single submitted transaction.
 *
 * Stellar's protocol limit is 100 operations per transaction. This default is
 * used when no explicit limit is configured; callers may lower it (but should
 * not raise it above the protocol limit).
 */
export const DEFAULT_MAX_OPERATIONS_PER_TRANSACTION = 100;

/**
 * Resolve the effective maximum operation count for submitted transactions.
 * Falls back to {@link DEFAULT_MAX_OPERATIONS_PER_TRANSACTION} when the
 * configured value is undefined or not a positive integer.
 */
export function resolveMaxOperationsPerTransaction(configured?: number): number {
  if (
    configured !== undefined &&
    Number.isInteger(configured) &&
    configured > 0
  ) {
    return configured;
  }
  return DEFAULT_MAX_OPERATIONS_PER_TRANSACTION;
}

/**
 * Count the operations in a base64-encoded Stellar transaction envelope.
 *
 * Returns `null` when the XDR cannot be parsed as a transaction envelope so
 * callers can surface a clear validation error instead of throwing.
 */
export function countTransactionOperations(xdr: string): number | null {
  try {
    const tx = TransactionBuilder.fromXDR(xdr, Networks.TESTNET);
    return tx.operations.length;
  } catch {
    return null;
  }
}

/**
 * Build a Zod refinement that enforces the maximum operation count on a
 * base64-encoded transaction envelope.
 *
 * Failure semantics:
 *   - Unparseable XDR is rejected with a clear message.
 *   - Transactions with more than `maxOperations` operations are rejected.
 */
function maxOperationsRefinement(maxOperations: number) {
  return (val: string): boolean => {
    const count = countTransactionOperations(val);
    if (count === null) {
      return false;
    }
    return count <= maxOperations;
  };
}

function maxOperationsMessage(maxOperations: number): string {
  return `transaction exceeds the maximum of ${maxOperations} operations`;
}

/**
 * Schema for a cosign approval request.
 *
 * - `xdr`: base64-encoded transaction envelope. Must parse as a Stellar
 *   transaction and contain no more than the configured maximum number of
 *   operations (default: 100, the Stellar protocol limit).
 * - `walletAddress`: Stellar public key of the signing wallet.
 * - `transactionHash`: 64-character hex hash of the transaction being
 *   approved. Approvals are bound to this hash so a signature cannot be
 *   replayed against a different transaction.
 * - `networkPassphrase`: canonical Stellar network passphrase the approval is
 *   bound to. Approvals are network-scoped so a signature cannot be replayed
 *   across networks.
 * - `ip` / `country`: optional request metadata.
 *
 * Failure semantics: requests missing `transactionHash` or
 * `networkPassphrase`, carrying a malformed hash, an unknown network
 * passphrase, unparseable XDR, or too many operations are rejected.
 */
export function createCosignRequestSchema(maxOperations?: number) {
  const limit = resolveMaxOperationsPerTransaction(maxOperations);
  return z.object({
    xdr: z
      .string()
      .min(1, "xdr is required")
      .refine(maxOperationsRefinement(limit), {
        message: maxOperationsMessage(limit),
      }),
    walletAddress: z.string().refine((val) => StrKey.isValidEd25519PublicKey(val), {
      message: "walletAddress must be a valid Stellar public key",
    }),
    transactionHash: z
      .string()
      .regex(/^[0-9a-fA-F]{64}$/, "transactionHash must be a 64-character hex string"),
    networkPassphrase: z
      .string()
      .refine(
        (val) => (Object.values(STELLAR_NETWORKS) as string[]).includes(val),
        {
          message: `networkPassphrase must be one of: ${Object.values(STELLAR_NETWORKS).join(", ")}`,
        },
      ),
    ip: z.string().min(1, "ip must not be empty").optional(),
    country: z.string().min(1, "country must not be empty").optional(),
  });
}

export const CosignRequestSchema = createCosignRequestSchema();

export function createCosignBatchRequestSchema(maxOperations?: number) {
  return z.object({
    transactions: z
      .array(createCosignRequestSchema(maxOperations))
      .min(1, "At least one transaction is required")
      .max(50, "A batch may contain at most 50 transactions"),
  });
}

export const CosignBatchRequestSchema = createCosignBatchRequestSchema();

/**
 * Schema for a cosign auth-entry approval request.
 *
 * - `entryXdr`: base64-encoded Soroban authorization entry.
 * - `walletAddress`: Stellar public key of the signing wallet.
 * - `validUntilLedgerSeq`: positive integer ledger sequence.
 * - `transactionHash`: 64-character hex hash of the transaction the auth
 *   entry belongs to. Approvals are bound to this hash.
 * - `networkPassphrase`: canonical Stellar network passphrase the approval is
 *   bound to.
 *
 * Failure semantics: requests missing `transactionHash` or
 * `networkPassphrase`, carrying a malformed hash, or an unknown network
 * passphrase are rejected.
 */
export function createCosignAuthEntryRequestSchema() {
  return z.object({
    entryXdr: z.string().min(1, "entryXdr is required"),
    walletAddress: z.string().refine((val) => StrKey.isValidEd25519PublicKey(val), {
      message: "walletAddress must be a valid Stellar public key",
    }),
    validUntilLedgerSeq: z.number().int().positive("validUntilLedgerSeq must be a positive integer"),
    transactionHash: z
      .string()
      .regex(/^[0-9a-fA-F]{64}$/, "transactionHash must be a 64-character hex string"),
    networkPassphrase: z
      .string()
      .refine(
        (val) => (Object.values(STELLAR_NETWORKS) as string[]).includes(val),
        {
          message: `networkPassphrase must be one of: ${Object.values(STELLAR_NETWORKS).join(", ")}`,
        },
      ),
  });
}

export const CosignAuthEntryRequestSchema = createCosignAuthEntryRequestSchema();

/**
 * Schema for a fee-bump submission request.
 *
 * - `xdr`: base64-encoded fee-bump transaction envelope. Must parse as a
 *   Stellar transaction and contain no more than the configured maximum number
 *   of operations (default: 100, the Stellar protocol limit).
 *
 * Failure semantics: unparseable XDR or transactions exceeding the maximum
 * operation count are rejected.
 */
export function createFeeBumpRequestSchema(maxOperations?: number) {
  const limit = resolveMaxOperationsPerTransaction(maxOperations);
  return z.object({
    xdr: z
      .string()
      .min(1, "xdr is required")
      .refine(maxOperationsRefinement(limit), {
        message: maxOperationsMessage(limit),
      }),
  });
}

export const FeeBumpRequestSchema = createFeeBumpRequestSchema();

/**
 * Destination memo requirement for payment policies (#652).
 *
 * - `required`: when true, a destination memo must be present on the payment.
 * - `type`: optional memo type restriction (e.g. "text", "id", "hash").
 * - `pattern`: optional regular expression the memo must match.
 * - `maxLength`: optional maximum memo length (1..64).
 */
export const MEMO_TYPES = ["text", "id", "hash", "return"] as const;
export type MemoType = (typeof MEMO_TYPES)[number];

export const MEMO_MAX_LENGTH_LIMIT = 64;

const MemoRequirementSchema = z.object({
  required: z.boolean(),
  type: z
    .enum(MEMO_TYPES, {
      message: `memoRequirement.type must be one of: ${MEMO_TYPES.join(", ")}`,
    })
    .optional(),
  pattern: z
    .string()
    .min(1, "memoRequirement.pattern must not be empty")
    .refine(
      (val) => {
        try {
          new RegExp(val);
          return true;
        } catch {
          return false;
        }
      },
      { message: "memoRequirement.pattern must be a valid regular expression" },
    )
    .optional(),
  maxLength: z
    .number()
    .int("memoRequirement.maxLength must be an integer")
    .positive("memoRequirement.maxLength must be a positive integer")
    .max(
      MEMO_MAX_LENGTH_LIMIT,
      `memoRequirement.maxLength must be at most ${MEMO_MAX_LENGTH_LIMIT}`,
    )
    .optional(),
});

export type MemoRequirement = z.infer<typeof MemoRequirementSchema>;

const SpendLimitSchema = z.object({
  type: z.literal("spend_limit"),
  asset: z.string().min(1, "asset is required"),
  maxPerTx: z.string().regex(/^[0-9]+(?:\.[0-9]+)?$/, "maxPerTx must be a decimal string"),
  maxDaily: z.string().regex(/^[0-9]+(?:\.[0-9]+)?$/, "maxDaily must be a decimal string"),
  memoRequirement: MemoRequirementSchema.optional(),
});

const VelocityRuleSchema = z.object({
  type: z.literal("velocity"),
  maxTransactions: z.number().int().positive("maxTransactions must be a positive integer"),
  windowMinutes: z.number().int().positive("windowMinutes must be a positive integer"),
});

const AllowlistRuleSchema = z.object({
  type: z.literal("allowlist"),
  destinations: z
    .array(z.string().startsWith("G", "destination must be a valid Stellar public key"))
    .min(1, "At least one destination is required"),
});

const BlocklistRuleSchema = z.object({
  type: z.literal("blocklist"),
  destinations: z
    .array(z.string().startsWith("G", "destination must be a valid Stellar public key"))
    .min(1, "At least one destination is required"),
});

const AssetIssuerSchema = z
  .string()
  .refine((val) => StrKey.isValidEd25519PublicKey(val), {
    message: "issuer must be a valid Stellar public key",
  });

const AssetAllowlistRuleSchema = z.object({
  type: z.literal("asset_allowlist"),
  assets: z
    .array(z.string().min(1, "asset must not be empty"))
    .min(1, "At least one asset is required"),
  allowedIssuers: z
    .array(AssetIssuerSchema)
    .min(1, "At least one allowed issuer is required when provided")
    .optional(),
  deniedIssuers: z
    .array(AssetIssuerSchema)
    .min(1, "At least one denied issuer is required when provided")
    .optional(),
});

const MaxOperationsRuleSchema = z.object({
  type: z.literal("max_operations"),
  maxOperations: z.number().int().positive("maxOperations must be a positive integer"),
});

const FeeLimitRuleSchema = z.object({
  type: z.literal("fee_limit"),
  maxFeeStroops: z.number().int().positive("maxFeeStroops must be a positive integer"),
  memoRequirement: MemoRequirementSchema.optional(),
});

const ContractAllowlistRuleSchema = z.object({
  type: z.literal("contract_allowlist"),
  allowedContracts: z
    .array(
      z.object({
        contractId: z.string().min(1, "contractId is required"),
        methods: z.array(z.string().min(1)).optional(),
      }),
    )
    .min(1, "At least one contract must be specified"),
});

const PolicyRuleSchema = z.discriminatedUnion("type", [
  SpendLimitSchema,
  VelocityRuleSchema,
  AllowlistRuleSchema,
  BlocklistRuleSchema,
  AssetAllowlistRuleSchema,
  MaxOperationsRuleSchema,
  FeeLimitRuleSchema,
  ContractAllowlistRuleSchema,
]);

const IsoDateTimeSchema = z
  .string()
  .refine((val) => !Number.isNaN(Date.parse(val)), {
    message: "must be a valid ISO 8601 datetime",
  });

export const PolicyRequestSchema = z
  .object({
    walletId: z.string().regex(/^G[A-Z2-7]{55}$/, "walletId must be a valid Stellar public key"),
    rules: z.array(PolicyRuleSchema).min(1, "At least one rule is required"),
    activationAt: IsoDateTimeSchema.optional(),
    expiresAt: IsoDateTimeSchema.optional(),
    parentId: z.string().min(1, "parentId must not be empty").optional(),
    overrides: z
      .array(z.string().min(1, "override must not be empty"))
      .min(1, "At least one override is required when provided")
      .optional(),
  })
  .refine(
    (data) => {
      if (data.activationAt === undefined || data.expiresAt === undefined) {
        return true;
      }
      return Date.parse(data.expiresAt) > Date.parse(data.activationAt);
    },
    {
      message: "expiresAt must be after activationAt",
      path: ["expiresAt"],
    },
  );

export type CosignRequest = z.infer<typeof CosignRequestSchema>;
export type CosignBatchRequest = z.infer<typeof CosignBatchRequestSchema>;
export type CosignAuthEntryRequest = z.infer<typeof CosignAuthEntryRequestSchema>;
export type FeeBumpRequest = z.infer<typeof FeeBumpRequestSchema>;
export type PolicyRequest = z.infer<typeof PolicyRequestSchema>;

/**
 * Schema for POST /policies/dry-run — evaluate a proposed policy against a
 * sample transaction without persisting anything (#642).
 *
 * - `policy`: the proposed policy definition (same shape as `PolicyRequestSchema`).
 * - `transaction`: the sample transaction to evaluate the policy against.
 *   `xdr` is required; `walletAddress` is optional and defaults to the policy's
 *   `walletId` when omitted.
 * - `includeRuleDecisions`: optional boolean (default true) controlling whether
 *   per-rule decisions are included in the response.
 */
export const PolicyDryRunRequestSchema = z.object({
  policy: PolicyRequestSchema,
  transaction: z.object({
    xdr: z.string().min(1, "transaction.xdr is required"),
    walletAddress: z
      .string()
      .refine((val) => StrKey.isValidEd25519PublicKey(val), {
        message: "transaction.walletAddress must be a valid Stellar public key",
      })
      .optional(),
    ip: z.string().min(1, "transaction.ip must not be empty").optional(),
    country: z.string().min(1, "transaction.country must not be empty").optional(),
  }),
  includeRuleDecisions: z.boolean().optional(),
});

export type PolicyDryRunRequest = z.infer<typeof PolicyDryRunRequestSchema>;

/**
 * Maximum length of a policy version identifier (e.g. "v1", "2024-01-01T00:00:00Z").
 */
export const POLICY_VERSION_MAX_LENGTH = 64;

/**
 * Policy version identifier: non-empty, bounded, and restricted to a safe
 * character set so it can be used in URLs and storage keys.
 */
export const PolicyVersionSchema = z
  .string()
  .min(1, "version is required")
  .max(POLICY_VERSION_MAX_LENGTH, `version must be at most ${POLICY_VERSION_MAX_LENGTH} characters`)
  .regex(
    /^[a-zA-Z0-9._:-]+$/,
    "version may only contain letters, digits, '.', '_', ':' and '-'",
  );

export type PolicyVersion = z.infer<typeof PolicyVersionSchema>;

/**
 * Schema for policy version path params (e.g. GET /policies/:id/versions/:version).
 */
export const PolicyVersionParamsSchema = z.object({
  id: z.string().min(1, "id is required"),
  version: PolicyVersionSchema,
});

export type PolicyVersionParams = z.infer<typeof PolicyVersionParamsSchema>;

/**
 * Schema for GET /policies/:id/versions — optional result limit.
 */
export const POLICY_VERSIONS_DEFAULT_LIMIT = 50;
export const POLICY_VERSIONS_MAX_LIMIT = 200;

export const PolicyVersionsQuerySchema = z.object({
  limit: z
    .union([z.string(), z.number()])
    .transform((val) => (typeof val === "string" ? Number(val) : val))
    .refine((val) => Number.isInteger(val) && val > 0, {
      message: "limit must be a positive integer",
    })
    .refine((val) => val <= POLICY_VERSIONS_MAX_LIMIT, {
      message: `limit must be at most ${POLICY_VERSIONS_MAX_LIMIT}`,
    })
    .optional(),
});

export type PolicyVersionsQuery = z.infer<typeof PolicyVersionsQuerySchema>;

/**
 * Schema for POST /policies/:id/preview — preview the impact of a proposed
 * policy change without persisting it (#644).
 *
 * - `proposedPolicy`: the proposed policy definition. Must be a valid policy
 *   (same validation as `PolicyRequestSchema`).
 * - `sampleTransactions`: optional list of sample transactions used to compute
 *   the impact summary. Bounded to keep previews cheap.
 * - `includeRuleDecisions`: optional boolean (default true).
 */
export const POLICY_PREVIEW_MAX_SAMPLE_TRANSACTIONS = 25;

export const PolicyPreviewRequestSchema = z.object({
  proposedPolicy: PolicyRequestSchema,
  sampleTransactions: z
    .array(
      z.object({
        xdr: z.string().min(1, "sample transaction xdr is required"),
        walletAddress: z
          .string()
          .refine((val) => StrKey.isValidEd25519PublicKey(val), {
            message: "sample transaction walletAddress must be a valid Stellar public key",
          })
          .optional(),
        ip: z.string().min(1, "sample transaction ip must not be empty").optional(),
        country: z.string().min(1, "sample transaction country must not be empty").optional(),
      }),
    )
    .max(
      POLICY_PREVIEW_MAX_SAMPLE_TRANSACTIONS,
      `sampleTransactions may contain at most ${POLICY_PREVIEW_MAX_SAMPLE_TRANSACTIONS} entries`,
    )
    .optional(),
  includeRuleDecisions: z.boolean().optional(),
});

export type PolicyPreviewRequest = z.infer<typeof PolicyPreviewRequestSchema>;

/**
 * Schema for policy id path params (e.g. GET /policies/:id).
 */
export const PolicyIdParamsSchema = z.object({
  id: z.string().min(1, "id is required"),
});

export type PolicyIdParams = z.infer<typeof PolicyIdParamsSchema>;

export const WebhookRequestSchema = z.object({
  id: z.string().optional(),
  url: z.string().url("url must be a valid URL"),
  secret: z.string().min(1, "secret is required"),
  events: z.array(z.string().min(1)).min(1, "at least one event is required"),
  enabled: z.boolean().optional(),
});

export type WebhookRequest = z.infer<typeof WebhookRequestSchema>;

/**
 * Schema for PATCH /webhooks/:id — all fields are optional.
 * At least one field must be present.
 */
export const WebhookPatchSchema = z
  .object({
    url: z.string().url("url must be a valid URL").optional(),
    events: z.array(z.string().min(1)).min(1, "at least one event is required").optional(),
    enabled: z.boolean().optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field (url, events, or enabled) must be provided",
  });

export type WebhookPatch = z.infer<typeof WebhookPatchSchema>;

/**
 * Maximum serialized size (in bytes) of a wallet's `metadata` object.
 */
export const WALLET_METADATA_MAX_BYTES = 4096;

/**
 * Schema for PATCH /wallets/:address — all fields are optional.
 * At least one field must be present.
 */
export const WalletPatchSchema = z
  .object({
    label: z
      .string()
      .max(128, "label must be at most 128 characters")
      .optional(),
    tags: z
      .array(
        z
          .string()
          .min(1, "tag must not be empty")
          .max(64, "tag must be at most 64 characters")
          .regex(
            /^[a-zA-Z0-9._:-]+$/,
            "tag may only contain letters, digits, '.', '_', ':' and '-'",
          ),
      )
      .max(20, "at most 20 tags are allowed")
      .optional(),
    metadata: z
      .record(z.string(), z.unknown())
      .refine(
        (val) => Buffer.byteLength(JSON.stringify(val), "utf8") <= WALLET_METADATA_MAX_BYTES,
        {
          message: `metadata must be at most ${WALLET_METADATA_MAX_BYTES} bytes when serialized`,
        },
      )
      .optional(),
  })
  .refine((data) => Object.keys(data).length > 0, {
    message: "At least one field (label, tags, or metadata) must be provided",
  });

export type WalletPatch = z.infer<typeof WalletPatchSchema>;

/**
 * Schema for POST /wallets/:address/close — account that receives the
 * remaining funds of the merged wallet.
 */
export const WalletCloseSchema = z.object({
  destination: z.string().refine((val) => StrKey.isValidEd25519PublicKey(val), {
    message: "destination must be a valid Stellar public key",
  }),
});

export type WalletClose = z.infer<typeof WalletCloseSchema>;

/**
 * Schema for GET /wallets — optional tag filter.
 */
export const WalletListQuerySchema = z.object({
  tag: z.string().min(1, "tag must not be empty").optional(),
});

export type WalletListQuery = z.infer<typeof WalletListQuerySchema>;

/**
 * Schema for GET /reports/sponsor-reserve-exposure — optional wallet filter
 * and result limit.
 *
 * - `wallets`: optional comma-separated list (or repeated query param) of
 *   Stellar public keys to scope the report to. Each entry must be a valid
 *   Ed25519 public key; empty entries are rejected.
 * - `limit`: optional positive integer bounding the number of wallets
 *   returned. Defaults to 100 and may not exceed 1000.
 */
export const SPONSOR_RESERVE_EXPOSURE_DEFAULT_LIMIT = 100;
export const SPONSOR_RESERVE_EXPOSURE_MAX_LIMIT = 1000;

export const SponsorReserveExposureQuerySchema = z.object({
  wallets: z
    .union([
      z.string().min(1, "wallets must not be empty"),
      z.array(z.string().min(1, "wallet must not be empty")).min(1, "wallets must not be empty"),
    ])
    .transform((val) => (Array.isArray(val) ? val : val.split(",")))
    .transform((entries) => entries.map((entry) => entry.trim()))
    .refine((entries) => entries.every((entry) => entry.length > 0), {
      message: "wallets must not contain empty entries",
    })
    .refine((entries) => entries.every((entry) => StrKey.isValidEd25519PublicKey(entry)), {
      message: "wallets must contain valid Stellar public keys",
    })
    .optional(),
  limit: z
    .union([z.string(), z.number()])
    .transform((val) => (typeof val === "string" ? Number(val) : val))
    .refine((val) => Number.isInteger(val) && val > 0, {
      message: "limit must be a positive integer",
    })
    .refine((val) => val <= SPONSOR_RESERVE_EXPOSURE_MAX_LIMIT, {
      message: `limit must be at most ${SPONSOR_RESERVE_EXPOSURE_MAX_LIMIT}`,
    })
    .optional(),
});

export type SponsorReserveExposureQuery = z.infer<typeof SponsorReserveExposureQuerySchema>;

/**
 * Schema for GET /auth/challenge?account=<publicKey> — SEP-10 challenge request.
 */
export const Sep10ChallengeQuerySchema = z.object({
  account: z.string().refine((val) => StrKey.isValidEd25519PublicKey(val), {
    message: "account must be a valid Stellar public key",
  }),
});

export type Sep10ChallengeQuery = z.infer<typeof Sep10ChallengeQuerySchema>;

/**
 * Schema for POST /auth/token — SEP-10 signed challenge submission.
 */
export const Sep10TokenRequestSchema = z.object({
  transaction: z.string().min(1, "transaction is required"),
});

export type Sep10TokenRequest = z.infer<typeof Sep10TokenRequestSchema>;

/**
 * Schema for POST /webhooks/deliveries/:id/retry — delivery id path param.
 */
export const WebhookDeliveryRetryParamsSchema = z.object({
  id: z.string().min(1, "id is required"),
});

export type WebhookDeliveryRetryParams = z.infer<typeof WebhookDeliveryRetryParamsSchema>;

/**
 * Log levels accepted by the server. Kept in sync with the logger's level set.
 */
export const LOG_LEVELS = ["fatal", "error", "warn", "info", "debug", "trace", "silent"] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

/**
 * Rate limit configuration (requests per window, in milliseconds).
 */
export interface RateLimitConfig {
  windowMs: number;
  max: number;
}

/**
 * Express `trust proxy` setting. Either a hop count (number of trusted
 * reverse-proxy hops in front of the server) or an explicit list of trusted
 * proxy CIDR ranges / addresses. `false` means proxy headers are ignored and
 * the socket peer address is used (safe default).
 */
export type TrustProxyConfig = false | number | string[];

/**
 * Known Stellar network identifiers accepted via `STELLAR_NETWORK`.
 * The identifier is mapped to the canonical network passphrase used when
 * signing and verifying Stellar transactions.
 */
export const STELLAR_NETWORKS = {
  testnet: Networks.TESTNET,
  mainnet: Networks.PUBLIC,
  futurenet: Networks.FUTURENET,
} as const;

export type StellarNetwork = keyof typeof STELLAR_NETWORKS;

/**
 * Default Stellar network when `STELLAR_NETWORK` is unset. Kept as testnet
 * for backwards compatibility with existing deployments.
 */
export const DEFAULT_STELLAR_NETWORK: StellarNetwork = "testnet";

/**
 * Fully resolved server configuration.
 */
export interface ServerConfig {
  corsOrigins: string[];
  logLevel: LogLevel;
  rateLimits: RateLimitConfig;
  trustProxy: TrustProxyConfig;
  apiKey?: string;
  credentialsEnabled: boolean;
  /**
   * Resolved Stellar network identifier (defaults to `testnet`).
   */
  stellarNetwork: StellarNetwork;
  /**
   * Canonical network passphrase for `stellarNetwork`. Always derived from
   * the resolved network so signing/verification cannot drift from config.
   */
  stellarNetworkPassphrase: string;
}

/**
 * The subset of configuration that can be changed at runtime via SIGHUP.
 */
export interface ReloadableConfig {
  corsOrigins: string[];
  logLevel: LogLevel;
  rateLimits: RateLimitConfig;
}

export type ConfigResult<T> = { ok: true; value: T } | { ok: false; error: string };

const DEFAULT_LOG_LEVEL: LogLevel = "info";
const DEFAULT_RATE_LIMIT: RateLimitConfig = { windowMs: 60_000, max: 100 };

/**
 * Normalise a single CORS origin entry to `scheme://host[:port]`.
 * Returns an error string when the entry is malformed or contains a path,
 * query, fragment, or credentials.
 */
export function normaliseOrigin(raw: string): ConfigResult<string> {
  const entry = raw.trim();
  if (entry.length === 0) {
    return { ok: false, error: "empty origin entry" };
  }

  let url: URL;
  try {
    url = new URL(entry);
  } catch {
    return { ok: false, error: `malformed origin: "${entry}"` };
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, error: `origin must use http or https: "${entry}"` };
  }
  if (url.username || url.password) {
    return { ok: false, error: `origin must not contain credentials: "${entry}"` };
  }
  if (url.pathname !== "/" && url.pathname !== "") {
    return { ok: false, error: `origin must not contain a path: "${entry}"` };
  }
  if (url.search || url.hash) {
    return { ok: false, error: `origin must not contain a query or fragment: "${entry}"` };
  }

  return { ok: true, value: url.origin };
}

/**
 * Parse the comma-separated `CORS_ORIGINS` value into a normalised list.
 * A single `*` entry is preserved as-is (wildcard) and must be validated
 * against credentials separately.
 */
export function parseCorsOrigins(raw: string | undefined): ConfigResult<string[]> {
  if (raw === undefined || raw.trim() === "") {
    return { ok: true, value: [] };
  }

  const parts = raw
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.length > 0);

  if (parts.length === 0) {
    return { ok: true, value: [] };
  }

  const origins: string[] = [];
  for (const part of parts) {
    if (part === "*") {
      origins.push("*");
      continue;
    }
    const result = normaliseOrigin(part);
    if (!result.ok) {
      return result;
    }
    origins.push(result.value);
  }

  return { ok: true, value: origins };
}

function parsePositiveInt(raw: string | undefined, fallback: number): ConfigResult<number> {
  if (raw === undefined || raw.trim() === "") {
    return { ok: true, value: fallback };
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed <= 0) {
    return { ok: false, error: `expected a positive integer, got "${raw}"` };
  }
  return { ok: true, value: parsed };
}

function parseLogLevel(raw: string | undefined): ConfigResult<LogLevel> {
  if (raw === undefined || raw.trim() === "") {
    return { ok: true, value: DEFAULT_LOG_LEVEL };
  }
  const level = raw.trim().toLowerCase();
  if (!(LOG_LEVELS as readonly string[]).includes(level)) {
    return { ok: false, error: `invalid log level: "${raw}"` };
  }
  return { ok: true, value: level as LogLevel };
}

const IPV4_CIDR = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/;
const IPV6_CIDR = /^[0-9a-fA-F:]+(?:\/(\d{1,3}))?$/;

function isValidIpOrCidr(entry: string): boolean {
  const ipv4 = IPV4_CIDR.exec(entry);
  if (ipv4) {
    const octets = ipv4.slice(1, 5).map(Number);
    if (octets.some((o) => o > 255)) {
      return false;
    }
    const prefix = ipv4[5] === undefined ? 32 : Number(ipv4[5]);
    return prefix >= 0 && prefix <= 32;
  }
  const ipv6 = IPV6_CIDR.exec(entry);
  if (ipv6) {
    if (!entry.includes(":")) {
      return false;
    }
    const prefix = ipv6[1] === undefined ? 128 : Number(ipv6[1]);
    return prefix >= 0 && prefix <= 128;
  }
  return false;
}

/**
 * Parse `TRUST_PROXY` into an Express `trust proxy` value.
 *
 *   unset / "false" / "0"  → false (ignore X-Forwarded-For; safe default)
 *   "true"                 → rejected: trusting every hop lets any client spoof
 *                            its IP and bypass rate limiting
 *   positive integer N     → trust the N closest proxy hops
 *   comma-separated CIDRs  → trust only those proxy addresses/ranges
 */
export function parseTrustProxy(raw: string | undefined): ConfigResult<TrustProxyConfig> {
  if (raw === undefined || raw.trim() === "") {
    return { ok: true, value: false };
  }

  const value = raw.trim();
  const lower = value.toLowerCase();
  if (lower === "false" || lower === "0") {
    return { ok: true, value: false };
  }
  if (lower === "true") {
    return {
      ok: false,
      error:
        'TRUST_PROXY="true" is unsafe: it trusts any client-supplied X-Forwarded-For. ' +
        "Use a hop count (e.g. 1) or a comma-separated CIDR list instead",
    };
  }

  if (/^\d+$/.test(value)) {
    const hops = Number(value);
    if (hops <= 0) {
      return { ok: true, value: false };
    }
    return { ok: true, value: hops };
  }

  const entries = value
    .split(",")
    .map((e) => e.trim())
    .filter((e) => e.length > 0);
  if (entries.length === 0) {
    return { ok: true, value: false };
  }
  for (const entry of entries) {
    if (!isValidIpOrCidr(entry)) {
      return { ok: false, error: `invalid proxy address or CIDR: "${entry}"` };
    }
  }
  return { ok: true, value: entries };
}

/**
 * Parse `STELLAR_NETWORK` into a known network identifier.
 *
 *   unset / ""  → "testnet" (backwards-compatible default)
 *   "testnet" | "mainnet" | "futurenet" (case-insensitive) → that network
 *   anything else → error (unknown network identifier)
 */
export function parseStellarNetwork(raw: string | undefined): ConfigResult<StellarNetwork> {
  if (raw === undefined || raw.trim() === "") {
    return { ok: true, value: DEFAULT_STELLAR_NETWORK };
  }
  const value = raw.trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(STELLAR_NETWORKS, value)) {
    return {
      ok: false,
      error: `unknown Stellar network "${raw}" (expected one of: ${Object.keys(STELLAR_NETWORKS).join(", ")})`,
    };
  }
  return { ok: true, value: value as StellarNetwork };
}

/**
 * Validate the Stellar network configuration.
 *
 * Failure semantics (all throw so the process fails fast at startup):
 *   - `STELLAR_NETWORK` is set to an unknown identifier.
 *   - `STELLAR_NETWORK_PASSPHRASE` is set but does not match the canonical
 *     passphrase of the resolved network (e.g. a mainnet passphrase paired
 *     with `STELLAR_NETWORK=testnet`).
 *
 * When `STELLAR_NETWORK_PASSPHRASE` is unset, the canonical passphrase of the
 * resolved network is used. When `STELLAR_NETWORK` is unset, it defaults to
 * `testnet`.
 *
 * Returns the resolved network and passphrase so callers (e.g. `main.ts`) can
 * use them directly before creating the server.
 */
export function validateStellarNetworkConfig(
  env: NodeJS.ProcessEnv = process.env,
): { network: StellarNetwork; passphrase: string } {
  const network = parseStellarNetwork(env.STELLAR_NETWORK);
  if (!network.ok) {
    throw new Error(`STELLAR_NETWORK: ${network.error}`);
  }

  const expectedPassphrase = STELLAR_NETWORKS[network.value];
  const configuredPassphrase = env.STELLAR_NETWORK_PASSPHRASE;

  if (configuredPassphrase !== undefined && configuredPassphrase.trim() !== "") {
    if (configuredPassphrase !== expectedPassphrase) {
      throw new Error(
        `STELLAR_NETWORK_PASSPHRASE does not match STELLAR_NETWORK="${network.value}": ` +
          `expected "${expectedPassphrase}", got "${configuredPassphrase}"`,
      );
    }
  }

  return { network: network.value, passphrase: expectedPassphrase };
}

function parseRateLimits(env: NodeJS.ProcessEnv): ConfigResult<RateLimitConfig> {
  const windowMs = parsePositiveInt(env.RATE_LIMIT_WINDOW_MS, DEFAULT_RATE_LIMIT.windowMs);
  if (!windowMs.ok) {
    return { ok: false, error: `RATE_LIMIT_WINDOW_MS: ${windowMs.error}` };
  }
  const max = parsePositiveInt(env.RATE_LIMIT_MAX, DEFAULT_RATE_LIMIT.max);
  if (!max.ok) {
    return { ok: false, error: `RATE_LIMIT_MAX: ${max.error}` };
  }
  return { ok: true, value: { windowMs: windowMs.value, max: max.value } };
}

/**
 * Validate a resolved configuration, throwing on unsafe combinations.
 */
export function validateConfig(cfg: ServerConfig): void {
  if (cfg.corsOrigins.includes("*")) {
    if (cfg.corsOrigins.length > 1) {
      throw new Error("CORS_ORIGINS: wildcard '*' cannot be combined with explicit origins");
    }
    if (cfg.credentialsEnabled || (cfg.apiKey !== undefined && cfg.apiKey.length > 0)) {
      throw new Error(
        "CORS_ORIGINS: wildcard '*' is not allowed when credentials or API keys are enabled",
      );
    }
  }

  if (!(LOG_LEVELS as readonly string[]).includes(cfg.logLevel)) {
    throw new Error(`invalid log level: "${cfg.logLevel}"`);
  }

  if (!Number.isInteger(cfg.rateLimits.windowMs) || cfg.rateLimits.windowMs <= 0) {
    throw new Error("rateLimits.windowMs must be a positive integer");
  }
  if (!Number.isInteger(cfg.rateLimits.max) || cfg.rateLimits.max <= 0) {
    throw new Error("rateLimits.max must be a positive integer");
  }

  if (!Object.prototype.hasOwnProperty.call(STELLAR_NETWORKS, cfg.stellarNetwork)) {
    throw new Error(`STELLAR_NETWORK: unknown Stellar network "${cfg.stellarNetwork}"`);
  }
  const expectedPassphrase = STELLAR_NETWORKS[cfg.stellarNetwork];
  if (cfg.stellarNetworkPassphrase !== expectedPassphrase) {
    throw new Error(
      `STELLAR_NETWORK_PASSPHRASE does not match STELLAR_NETWORK="${cfg.stellarNetwork}": ` +
        `expected "${expectedPassphrase}", got "${cfg.stellarNetworkPassphrase}"`,
    );
  }
}

/**
 * Load and validate configuration from the environment.
 * Throws on invalid or unsafe configuration so the process can fail fast.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const corsOrigins = parseCorsOrigins(env.CORS_ORIGINS);
  if (!corsOrigins.ok) {
    throw new Error(`CORS_ORIGINS: ${corsOrigins.error}`);
  }

  const logLevel = parseLogLevel(env.LOG_LEVEL);
  if (!logLevel.ok) {
    throw new Error(logLevel.error);
  }

  const rateLimits = parseRateLimits(env);
  if (!rateLimits.ok) {
    throw new Error(rateLimits.error);
  }

  const apiKey = env.API_KEY && env.API_KEY.length > 0 ? env.API_KEY : undefined;
  const credentialsEnabled = env.CREDENTIALS_ENABLED === "true";

  const trustProxy = parseTrustProxy(env.TRUST_PROXY);
  if (!trustProxy.ok) {
    throw new Error(`TRUST_PROXY: ${trustProxy.error}`);
  }

  const stellar = validateStellarNetworkConfig(env);

  const cfg: ServerConfig = {
    corsOrigins: corsOrigins.value,
    logLevel: logLevel.value,
    rateLimits: rateLimits.value,
    trustProxy: trustProxy.value,
    apiKey,
    credentialsEnabled,
    stellarNetwork: stellar.network,
    stellarNetworkPassphrase: stellar.passphrase,
  };

  validateConfig(cfg);
  return cfg;
}

/**
 * Re-read the environment and return the reloadable subset of configuration.
 * On any validation error the caller should retain the previous values.
 */
export function reloadConfig(env: NodeJS.ProcessEnv = process.env): ConfigResult<ReloadableConfig> {
  try {
    const cfg = loadConfig(env);
    return {
      ok: true,
      value: {
        corsOrigins: cfg.corsOrigins,
        logLevel: cfg.logLevel,
        rateLimits: cfg.rateLimits,
      },
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

/* -------------------------------------------------------------------------- */
/* Sponsor accounts, top-ups, reconciliation and withdrawals                   */
/* -------------------------------------------------------------------------- */

/**
 * Maximum length of a sponsor idempotency key. Keys are opaque client-supplied
 * strings (typically UUIDs) used to deduplicate sponsor top-up submissions.
 */
export const SPONSOR_IDEMPOTENCY_KEY_MAX_LENGTH = 128;

/**
 * Maximum length of a sponsor workload identifier (e.g. "payments-api").
 */
export const SPONSOR_WORKLOAD_MAX_LENGTH = 64;

/**
 * Maximum length of a sponsor account label.
 */
export const SPONSOR_LABEL_MAX_LENGTH = 128;

/**
 * Maximum number of approver public keys accepted on a withdrawal request.
 */
export const SPONSOR_WITHDRAWAL_MAX_APPROVERS = 20;

/**
 * Maximum number of entries returned by a sponsor reconciliation query.
 */
export const SPONSOR_RECONCILIATION_DEFAULT_LIMIT = 100;
export const SPONSOR_RECONCILIATION_MAX_LIMIT = 1000;

/**
 * Decimal amount string (non-negative, no exponent notation). Amounts are
 * expressed in the asset's display units and validated against the asset's
 * precision by the service layer.
 */
const DecimalAmountSchema = z
  .string()
  .regex(/^[0-9]+(?:\.[0-9]+)?$/, "amount must be a decimal string");

/**
 * Positive decimal amount string (strictly greater than zero).
 */
const PositiveDecimalAmountSchema = DecimalAmountSchema.refine(
  (val) => Number(val) > 0,
  { message: "amount must be greater than zero" },
);

const StellarPublicKeySchema = z
  .string()
  .refine((val) => StrKey.isValidEd25519PublicKey(val), {
    message: "must be a valid Stellar public key",
  });

const SponsorNetworkSchema = z.enum(
  Object.keys(STELLAR_NETWORKS) as [StellarNetwork, ...StellarNetwork[]],
  { message: `network must be one of: ${Object.keys(STELLAR_NETWORKS).join(", ")}` },
);

const SponsorWorkloadSchema = z
  .string()
  .min(1, "workload must not be empty")
  .max(SPONSOR_WORKLOAD_MAX_LENGTH, `workload must be at most ${SPONSOR_WORKLOAD_MAX_LENGTH} characters`)
  .regex(
    /^[a-zA-Z0-9._:-]+$/,
    "workload may only contain letters, digits, '.', '_', ':' and '-'",
  );

/**
 * Schema for POST /sponsors/topups — a sponsor top-up request.
 *
 * - `idempotencyKey`: required, opaque client key used to deduplicate
 *   submissions. Replaying the same key with an identical payload returns the
 *   original result; replaying it with a different payload is rejected.
 * - `network`: Stellar network the sponsor account belongs to. Defaults to the
 *   server's configured network when omitted.
 * - `workload`: logical workload the sponsor account is dedicated to.
 * - `sponsorAccount`: optional explicit sponsor public key. When omitted the
 *   account is resolved from the (network, workload) mapping.
 * - `amount`: positive decimal string in the asset's display units.
 * - `asset`: asset identifier (e.g. "native" or "CODE:ISSUER").
 * - `destination`: optional public key receiving the top-up funds.
 * - `transferHash`: optional Stellar transaction hash of the funding transfer,
 *   used for duplicate-transfer detection.
 */
export const SponsorTopUpRequestSchema = z.object({
  idempotencyKey: z
    .string()
    .min(1, "idempotencyKey is required")
    .max(
      SPONSOR_IDEMPOTENCY_KEY_MAX_LENGTH,
      `idempotencyKey must be at most ${SPONSOR_IDEMPOTENCY_KEY_MAX_LENGTH} characters`,
    )
    .regex(
      /^[a-zA-Z0-9._:-]+$/,
      "idempotencyKey may only contain letters, digits, '.', '_', ':' and '-'",
    ),
  network: SponsorNetworkSchema.optional(),
  workload: SponsorWorkloadSchema,
  sponsorAccount: StellarPublicKeySchema.optional(),
  amount: PositiveDecimalAmountSchema,
  asset: z.string().min(1, "asset is required"),
  destination: StellarPublicKeySchema.optional(),
  transferHash: z
    .string()
    .regex(/^[0-9a-fA-F]{64}$/, "transferHash must be a 64-character hex string")
    .optional(),
});

export type SponsorTopUpRequest = z.infer<typeof SponsorTopUpRequestSchema>;

/**
 * Schema for GET /sponsors/reconciliation — reconcile sponsor balances against
 * internal sponsorship records.
 *
 * - `network`: optional network filter.
 * - `workload`: optional workload filter.
 * - `sponsorAccount`: optional sponsor public key filter.
 * - `limit`: optional positive integer, defaults to 100, max 1000.
 * - `includeBalanced`: optional boolean (default false) controlling whether
 *   accounts whose on-chain balance matches internal records are returned.
 */
export const SponsorReconciliationQuerySchema = z.object({
  network: SponsorNetworkSchema.optional(),
  workload: SponsorWorkloadSchema.optional(),
  sponsorAccount: StellarPublicKeySchema.optional(),
  limit: z
    .union([z.string(), z.number()])
    .transform((val) => (typeof val === "string" ? Number(val) : val))
    .refine((val) => Number.isInteger(val) && val > 0, {
      message: "limit must be a positive integer",
    })
    .refine((val) => val <= SPONSOR_RECONCILIATION_MAX_LIMIT, {
      message: `limit must be at most ${SPONSOR_RECONCILIATION_MAX_LIMIT}`,
    })
    .optional(),
  includeBalanced: z
    .union([z.string(), z.boolean()])
    .transform((val) => {
      if (typeof val === "boolean") {
        return val;
      }
      const lower = val.trim().toLowerCase();
      if (lower === "true" || lower === "1") {
        return true;
      }
      if (lower === "false" || lower === "0") {
        return false;
      }
      return val;
    })
    .refine((val) => typeof val === "boolean", {
      message: "includeBalanced must be a boolean",
    })
    .optional(),
});

export type SponsorReconciliationQuery = z.infer<typeof SponsorReconciliationQuerySchema>;

/**
 * Schema for POST /sponsors/accounts — register a sponsor account bound to a
 * (network, workload) pair. Multiple accounts may exist per network, but the
 * (network, workload) pair must be unique.
 */
export const SponsorAccountRequestSchema = z.object({
  account: StellarPublicKeySchema,
  network: SponsorNetworkSchema,
  workload: SponsorWorkloadSchema,
  label: z
    .string()
    .min(1, "label must not be empty")
    .max(SPONSOR_LABEL_MAX_LENGTH, `label must be at most ${SPONSOR_LABEL_MAX_LENGTH} characters`)
    .optional(),
  enabled: z.boolean().optional(),
});

export type SponsorAccountRequest = z.infer<typeof SponsorAccountRequestSchema>;

/**
 * Schema for GET /sponsors/accounts — list sponsor accounts filtered by
 * network and/or workload.
 */
export const SponsorAccountQuerySchema = z.object({
  network: SponsorNetworkSchema.optional(),
  workload: SponsorWorkloadSchema.optional(),
  enabled: z
    .union([z.string(), z.boolean()])
    .transform((val) => {
      if (typeof val === "boolean") {
        return val;
      }
      const lower = val.trim().toLowerCase();
      if (lower === "true" || lower === "1") {
        return true;
      }
      if (lower === "false" || lower === "0") {
        return false;
      }
      return val;
    })
    .refine((val) => typeof val === "boolean", {
      message: "enabled must be a boolean",
    })
    .optional(),
});

export type SponsorAccountQuery = z.infer<typeof SponsorAccountQuerySchema>;

/**
 * Schema for POST /sponsors/withdrawals — a sponsor withdrawal request.
 *
 * Withdrawals above the configured approval threshold require one or more
 * approver public keys. `thresholdMetadata` carries the policy snapshot the
 * request was evaluated against so the audit record is self-describing.
 */
export const SponsorWithdrawalRequestSchema = z.object({
  sponsorAccount: StellarPublicKeySchema,
  network: