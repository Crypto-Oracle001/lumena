import { z } from "zod";

/**
 * Stellar public key (G... account or M... muxed account) used for issuer allowlists.
 */
export const StellarPublicKeySchema = z
  .string()
  .regex(/^[GM][A-Z2-7]{55}$/, "Expected a Stellar public key");

/**
 * Destination memo requirement for payment rules.
 *
 * - `required` forces a memo to be present on matching payments.
 * - `type` optionally restricts the memo type (e.g. `text`, `id`, `hash`).
 * - `pattern` optionally restricts the memo value to a regular expression.
 * - `maxLength` optionally caps the memo length (1..64, the Stellar memo limit).
 */
export const MemoRequirementSchema = z.object({
  required: z.boolean(),
  type: z.enum(["text", "id", "hash", "return"]).optional(),
  pattern: z.string().min(1).optional(),
  maxLength: z.number().int().min(1).max(64).optional(),
});

export type MemoRequirement = z.infer<typeof MemoRequirementSchema>;

export const SpendLimitSchema = z.object({
  type: z.literal("spend_limit"),
  asset: z.string(),
  maxPerTx: z.string(),
  maxDaily: z.string(),
  allowedIssuers: z.array(StellarPublicKeySchema).optional(),
  deniedIssuers: z.array(StellarPublicKeySchema).optional(),
});

export const PaymentRuleSchema = z.object({
  type: z.literal("payment"),
  asset: z.string().optional(),
  allowedIssuers: z.array(StellarPublicKeySchema).optional(),
  deniedIssuers: z.array(StellarPublicKeySchema).optional(),
  memoRequirement: MemoRequirementSchema.optional(),
});

export const PolicyRuleSchema = z.discriminatedUnion("type", [
  SpendLimitSchema,
  PaymentRuleSchema,
  z.object({ type: z.literal("velocity"), maxTransactions: z.number(), windowMinutes: z.number() }),
  z.object({ type: z.literal("timebounds"), notBefore: z.string().optional(), notAfter: z.string().optional() }),
]);

export const PolicySchema = z
  .object({
    id: z.string(),
    walletId: z.string(),
    rules: z.array(PolicyRuleSchema),
    version: z.number().int().positive(),
    activationAt: z.string().datetime().optional(),
    expiresAt: z.string().datetime().optional(),
    parentId: z.string().min(1).optional(),
    overrides: z.record(z.string(), z.unknown()).optional(),
  })
  .refine(
    (policy) =>
      !policy.activationAt ||
      !policy.expiresAt ||
      new Date(policy.expiresAt).getTime() > new Date(policy.activationAt).getTime(),
    {
      message: "expiresAt must be after activationAt",
      path: ["expiresAt"],
    },
  );

export type PolicyFromSchema = z.infer<typeof PolicySchema>;

/**
 * Current schema version for exported policy documents.
 * Bump when the export envelope changes in a backwards-incompatible way.
 */
export const POLICY_EXPORT_SCHEMA_VERSION = 1 as const;

/**
 * Versioned, self-describing policy export document.
 *
 * - `schemaVersion` identifies the export envelope format (currently `1`).
 * - `walletId` is the wallet the policy belongs to; imports must target the same wallet.
 * - `policyVersion` is the approved policy version being exported.
 * - `createdAt` is an ISO-8601 timestamp of when the export was produced.
 * - `rules` are validated against the full `PolicyRuleSchema` discriminated union.
 */
export const PolicyExportSchema = z.object({
  schemaVersion: z.literal(POLICY_EXPORT_SCHEMA_VERSION),
  walletId: z.string().min(1),
  policyVersion: z.number().int().positive(),
  createdAt: z.string().datetime(),
  rules: z.array(PolicyRuleSchema),
});

export type PolicyExport = z.infer<typeof PolicyExportSchema>;

/**
 * Result of importing a policy export document.
 *
 * - `policy` is the persisted policy after a successful import.
 * - `imported` indicates whether a new policy version was created.
 * - `warnings` carries non-fatal notes (e.g. no-op imports of identical rules).
 */
export const PolicyImportResultSchema = z.object({
  policy: PolicySchema,
  imported: z.boolean(),
  warnings: z.array(z.string()).default([]),
});

export type PolicyImportResult = z.infer<typeof PolicyImportResultSchema>;

/**
 * Request to roll a wallet's policy back to a previously approved version.
 *
 * - `walletId` is the wallet whose policy is being rolled back.
 * - `targetVersion` is the previously approved policy version to restore.
 * - `reason` is an optional human-readable audit note.
 */
export const PolicyRollbackRequestSchema = z.object({
  walletId: z.string().min(1),
  targetVersion: z.number().int().positive(),
  reason: z.string().min(1).optional(),
});

export type PolicyRollbackRequest = z.infer<typeof PolicyRollbackRequestSchema>;

/**
 * Result of a policy rollback.
 *
 * - `policy` is the newly created policy version reflecting the rolled-back rules.
 * - `rolledBackFrom` is the version that was active before the rollback.
 * - `rolledBackTo` is the previously approved version whose rules were restored.
 */
export const PolicyRollbackResultSchema = z.object({
  policy: PolicySchema,
  rolledBackFrom: z.number().int().positive(),
  rolledBackTo: z.number().int().positive(),
});

export type PolicyRollbackResult = z.infer<typeof PolicyRollbackResultSchema>;

/**
 * Request to dry-run a candidate policy against a transaction without persisting it.
 *
 * - `walletId` is the wallet the candidate policy would apply to.
 * - `rules` is the candidate rule set to evaluate (validated against `PolicyRuleSchema`).
 * - `transaction` is the transaction context to evaluate the rules against.
 * - `baseVersion` optionally pins the approved policy version used as the evaluation base.
 */
export const PolicyDryRunRequestSchema = z.object({
  walletId: z.string().min(1),
  rules: z.array(PolicyRuleSchema).min(1),
  transaction: z.record(z.string(), z.unknown()),
  baseVersion: z.number().int().positive().optional(),
});

export type PolicyDryRunRequest = z.infer<typeof PolicyDryRunRequestSchema>;

/**
 * Structured outcome of evaluating a single policy rule.
 *
 * - `ruleIndex` is the index of the rule within the evaluated rule set.
 * - `ruleType` is the discriminated `type` of the rule.
 * - `decision` is the rule outcome: `allow`, `deny`, or `not_applicable`.
 * - `reason` is a human-readable explanation of the decision.
 */
export const PolicyRuleDecisionSchema = z.object({
  ruleIndex: z.number().int().min(0),
  ruleType: z.enum(["spend_limit", "payment", "velocity", "timebounds"]),
  decision: z.enum(["allow", "deny", "not_applicable"]),
  reason: z.string().min(1),
});

export type PolicyRuleDecision = z.infer<typeof PolicyRuleDecisionSchema>;

/**
 * Response for a policy dry-run evaluation.
 *
 * - `allowed` is the aggregate decision (`false` if any rule denies).
 * - `decisions` lists the structured decision for every evaluated rule.
 * - `evaluatedVersion` is the approved policy version used as the evaluation base, if any.
 * - `snapshotId` identifies the immutable evaluation snapshot produced by the dry-run.
 */
export const PolicyDryRunResponseSchema = z.object({
  allowed: z.boolean(),
  decisions: z.array(PolicyRuleDecisionSchema),
  evaluatedVersion: z.number().int().positive().optional(),
  snapshotId: z.string().min(1).optional(),
});

export type PolicyDryRunResponse = z.infer<typeof PolicyDryRunResponseSchema>;

/**
 * Query parameters for listing a wallet's policy versions.
 *
 * - `limit` caps the number of versions returned (1..100, default 20).
 * - `cursor` is an opaque pagination cursor from a previous listing.
 */
export const PolicyVersionListQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.string().min(1).optional(),
});

export type PolicyVersionListQuery = z.infer<typeof PolicyVersionListQuerySchema>;

/**
 * A single immutable policy version record.
 *
 * - `version` is the monotonically increasing policy version number.
 * - `rules` are the rules captured in this version.
 * - `createdAt` is the ISO-8601 timestamp when the version was created.
 * - `snapshotHash` is an optional content hash identifying the immutable snapshot.
 */
export const PolicyVersionSchema = z.object({
  version: z.number().int().positive(),
  rules: z.array(PolicyRuleSchema),
  createdAt: z.string().datetime(),
  snapshotHash: z.string().min(1).optional(),
});

export type PolicyVersion = z.infer<typeof PolicyVersionSchema>;

/**
 * Response for listing a wallet's policy versions.
 */
export const PolicyVersionListResponseSchema = z.object({
  walletId: z.string().min(1),
  versions: z.array(PolicyVersionSchema),
  nextCursor: z.string().min(1).optional(),
});

export type PolicyVersionListResponse = z.infer<typeof PolicyVersionListResponseSchema>;

/**
 * Request to evaluate a transaction against a specific approved policy version.
 *
 * - `walletId` is the wallet whose policy is evaluated.
 * - `version` is the approved policy version to evaluate against.
 * - `transaction` is the transaction context to evaluate.
 */
export const PolicyVersionEvaluationRequestSchema = z.object({
  walletId: z.string().min(1),
  version: z.number().int().positive(),
  transaction: z.record(z.string(), z.unknown()),
});

export type PolicyVersionEvaluationRequest = z.infer<typeof PolicyVersionEvaluationRequestSchema>;

/**
 * Response for evaluating a transaction against a specific policy version.
 *
 * - `allowed` is the aggregate decision.
 * - `decisions` lists the structured decision for every evaluated rule.
 * - `version` is the policy version that was evaluated.
 * - `snapshotId` identifies the immutable evaluation snapshot used.
 */
export const PolicyVersionEvaluationResponseSchema = z.object({
  allowed: z.boolean(),
  decisions: z.array(PolicyRuleDecisionSchema),
  version: z.number().int().positive(),
  snapshotId: z.string().min(1).optional(),
});

export type PolicyVersionEvaluationResponse = z.infer<typeof PolicyVersionEvaluationResponseSchema>;

/**
 * Request to preview the impact of a candidate policy change before applying it.
 *
 * - `walletId` is the wallet the candidate policy would apply to.
 * - `rules` is the candidate rule set.
 * - `baseVersion` optionally pins the approved version to diff against.
 * - `sampleTransactions` optionally provides transactions to evaluate for impact.
 */
export const PolicyChangePreviewRequestSchema = z.object({
  walletId: z.string().min(1),
  rules: z.array(PolicyRuleSchema).min(1),
  baseVersion: z.number().int().positive().optional(),
  sampleTransactions: z.array(z.record(z.string(), z.unknown())).max(100).optional(),
});

export type PolicyChangePreviewRequest = z.infer<typeof PolicyChangePreviewRequestSchema>;

/**
 * Summary of the impact of a candidate policy change.
 *
 * - `addedRules` / `removedRules` / `changedRules` count rule-level differences.
 * - `affectedTransactions` counts sampled transactions whose decision changed.
 * - `newlyDenied` / `newlyAllowed` count sampled transactions that flipped decision.
 * - `warnings` carries non-fatal notes about the preview.
 */
export const PolicyImpactSummarySchema = z.object({
  addedRules: z.number().int().min(0),
  removedRules: z.number().int().min(0),
  changedRules: z.number().int().min(0),
  affectedTransactions: z.number().int().min(0),
  newlyDenied: z.number().int().min(0),
  newlyAllowed: z.number().int().min(0),
  warnings: z.array(z.string()).default([]),
});

export type PolicyImpactSummary = z.infer<typeof PolicyImpactSummarySchema>;

/**
 * Response for a policy change preview.
 *
 * - `baseVersion` is the approved version the preview was diffed against, if any.
 * - `impact` is the structured impact summary.
 * - `decisions` lists per-transaction dry-run decisions for sampled transactions.
 */
export const PolicyChangePreviewResponseSchema = z.object({
  walletId: z.string().min(1),
  baseVersion: z.number().int().positive().optional(),
  impact: PolicyImpactSummarySchema,
  decisions: z.array(PolicyDryRunResponseSchema).default([]),
});

export type PolicyChangePreviewResponse = z.infer<typeof PolicyChangePreviewResponseSchema>;