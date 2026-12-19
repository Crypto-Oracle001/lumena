/**
 * A wallet policy: an ordered set of rules evaluated on every transaction.
 *
 * @example
 * ```ts
 * const policy: Policy = {
 *   id: "pol_123",
 *   walletId: "wallet_abc",
 *   rules: [{ type: "spend_limit", asset: "XLM", maxPerTx: "100", maxDaily: "500" }],
 *   createdAt: new Date(),
 *   version: 1,
 * };
 * ```
 */
export interface Policy {
  /** Unique policy identifier. */
  id: string;
  /** Identifier of the wallet this policy applies to. */
  walletId: string;
  /** Rules evaluated in order; the first failing rule rejects the transaction. */
  rules: PolicyRule[];
  /** Timestamp at which the policy was created. */
  createdAt: Date;
  /**
   * Optimistic concurrency version. Starts at 1 when the policy is created and
   * is incremented on every update. Used to detect lost updates via If-Match.
   */
  version: number;
  /**
   * ISO-8601 timestamp at which the policy becomes active (#645).
   *
   * Omitted means the policy is active immediately. Evaluations performed
   * before this instant are rejected with `POLICY_NOT_ACTIVE`.
   */
  activationAt?: string;
  /**
   * ISO-8601 timestamp at which the policy expires (#645).
   *
   * Omitted means the policy never expires. Evaluations performed at or after
   * this instant are rejected with `POLICY_EXPIRED`. When both `activationAt`
   * and `expiresAt` are set, `expiresAt` must be strictly after `activationAt`.
   */
  expiresAt?: string;
  /**
   * Identifier of the parent policy this policy inherits rules from (#646).
   *
   * Omitted means the policy has no parent. Rules are resolved by merging the
   * parent's rules with this policy's rules; this policy's rules take
   * precedence. Unknown or cyclic parent references fail evaluation with
   * `POLICY_INHERITANCE_ERROR`.
   */
  parentId?: string;
  /**
   * Explicit per-rule overrides applied on top of inherited rules (#646).
   *
   * Keys are rule discriminators (e.g. `"spend_limit"`); values replace the
   * inherited rule of that type. Omitted means no overrides. Overrides always
   * take precedence over both inherited and local rules.
   */
  overrides?: PolicyOverrides;
}

/**
 * Map of explicit rule overrides keyed by rule discriminator (#646).
 *
 * @example
 * ```ts
 * const overrides: PolicyOverrides = {
 *   spend_limit: { type: "spend_limit", asset: "XLM", maxPerTx: "50", maxDaily: "200" },
 * };
 * ```
 */
export type PolicyOverrides = Partial<Record<PolicyRule["type"], PolicyRule>>;

/**
 * Discriminated union of all supported policy rules.
 *
 * @example
 * ```ts
 * const rule: PolicyRule = { type: "velocity", maxTransactions: 10, windowMinutes: 60 };
 * ```
 */
export type PolicyRule =
  | SpendLimit
  | VelocityRule
  | AllowlistRule
  | BlocklistRule
  | AssetAllowlistRule
  | SessionKeyPolicyRule
  | TimeBoundsRule
  | MaxOperationsRule
  | FeeLimitRule
  | ContractAllowlistRule
  | ContractInvocationPolicyRule
  | UsdSpendLimitRule
  | SorobanSimulationPolicyRule;

/**
 * Per-asset spend limit.
 *
 * @example
 * ```ts
 * const rule: SpendLimit = { type: "spend_limit", asset: "XLM", maxPerTx: "100", maxDaily: "500" };
 * ```
 */
export interface SpendLimit {
  /** Rule discriminator. */
  type: "spend_limit";
  /** Asset code or identifier the limit applies to. */
  asset: string;
  /** Maximum amount allowed per transaction (decimal string). */
  maxPerTx: string;
  /** Maximum amount allowed per rolling day (decimal string). */
  maxDaily: string;
  /**
   * Destination memo requirement for payments covered by this rule (#652).
   *
   * Omitted means no memo requirement is enforced. When `required` is `true`,
   * payments without a matching destination memo are rejected with
   * `MEMO_REQUIRED`; a memo that violates `type`, `pattern`, or `maxLength`
   * is rejected with `MEMO_INVALID`.
   */
  memoRequirement?: MemoRequirement;
}

/**
 * Destination memo requirement for payment policies (#652).
 *
 * @example
 * ```ts
 * const memo: MemoRequirement = { required: true, type: "text", maxLength: 28 };
 * ```
 */
export interface MemoRequirement {
  /** Whether a destination memo is mandatory. */
  required: boolean;
  /**
   * Expected memo type (e.g. `"text"`, `"id"`, `"hash"`, `"return"`).
   * Omitted means any memo type is accepted.
   */
  type?: string;
  /**
   * Regular expression the memo value must match.
   * Omitted means no pattern check is applied.
   */
  pattern?: string;
  /**
   * Maximum allowed memo length, in characters.
   * Omitted means no length limit is applied.
   */
  maxLength?: number;
}

/**
 * Limits the number of transactions within a rolling time window.
 *
 * @example
 * ```ts
 * const rule: VelocityRule = { type: "velocity", maxTransactions: 10, windowMinutes: 60 };
 * ```
 */
export interface VelocityRule {
  /** Rule discriminator. */
  type: "velocity";
  /** Maximum number of transactions permitted in the window. */
  maxTransactions: number;
  /** Length of the rolling window, in minutes. */
  windowMinutes: number;
}

/**
 * Only allows payments to the listed destinations.
 *
 * @example
 * ```ts
 * const rule: AllowlistRule = { type: "allowlist", destinations: ["GABC..."] };
 * ```
 */
export interface AllowlistRule {
  /** Rule discriminator. */
  type: "allowlist";
  /** Allowed destination account addresses. */
  destinations: string[];
}

/**
 * Rejects payments to the listed destinations.
 *
 * @example
 * ```ts
 * const rule: BlocklistRule = { type: "blocklist", destinations: ["GABC..."] };
 * ```
 */
export interface BlocklistRule {
  /** Rule discriminator. */
  type: "blocklist";
  /** Blocked destination account addresses. */
  destinations: string[];
}

/**
 * Only allows the listed assets to be transferred.
 *
 * @example
 * ```ts
 * const rule: AssetAllowlistRule = { type: "asset_allowlist", assets: ["XLM", "USDC"] };
 * ```
 */
export interface AssetAllowlistRule {
  /** Rule discriminator. */
  type: "asset_allowlist";
  /** Allowed asset codes or identifiers. */
  assets: string[];
  /**
   * Allowed asset issuers (#647).
   *
   * Omitted means issuer restrictions are not applied. When present, an asset
   * whose issuer is not listed is rejected with `ASSET_ISSUER_NOT_ALLOWED`.
   */
  allowedIssuers?: string[];
  /**
   * Denied asset issuers (#647).
   *
   * Omitted means no issuers are denied. When present, an asset whose issuer
   * is listed is rejected with `ASSET_ISSUER_DENIED`. Deny rules take
   * precedence over `allowedIssuers`.
   */
  deniedIssuers?: string[];
}

/**
 * Restricts spending to a session key with a cap and expiry.
 *
 * @example
 * ```ts
 * const rule: SessionKeyPolicyRule = {
 *   type: "session_key",
 *   sessionPublicKey: "GABC...",
 *   maxSpend: "50",
 *   expiresAt: Date.now() + 3_600_000,
 * };
 * ```
 */
export interface SessionKeyPolicyRule {
  /** Rule discriminator. */
  type: "session_key";
  /** Public key of the authorized session key. */
  sessionPublicKey: string;
  /** Maximum total spend allowed under the session key (decimal string). */
  maxSpend: string;
  /** Expiry timestamp of the session key, in milliseconds since epoch. */
  expiresAt: number;
}

/**
 * Constrains the time bounds of a transaction.
 *
 * @example
 * ```ts
 * const rule: TimeBoundsRule = { type: "timebounds", maxWindowSeconds: 300 };
 * ```
 */
export interface TimeBoundsRule {
  /** Rule discriminator. */
  type: "timebounds";
  /** Maximum allowed difference between min and max time bounds, in seconds. */
  maxWindowSeconds?: number;
  /** Whether transactions without time bounds are permitted. */
  allowUnbounded?: boolean;
}

/**
 * Limits the number of operations in a transaction.
 *
 * @example
 * ```ts
 * const rule: MaxOperationsRule = { type: "max_operations", maxOperations: 5 };
 * ```
 */
export interface MaxOperationsRule {
  /** Rule discriminator. */
  type: "max_operations";
  /** Maximum number of operations allowed per transaction. */
  maxOperations: number;
}

/**
 * Caps the transaction fee.
 *
 * @example
 * ```ts
 * const rule: FeeLimitRule = { type: "fee_limit", maxFeeStroops: 1000 };
 * ```
 */
export interface FeeLimitRule {
  /** Rule discriminator. */
  type: "fee_limit";
  /** Maximum fee allowed per transaction, in stroops. */
  maxFeeStroops: number;
}

/**
 * Only allows invocations of the listed contracts (and optionally methods).
 *
 * @example
 * ```ts
 * const rule: ContractAllowlistRule = {
 *   type: "contract_allowlist",
 *   allowedContracts: [{ contractId: "CABC...", methods: ["transfer"] }],
 * };
 * ```
 */
export interface ContractAllowlistRule {
  /** Rule discriminator. */
  type: "contract_allowlist";
  /** Contracts (and optional method allowlists) that may be invoked. */
  allowedContracts: Array<{
    contractId: string;
    /** If omitted or empty, all methods are allowed for this contract. */
    methods?: string[];
  }>;
}

/**
 * Cross-contract invocation policy (#222).
 *
 * Enforces that every sub-contract dispatched by the wallet is registered in
 * the on-chain verified contract registry and, optionally, that the invoked
 * method is explicitly authorized.
 */
export interface ContractInvocationPolicyRule {
  type: "contract_invocation";
  /** Address of the on-chain verified contract registry contract. */
  registryContractId: string;
  /** If true, only contracts present in the registry may be invoked. */
  requireVerified: boolean;
  /** Optional per-contract method allowlist; empty/omitted means all methods. */
  authorizedTargets?: Array<{
    contractId: string;
    /** Expected verified source-code hash (hex) for the target contract. */
    codeHash?: string;
    /** If omitted or empty, all methods are allowed for this contract. */
    methods?: string[];
  }>;
}

/**
 * USD-denominated spend limit backed by an on-chain price oracle (#223).
 *
 * Asset amounts are converted to USD using the configured oracle before the
 * payment is authorized. Stale or missing prices cause a safe failure.
 */
export interface UsdSpendLimitRule {
  type: "usd_spend_limit";
  /** Address of the oracle price-feed consumer contract. */
  oracleContractId: string;
  /** Maximum acceptable age of an oracle price, in seconds. */
  maxPriceAgeSeconds: number;
  /** Maximum USD value allowed per transaction (decimal string). */
  maxPerTxUsd: string;
  /** Maximum USD value allowed per rolling day (decimal string). */
  maxDailyUsd: string;
  /** Assets subject to the USD limit; empty/omitted means all assets. */
  assets?: string[];
}

/**
 * Soroban simulation resource limits (#503).
 *
 * Before cosigning a Soroban invocation the cosigner calls
 * `simulateTransaction` and compares the returned resource usage against these
 * limits. A failed simulation, or a simulation whose resource fee or resource
 * usage exceeds the configured limits, rejects the transaction.
 *
 * Defaults (applied when a field is omitted):
 * - `maxResourceFeeStroops`: 1_000_000 (0.1 XLM)
 * - `maxCpuInstructions`: 100_000_000
 * - `maxMemoryBytes`: 41_943_040 (40 MiB)
 * - `maxFootprintEntries`: unlimited
 *
 * @example
 * ```ts
 * const rule: SorobanSimulationPolicyRule = {
 *   type: "soroban_simulation",
 *   maxResourceFeeStroops: 500_000,
 *   maxCpuInstructions: 50_000_000,
 *   maxMemoryBytes: 20_971_520,
 *   maxFootprintEntries: 32,
 * };
 * ```
 */
export interface SorobanSimulationPolicyRule {
  /** Rule discriminator. */
  type: "soroban_simulation";
  /**
   * Maximum resource fee (in stroops) the simulation may report.
   * Defaults to 1_000_000 stroops (0.1 XLM).
   */
  maxResourceFeeStroops?: number;
  /**
   * Maximum CPU instructions the simulation may consume.
   * Defaults to 100_000_000.
   */
  maxCpuInstructions?: number;
  /**
   * Maximum memory (in bytes) the simulation may consume.
   * Defaults to 41_943_040 bytes (40 MiB).
   */
  maxMemoryBytes?: number;
  /**
   * Maximum number of ledger entries in the simulated read/write footprint.
   * Omitted means the footprint size is not limited.
   */
  maxFootprintEntries?: number;
}

/**
 * Persistence and accounting backend for wallet policies.
 *
 * @example
 * ```ts
 * class InMemoryPolicyStore implements PolicyStore {
 *   async getPolicy(walletId: string) { return null; }
 *   async savePolicy(policy: Policy) {}
 *   async deletePolicy(walletId: string) {}
 *   async listPolicies() { return []; }
 *   async recordSpend() { return { dailyTotal: 0, txCount: 0 }; }
 *   async recordVelocity() { return 0; }
 * }
 * ```
 */
export interface PolicyStore {
  /** Returns the policy for a wallet, or `null` if none exists. */
  getPolicy(walletId: string): Promise<Policy | null>;
  /** Persists (creates or updates) a policy. */
  savePolicy(policy: Policy): Promise<void>;
  /** Deletes the policy for a wallet. */
  deletePolicy(walletId: string): Promise<void>;
  /** Lists all stored policies. */
  listPolicies(): Promise<Policy[]>;
  /**
   * Records a spend and returns the updated daily total and transaction count.
   *
   * @param walletId - Wallet the spend belongs to.
   * @param date - Day bucket (e.g. `YYYY-MM-DD`).
   * @param amount - Amount spent.
   * @param asset - Optional asset the amount is denominated in.
   */
  recordSpend(
    walletId: string,
    date: string,
    amount: number,
    asset?: string,
  ): Promise<{ dailyTotal: number; txCount: number }>;
  /**
   * Records a transaction timestamp for velocity tracking.
   *
   * @returns The number of transactions within the given window.
   */
  recordVelocity(walletId: string, timestamp: number, windowMs: number): Promise<number>;
  /**
   * Persists an immutable snapshot of a policy version (#500).
   *
   * @param version - The version snapshot to store.
   */
  savePolicyVersion?(version: PolicyVersion): Promise<void>;
  /**
   * Lists all stored versions for a policy, newest first (#500).
   *
   * @param policyId - Identifier of the policy.
   */
  listPolicyVersions?(policyId: string): Promise<PolicyVersion[]>;
  /**
   * Returns a single stored policy version, or `null` if not found (#500).
   *
   * @param policyId - Identifier of the policy.
   * @param version - Version number to fetch.
   */
  getPolicyVersion?(policyId: string, version: number): Promise<PolicyVersion | null>;
  /**
   * Rolls a policy back to a previously stored version (#500, #655).
   *
   * Only versions that were previously approved may be restored. Implementations
   * must reject (throw) when the requested version does not exist or was never
   * approved.
   *
   * @param policyId - Identifier of the policy.
   * @param version - Version number to restore.
   * @returns The restored policy, or `null` if the version does not exist.
   */
  rollbackPolicy?(policyId: string, version: number): Promise<Policy | null>;
  /**
   * Exports a policy in its serialisable form (#501, #654).
   *
   * @param walletId - Wallet whose policy should be exported.
   */
  exportPolicy?(walletId: string): Promise<PolicyExport | null>;
  /**
   * Imports a serialisable policy for a wallet (#501, #654).
   *
   * Implementations must validate the payload against the policy schema and
   * reject (throw) malformed payloads.
   *
   * @param walletId - Wallet the policy should be applied to.
   * @param data - The exported policy payload.
   */
  importPolicy?(walletId: string, data: PolicyExport): Promise<Policy>;
  /**
   * Marks a stored policy version as approved (#655).
   *
   * Only approved versions are eligible for rollback.
   *
   * @param policyId - Identifier of the policy.
   * @param version - Version number to approve.
   */
  approvePolicyVersion?(policyId: string, version: number): Promise<PolicyVersion>;
  /**
   * Lists approved versions for a policy, newest first (#655).
   *
   * @param policyId - Identifier of the policy.
   */
  listApprovedPolicyVersions?(policyId: string): Promise<PolicyVersion[]>;
}

/**
 * An immutable snapshot of a policy at a point in time (#500).
 *
 * @example
 * ```ts
 * const version: PolicyVersion = {
 *   id: "polv_123",
 *   policyId: "pol_123",
 *   version: 2,
 *   author: "admin@example.com",
 *   timestamp: new Date(),
 *   rules: [{ type: "max_operations", maxOperations: 5 }],
 * };
 * ```
 */
export interface PolicyVersion {
  /** Unique identifier of this version snapshot. */
  id: string;
  /** Identifier of the policy this version belongs to. */
  policyId: string;
  /** Monotonically increasing version number. */
  version: number;
  /** Author (user or service) that produced the change. */
  author: string;
  /** Timestamp at which the version was created. */
  timestamp: Date;
  /** Rules captured in this version. */
  rules: PolicyRule[];
  /**
   * Whether this version has been approved (#655).
   *
   * Only approved versions may be restored via rollback. Defaults to `false`
   * for versions created before approval tracking existed.
   */
  approved?: boolean;
  /** Timestamp at which the version was approved, if approved (#655). */
  approvedAt?: Date;
  /** Author (user or service) that approved the version, if approved (#655). */
  approvedBy?: string;
  /**
   * Deterministic content hash of the version's rules (#643).
   *
   * Used to verify that an immutable evaluation snapshot matches the version
   * it claims to represent.
   */
  contentHash?: string;
  /** ISO-8601 timestamp at which the snapshot was created (#643). */
  snapshotAt?: string;
}

/**
 * Names of the built-in policy templates (#501).
 */
export type PolicyTemplateName = "conservative" | "payroll" | "dapp-session";

/**
 * A named, reusable policy template (#501).
 *
 * @example
 * ```ts
 * const template: PolicyTemplate = {
 *   name: "conservative",
 *   description: "Low limits, strict allowlists.",
 *   rules: [{ type: "max_operations", maxOperations: 1 }],
 * };
 * ```
 */
export interface PolicyTemplate {
  /** Template identifier. */
  name: PolicyTemplateName;
  /** Human-readable description of the template. */
  description: string;
  /** Rules the template expands to. */
  rules: PolicyRule[];
}

/**
 * Serialisable policy shape used by import/export (#501).
 *
 * Timestamps are ISO-8601 strings so the payload is valid JSON.
 *
 * @example
 * ```ts
 * const exported: PolicyExport = {
 *   walletId: "wallet_abc",
 *   version: 1,
 *   rules: [{ type: "max_operations", maxOperations: 5 }],
 *   createdAt: new Date().toISOString(),
 * };
 * ```
 */
export interface PolicyExport {
  /** Wallet the policy applies to. */
  walletId: string;
  /** Version of the exported policy. */
  version: number;
  /** Rules contained in the exported policy. */
  rules: PolicyRule[];
  /** ISO-8601 creation timestamp. */
  createdAt: string;
  /**
   * Schema version of the export payload (#654).
   *
   * Omitted payloads are treated as schema version 1 for backwards
   * compatibility.
   */
  schemaVersion?: number;
}

/**
 * Result of validating an import payload against the policy schema (#654).
 */
export interface PolicyImportValidationResult {
  /** Whether the payload is valid and may be imported. */
  valid: boolean;
  /** Stable reason code describing the first validation failure, if any. */
  reasonCode?: PolicyReasonCode;
  /** Human-readable description of the first validation failure, if any. */
  reason?: string;
  /** All validation issues found, keyed by JSON path. */
  issues?: Array<{ path: string; message: string }>;
}

/**
 * Structured decision produced for a single rule during evaluation (#642).
 *
 * Unlike {@link DryRunRuleResult}, a decision carries the rule discriminator
 * and index so consumers can correlate decisions back to the policy without
 * re-inspecting the rule object.
 */
export interface PolicyRuleDecision {
  /** Zero-based index of the rule within the evaluated rule set. */
  index: number;
  /** Rule discriminator (e.g. `"spend_limit"`). */
  ruleType: PolicyRule["type"];
  /** Whether the rule passed. */
  passed: boolean;
  /** Stable machine-readable reason code; present only when `passed` is `false`. */
  reasonCode?: PolicyReasonCode;
  /** Human-readable explanation of the outcome. */
  reason?: string;
  /** Optional structured details (e.g. observed vs. allowed values). */
  details?: Record<string, unknown>;
}

/**
 * Result of a single rule evaluation during a dry run (#499).
 */
export interface DryRunRuleResult {
  /** The rule that was evaluated. */
  rule: PolicyRule;
  /** Whether the rule passed. */
  passed: boolean;
  /** Optional human-readable explanation for the outcome. */
  reason?: string;
  /**
   * Stable machine-readable reason code for the outcome (#653).
   *
   * Omitted when the rule passed; present when the rule failed.
   */
  reasonCode?: PolicyReasonCode;
  /** Zero-based index of the rule within the evaluated rule set (#642). */
  index?: number;
  /** Rule discriminator, mirroring `rule.type` (#642). */
  ruleType?: PolicyRule["type"];
  /** Optional structured details about the outcome (#642). */
  details?: Record<string, unknown>;
}

/**
 * Result of a dry-run policy evaluation (#499).
 *
 * @example
 * ```ts
 * const result: DryRunEvaluationResult = {
 *   approved: false,
 *   reason: "spend_limit exceeded",
 *   results: [{ rule: { type: "max_operations", maxOperations: 5 }, passed: true }],
 * };
 * ```
 */
export interface DryRunEvaluationResult {
  /** Whether the transaction would be approved. */
  approved: boolean;
  /** Overall reason for the decision, if any. */
  reason?: string;
  /**
   * Stable machine-readable reason code for the decision (#653).
   *
   * Omitted when `approved` is `true`; present when the transaction would be
   * rejected. SDK consumers should branch on this value rather than on the
   * human-readable `reason` string.
   */
  reasonCode?: PolicyReasonCode;
  /** Per-rule evaluation results, including matched rules. */
  results: DryRunRuleResult[];
  /** Structured per-rule decisions (#642). */
  decisions?: PolicyRuleDecision[];
  /** Policy version used for the evaluation, when known (#643). */
  policyVersion?: number;
  /** Content hash of the evaluated policy snapshot, when known (#643). */
  policyHash?: string;
  /** Whether the evaluation was performed in dry-run mode (#642). */
  dryRun?: boolean;
}

/**
 * Request payload for a policy dry-run evaluation (#642).
 *
 * @example
 * ```ts
 * const request: PolicyDryRunRequest = {
 *   walletId: "wallet_abc",
 *   transaction: { destination: "GABC...", amount: "10", asset: "XLM" },
 * };
 * ```
 */
export interface PolicyDryRunRequest {
  /** Wallet whose policy should be evaluated. */
  walletId: string;
  /** Transaction-like input to evaluate against the policy. */
  transaction: Record<string, unknown>;
  /** Optional explicit policy version to evaluate against (#643). */
  policyVersion?: number;
  /** Optional evaluation timestamp (ISO-8601); defaults to now. */
  evaluatedAt?: string;
}

/**
 * Response payload for a policy dry-run evaluation (#642).
 */
export interface PolicyDryRunResponse {
  /** Structured evaluation result. */
  result: DryRunEvaluationResult;
  /** Policy version used for the evaluation, when known (#643). */
  policyVersion?: number;
  /** Content hash of the evaluated policy snapshot, when known (#643). */
  policyHash?: string;
  /** ISO-8601 timestamp at which the dry run was evaluated. */
  evaluatedAt?: string;
}

/**
 * Immutable snapshot of a policy used for evaluation (#643).
 *
 * Snapshots are content-addressed: `contentHash` is a deterministic hash of
 * the canonicalised policy content and must not change for a given version.
 */
export interface PolicyEvaluationSnapshot {
  /** Identifier of the policy the snapshot was taken from. */
  policyId: string;
  /** Version number captured by the snapshot. */
  version: number;
  /** Deterministic content hash of the snapshot. */
  contentHash: string;
  /** Rules captured in the snapshot. */
  rules: PolicyRule[];
  /** ISO-8601 timestamp at which the snapshot was created. */
  createdAt: string;
}

/**
 * Impact summary for a single rule when previewing a policy change (#644).
 */
export interface PolicyRuleImpact {
  /** Rule discriminator. */
  ruleType: PolicyRule["type"];
  /** Kind of change applied to the rule. */
  change: "added" | "removed" | "modified" | "unchanged";
  /** Human-readable description of the impact. */
  description?: string;
}

/**
 * Preview of a proposed policy change and its impact (#644).
 *
 * @example
 * ```ts
 * const preview: PolicyChangePreview = {
 *   walletId: "wallet_abc",
 *   currentVersion: 1,
 *   proposedVersion: 2,
 *   changes: [{ ruleType: "max_operations", change: "modified" }],
 *   impact: { added: 0, removed: 0, modified: 1, unchanged: 0 },
 * };
 * ```
 */
export interface PolicyChangePreview {
  /** Wallet the change applies to. */
  walletId: string;
  /** Version of the currently active policy, if any. */
  currentVersion?: number;
  /** Version the proposed policy would receive, if any. */
  proposedVersion?: number;
  /** Per-rule change summary. */
  changes: PolicyRuleImpact[];
  /** Aggregate counts of rule changes. */
  impact: {
    added: number;
    removed: number;
    modified: number;
    unchanged: number;
  };
  /** Whether the proposed policy is valid and may be applied. */
  valid?: boolean;
  /** Stable reason code when the proposed policy is invalid. */
  reasonCode?: PolicyReasonCode;
  /** Human-readable explanation when the proposed policy is invalid. */
  reason?: string;
}

/**
 * Stable, machine-readable reason codes returned by policy evaluation (#653).
 *
 * These values are part of the public SDK contract: they are stable across
 * releases and safe for consumers to branch on. Human-readable `reason`
 * strings are informational only and may change.
 *
 * @example
 * ```ts
 * if (result.reasonCode === POLICY_REASON_CODES.SPEND_LIMIT_EXCEEDED) {
 *   // surface a spend-limit specific message
 * }
 * ```
 */
export const POLICY_REASON_CODES = {
  /** Per-transaction spend limit exceeded. */
  SPEND_LIMIT_EXCEEDED: "SPEND_LIMIT_EXCEEDED",
  /** Daily spend limit exceeded. */
  DAILY_SPEND_LIMIT_EXCEEDED: "DAILY_SPEND_LIMIT_EXCEEDED",
  /** Velocity (transaction count in window) limit exceeded. */
  VELOCITY_LIMIT_EXCEEDED: "VELOCITY_LIMIT_EXCEEDED",
  /** Destination is not in the allowlist. */
  DESTINATION_NOT_ALLOWED: "DESTINATION_NOT_ALLOWED",
  /** Destination is in the blocklist. */
  DESTINATION_BLOCKED: "DESTINATION_BLOCKED",
  /** Asset is not in the asset allowlist. */
  ASSET_NOT_ALLOWED: "ASSET_NOT_ALLOWED",
  /** Asset issuer is not in the issuer allowlist (#647). */
  ASSET_ISSUER_NOT_ALLOWED: "ASSET_ISSUER_NOT_ALLOWED",
  /** Asset issuer is in the issuer denylist (#647). */
  ASSET_ISSUER_DENIED: "ASSET_ISSUER_DENIED",
  /** Policy is not yet active (#645). */
  POLICY_NOT_ACTIVE: "POLICY_NOT_ACTIVE",
  /** Policy has expired (#645). */
  POLICY_EXPIRED: "POLICY_EXPIRED",
  /** Policy inheritance could not be resolved (#646). */
  POLICY_INHERITANCE_ERROR: "POLICY_INHERITANCE_ERROR",
  /** A required destination memo is missing (#652). */
  MEMO_REQUIRED: "MEMO_REQUIRED",
  /** Destination memo does not satisfy the configured requirement (#652). */
  MEMO_INVALID: "MEMO_INVALID",
  /** Session key is not authorized for the transaction. */
  SESSION_KEY_NOT_AUTHORIZED: "SESSION_KEY_NOT_AUTHORIZED",
  /** Session key has expired. */
  SESSION_KEY_EXPIRED: "SESSION_KEY_EXPIRED",
  /** Session key spend cap exceeded. */
  SESSION_KEY_SPEND_EXCEEDED: "SESSION_KEY_SPEND_EXCEEDED",
  /** Transaction time bounds violate the policy. */
  TIMEBOUNDS_EXCEEDED: "TIMEBOUNDS_EXCEEDED",
  /** Transaction is missing required time bounds. */
  TIMEBOUNDS_REQUIRED: "TIMEBOUNDS_REQUIRED",
  /** Transaction has more operations than allowed. */
  MAX_OPERATIONS_EXCEEDED: "MAX_OPERATIONS_EXCEEDED",
  /** Transaction fee exceeds the configured limit. */
  FEE_LIMIT_EXCEEDED: "FEE_LIMIT_EXCEEDED",
  /** Invoked contract is not in the contract allowlist. */
  CONTRACT_NOT_ALLOWED: "CONTRACT_NOT_ALLOWED",
  /** Invoked contract method is not in the contract allowlist. */
  CONTRACT_METHOD_NOT_ALLOWED: "CONTRACT_METHOD_NOT_ALLOWED",
  /** Invoked contract is not present in the verified registry. */
  CONTRACT_NOT_VERIFIED: "CONTRACT_NOT_VERIFIED",
  /** Invoked contract source hash does not match the expected hash. */
  CONTRACT_CODE_HASH_MISMATCH: "CONTRACT_CODE_HASH_MISMATCH",
  /** USD spend limit exceeded. */
  USD_SPEND_LIMIT_EXCEEDED: "USD_SPEND_LIMIT_EXCEEDED",
  /** Oracle price is stale or unavailable. */
  ORACLE_PRICE_UNAVAILABLE: "ORACLE_PRICE_UNAVAILABLE",
  /** Soroban simulation failed. */
  SIMULATION_FAILED: "SIMULATION_FAILED",
  /** Soroban simulation resource usage exceeded the configured limit. */
  SIMULATION_LIMIT_EXCEEDED: "SIMULATION_LIMIT_EXCEEDED",
  /** No policy is configured for the wallet. */
  NO_POLICY: "NO_POLICY",
  /** A rule is malformed or has invalid configuration. */
  MALFORMED_RULE: "MALFORMED_RULE",
  /** The policy itself is malformed or has invalid configuration. */
  MALFORMED_POLICY: "MALFORMED_POLICY",
  /** Evaluation options are malformed or invalid. */
  MALFORMED_OPTIONS: "MALFORMED_OPTIONS",
  /** A rule has an unknown or unsupported `type`. */
  UNKNOWN_RULE_TYPE: "UNKNOWN_RULE_TYPE",
  /** Evaluation failed due to an unexpected error. */
  EVALUATION_ERROR: "EVALUATION_ERROR",
  /** Requested policy version does not exist (#643). */
  POLICY_VERSION_NOT_FOUND: "POLICY_VERSION_NOT_FOUND",
  /** Policy snapshot content hash does not match the stored version (#643). */
  POLICY_SNAPSHOT_MISMATCH: "POLICY_SNAPSHOT_MISMATCH",
  /** Dry-run request input is malformed or invalid (#642). */
  MALFORMED_DRY_RUN_REQUEST: "MALFORMED_DRY_RUN_REQUEST",
  /** Policy change preview input is malformed or invalid (#644). */
  MALFORMED_CHANGE_PREVIEW: "MALFORMED_CHANGE_PREVIEW",
} as const;

/**
 * Union of all stable policy evaluation reason codes (#653).
 */
export type PolicyReasonCode =
  (typeof POLICY_REASON_CODES)[keyof typeof POLICY_REASON_CODES];

/**
 * Human-readable descriptions for each {@link PolicyReasonCode} (#653).
 *
 * Intended for logging and UI display; consumers should branch on the code
 * itself rather than on these strings.
 */
export const POLICY_REASON_CODE_DESCRIPTIONS: Record<PolicyReasonCode, string> = {
  SPEND_LIMIT_EXCEEDED: "Transaction amount exceeds the per-transaction spend limit.",
  DAILY_SPEND_LIMIT_EXCEEDED: "Transaction amount exceeds the rolling daily spend limit.",
  VELOCITY_LIMIT_EXCEEDED: "Transaction count exceeds the velocity limit for the window.",
  DESTINATION_NOT_ALLOWED: "Destination is not permitted by the allowlist.",
  DESTINATION_BLOCKED: "Destination is blocked by the blocklist.",
  ASSET_NOT_ALLOWED: "Asset is not permitted by the asset allowlist.",
  ASSET_ISSUER_NOT_ALLOWED: "Asset issuer is not permitted by the issuer allowlist.",
  ASSET_ISSUER_DENIED: "Asset issuer is blocked by the issuer denylist.",
  POLICY_NOT_ACTIVE: "Policy is not yet active.",
  POLICY_EXPIRED: "Policy has expired.",
  POLICY_INHERITANCE_ERROR: "Policy inheritance could not be resolved.",
  MEMO_REQUIRED: "A required destination memo is missing.",
  MEMO_INVALID: "Destination memo does not satisfy the configured requirement.",
  SESSION_KEY_NOT_AUTHORIZED: "Session key is not authorized for this transaction.",
  SESSION_KEY_EXPIRED: "Session key has expired.",
  SESSION_KEY_SPEND_EXCEEDED: "Session key spend cap has been exceeded.",
  TIMEBOUNDS_EXCEEDED: "Transaction time bounds violate the policy.",
  TIMEBOUNDS_REQUIRED: "Transaction is missing required time bounds.",
  MAX_OPERATIONS_EXCEEDED: "Transaction contains more operations than allowed.",
  FEE_LIMIT_EXCEEDED: "Transaction fee exceeds the configured limit.",
  CONTRACT_NOT_ALLOWED: "Invoked contract is not permitted by the contract allowlist.",
  CONTRACT_METHOD_NOT_ALLOWED: "Invoked contract method is not permitted by the allowlist.",
  CONTRACT_NOT_VERIFIED: "Invoked contract is not present in the verified contract registry.",
  CONTRACT_CODE_HASH_MISMATCH: "Invoked contract source hash does not match the expected hash.",
  USD_SPEND_LIMIT_EXCEEDED: "Transaction USD value exceeds the configured USD spend limit.",
  ORACLE_PRICE_UNAVAILABLE: "Oracle price is stale or unavailable.",
  SIMULATION_FAILED: "Soroban simulation failed.",
  SIMULATION_LIMIT_EXCEEDED: "Soroban simulation resource usage exceeds the configured limit.",
  NO_POLICY: "No policy is configured for the wallet.",
  MALFORMED_RULE: "A policy rule is malformed or has invalid configuration.",
  MALFORMED_POLICY: "The policy is malformed or has invalid configuration.",
  MALFORMED_OPTIONS: "Evaluation options are malformed or invalid.",
  UNKNOWN_RULE_TYPE: "A policy rule has an unknown or unsupported type.",
  EVALUATION_ERROR: "Policy evaluation failed due to an unexpected error.",
  POLICY_VERSION_NOT_FOUND: "The requested policy version does not exist.",
  POLICY_SNAPSHOT_MISMATCH: "Policy snapshot content hash does not match the stored version.",
  MALFORMED_DRY_RUN_REQUEST: "The dry-run request is malformed or invalid.",
  MALFORMED_CHANGE_PREVIEW: "The policy change preview input is malformed or invalid.",
};
