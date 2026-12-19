import type { Transaction, Operation, Asset } from "@stellar/stellar-sdk";
import type {
  Policy,
  PolicyRule,
  SpendLimit,
  VelocityRule,
  AllowlistRule,
  BlocklistRule,
  AssetAllowlistRule,
  SessionKeyPolicyRule,
  TimeBoundsRule,
  MaxOperationsRule,
  FeeLimitRule,
  ContractAllowlistRule,
} from "@lumen/types";
import type { PolicyReasonCode } from "@lumen/types";
import { validateTimeBounds } from "@lumen/core";

/**
 * Payment rule with optional destination memo requirements.
 */
export interface MemoRequirement {
  /** When true, a transaction memo must be present. */
  required?: boolean;
  /** Required memo type. */
  type?: "text" | "id" | "hash" | "return";
  /** Regular expression the memo value must match. */
  pattern?: string;
  /** Maximum memo value length. */
  maxLength?: number;
}

export interface PaymentRule {
  type: "payment";
  memoRequirement?: MemoRequirement;
}

export interface EvaluateOpts {
  walletAddress: string;
  transaction: Transaction;
  /** When true, amount fields in the explain trace are redacted. */
  redactAmounts?: boolean;
  /** Maximum number of trace entries to record (defaults to 50). */
  maxTraceEntries?: number;
  /**
   * Injectable clock returning the current time in epoch milliseconds.
   * Defaults to `Date.now`. Used to evaluate policy activation/expiry
   * windows and session-key expiry deterministically.
   */
  now?: () => number;
}

export interface EvaluateAuthEntryOpts {
  walletAddress: string;
  /** Every contract function in the auth entry's invocation tree. */
  invocations: Array<{ contractId: string; functionName: string }>;
}

export interface EvaluateResult {
  approved: boolean;
  reason?: string;
  /** Stable machine-readable reason code; undefined when approved. */
  reasonCode?: PolicyReasonCode;
}

export interface RuleEvaluationResult {
  index: number;
  type: PolicyRule["type"];
  approved: boolean;
  reason?: string;
  /** Stable machine-readable reason code; undefined when approved. */
  reasonCode?: PolicyReasonCode;
  /** Remaining allowance after this rule is applied, when applicable. */
  remaining?: {
    /** Remaining velocity transactions within the window. */
    velocityRemaining?: number;
    /** Remaining daily spend allowance for the rule's asset. */
    spendRemaining?: string;
    /** Remaining session-key spend allowance. */
    sessionSpendRemaining?: string;
  };
}

export interface EvaluateWithDetailsResult {
  approved: boolean;
  reason?: string;
  /** Stable machine-readable reason code; undefined when approved. */
  reasonCode?: PolicyReasonCode;
  results: RuleEvaluationResult[];
}

export interface PolicyTraceEntry {
  /** Stable identifier for the rule: `${type}:${index}`. */
  ruleId: string;
  /** Relevant inputs the rule was evaluated against (amounts may be redacted). */
  inputs: Record<string, unknown>;
  outcome: "approved" | "rejected";
  reason?: string;
  /** Stable machine-readable reason code; undefined when approved. */
  reasonCode?: PolicyReasonCode;
}

export interface PolicyTrace {
  entries: PolicyTraceEntry[];
  /** True when the trace was capped and entries were dropped. */
  truncated: boolean;
  /** Number of entries omitted due to the cap. */
  omittedCount: number;
}

export interface EvaluateWithAuditResult extends EvaluateResult {
  rulesEvaluated: string[];
  trace: PolicyTrace;
}

/**
 * A single per-rule decision produced by the pure trace evaluator.
 */
export interface PolicyRuleDecision {
  /** Stable identifier for the rule: `${type}:${index}`. */
  ruleId: string;
  /** Rule type. */
  type: PolicyRule["type"];
  /** True when the rule's condition matched the request. */
  matched: boolean;
  /** Effect of the rule on the overall decision. */
  effect: "allow" | "deny" | "neutral";
  /** Human-readable reason when the rule rejected the request. */
  reason?: string;
  /** Stable machine-readable reason code when the rule rejected the request. */
  reasonCode?: PolicyReasonCode;
}

/**
 * Result of the pure policy trace evaluator.
 */
export interface PolicyTraceEvaluationResult {
  approved: boolean;
  /** Identifier of the rule that determined the decision, when applicable. */
  matchedRuleId?: string;
  reason?: string;
  reasonCode?: PolicyReasonCode;
  /** Ordered list of per-rule decisions. */
  decisions: PolicyRuleDecision[];
}

/**
 * Input accepted by the pure trace evaluator and diff/impact helpers.
 */
export interface PolicyTraceInput {
  walletAddress: string;
  transaction: Transaction;
  /** Optional clock override (epoch milliseconds). */
  now?: number;
}

/**
 * A single rule-level change between two policies.
 */
export interface PolicyRuleChange {
  ruleId: string;
  type: PolicyRule["type"];
  before?: PolicyRule;
  after?: PolicyRule;
}

/**
 * Structured diff between an active policy snapshot and a proposed policy.
 */
export interface PolicyDiff {
  added: PolicyRuleChange[];
  removed: PolicyRuleChange[];
  modified: PolicyRuleChange[];
  unchanged: PolicyRuleChange[];
}

/**
 * A single sample request whose decision flipped between policies.
 */
export interface PolicyDecisionFlip {
  label?: string;
  before: PolicyTraceEvaluationResult;
  after: PolicyTraceEvaluationResult;
}

/**
 * Structured impact summary of a proposed policy change.
 */
export interface PolicyImpactSummary {
  totalSamples: number;
  flipped: number;
  approvedBefore: number;
  approvedAfter: number;
  flips: PolicyDecisionFlip[];
}

/**
 * Result of comparing an active policy with a proposed policy.
 */
export interface PolicyPreviewResult {
  diff: PolicyDiff;
  impact: PolicyImpactSummary;
}

const DEFAULT_MAX_TRACE_ENTRIES = 50;
const REDACTED_AMOUNT = "[redacted]";

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => stableStringify(v)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`)
    .join(",")}}`;
}

function rulesEqual(a: PolicyRule, b: PolicyRule): boolean {
  return stableStringify(a) === stableStringify(b);
}

/**
 * Pure, side-effect-free evaluation of a policy against a request.
 *
 * Unlike `PolicyEngine.evaluate`, this function never mutates tracking state,
 * performs no signing, and makes no network calls. It is shared by the
 * dry-run endpoint and the policy change preview.
 */
export function evaluatePolicyWithTrace(
  input: PolicyTraceInput,
  policy: Policy | null,
  options: { defaultPolicy?: "allow" | "deny" } = {},
): PolicyTraceEvaluationResult {
  const defaultPolicy = options.defaultPolicy ?? "allow";
  const decisions: PolicyRuleDecision[] = [];

  if (!policy) {
    const approved = defaultPolicy === "allow";
    return {
      approved,
      reason: approved ? undefined : `No policy found for wallet ${input.walletAddress}`,
      reasonCode: approved ? undefined : "NO_POLICY",
      decisions,
    };
  }

  if (!Array.isArray(policy.rules)) {
    return {
      approved: false,
      reason: "Policy has malformed rules",
      reasonCode: "MALFORMED_POLICY",
      decisions,
    };
  }

  const now = typeof input.now === "number" && Number.isFinite(input.now)
    ? input.now
    : Date.now();

  const window = policy as unknown as PolicyWindow;
  if (typeof window.activationAt === "number" && Number.isFinite(window.activationAt)) {
    if (now < window.activationAt) {
      return {
        approved: false,
        reason: `Policy is not active until ${new Date(window.activationAt).toISOString()}`,
        reasonCode: "POLICY_NOT_ACTIVE",
        decisions,
      };
    }
  }
  if (typeof window.expiresAt === "number" && Number.isFinite(window.expiresAt)) {
    if (now >= window.expiresAt) {
      return {
        approved: false,
        reason: `Policy expired at ${new Date(window.expiresAt).toISOString()}`,
        reasonCode: "POLICY_EXPIRED",
        decisions,
      };
    }
  }

  // A stateless engine instance is used purely to reuse rule evaluation logic.
  // No tracking state is ever written because only non-recording helpers run.
  const evaluator = new PolicyEngine({ defaultPolicy, now: () => now });
  const evalOpts: EvaluateOpts = {
    walletAddress: input.walletAddress,
    transaction: input.transaction,
    now: () => now,
  };

  let firstFailure: { ruleId: string; reason?: string; reasonCode?: PolicyReasonCode } | undefined;

  for (let index = 0; index < policy.rules.length; index++) {
    const rule = policy.rules[index];
    const ruleType = typeof rule?.type === "string" ? rule.type : "unknown";
    const ruleId = `${ruleType}:${index}`;
    const result = evaluator.evaluateRuleDryRun(rule, evalOpts);

    if (result.approved) {
      decisions.push({ ruleId, type: ruleType as PolicyRule["type"], matched: false, effect: "neutral" });
    } else {
      decisions.push({
        ruleId,
        type: ruleType as PolicyRule["type"],
        matched: true,
        effect: "deny",
        reason: result.reason,
        reasonCode: result.reasonCode,
      });
      if (firstFailure === undefined) {
        firstFailure = { ruleId, reason: result.reason, reasonCode: result.reasonCode };
      }
    }
  }

  if (firstFailure) {
    return {
      approved: false,
      matchedRuleId: firstFailure.ruleId,
      reason: firstFailure.reason,
      reasonCode: firstFailure.reasonCode,
      decisions,
    };
  }

  return { approved: true, decisions };
}

/**
 * Pure diff between an active policy snapshot and a proposed policy.
 *
 * Rules are matched by `type` (the same precedence semantics used by policy
 * inheritance). No state is mutated and no network calls are made.
 */
export function diffPolicies(
  active: Policy | null,
  proposed: Policy | null,
): PolicyDiff {
  const activeRules = active && Array.isArray(active.rules) ? active.rules : [];
  const proposedRules = proposed && Array.isArray(proposed.rules) ? proposed.rules : [];

  const activeByType = new Map<string, PolicyRule>();
  activeRules.forEach((rule, index) => {
    if (rule && typeof rule.type === "string") {
      activeByType.set(rule.type, rule);
    }
    void index;
  });

  const proposedByType = new Map<string, PolicyRule>();
  proposedRules.forEach((rule) => {
    if (rule && typeof rule.type === "string") {
      proposedByType.set(rule.type, rule);
    }
  });

  const added: PolicyRuleChange[] = [];
  const removed: PolicyRuleChange[] = [];
  const modified: PolicyRuleChange[] = [];
  const unchanged: PolicyRuleChange[] = [];

  for (const [type, after] of proposedByType.entries()) {
    const before = activeByType.get(type);
    if (!before) {
      added.push({ ruleId: type, type: after.type, after });
    } else if (rulesEqual(before, after)) {
      unchanged.push({ ruleId: type, type: after.type, before, after });
    } else {
      modified.push({ ruleId: type, type: after.type, before, after });
    }
  }

  for (const [type, before] of activeByType.entries()) {
    if (!proposedByType.has(type)) {
      removed.push({ ruleId: type, type: before.type, before });
    }
  }

  return { added, removed, modified, unchanged };
}

/**
 * Pure preview of a proposed policy change: computes the rule diff and a
 * structured impact summary over the supplied sample requests.
 */
export function previewPolicyChange(
  active: Policy | null,
  proposed: Policy | null,
  samples: Array<{ label?: string; input: PolicyTraceInput }>,
  options: { defaultPolicy?: "allow" | "deny" } = {},
): PolicyPreviewResult {
  const diff = diffPolicies(active, proposed);
  const flips: PolicyDecisionFlip[] = [];
  let approvedBefore = 0;
  let approvedAfter = 0;

  for (const sample of samples) {
    const before = evaluatePolicyWithTrace(sample.input, active, options);
    const after = evaluatePolicyWithTrace(sample.input, proposed, options);
    if (before.approved) approvedBefore++;
    if (after.approved) approvedAfter++;
    if (before.approved !== after.approved) {
      flips.push({ label: sample.label, before, after });
    }
  }

  return {
    diff,
    impact: {
      totalSamples: samples.length,
      flipped: flips.length,
      approvedBefore,
      approvedAfter,
      flips,
    },
  };
}

export interface PolicyEngineOptions {
  defaultPolicy?: "allow" | "deny";
  /**
   * Injectable clock returning the current time in epoch milliseconds.
   * Defaults to `Date.now`. Individual evaluations may override this via
   * `EvaluateOpts.now`.
   */
  now?: () => number;
}

/**
 * Activation/expiry window semantics for a policy:
 * - `activationAt` is inclusive: the policy is active when `now >= activationAt`.
 * - `expiresAt` is exclusive: the policy is expired when `now >= expiresAt`.
 * Both values are epoch milliseconds. A missing bound means unbounded.
 */
export interface PolicyWindow {
  activationAt?: number;
  expiresAt?: number;
}

/**
 * Explicit override applied when resolving an inherited policy. Overrides are
 * applied after the parent chain has been merged, with child-wins precedence.
 */
export interface PolicyOverride {
  /** Rule type to override (e.g. "spend_limit"). */
  type: PolicyRule["type"];
  /** Replacement rule. When omitted, the matching rule is removed. */
  rule?: PolicyRule;
}

/**
 * A policy that may inherit rules from a parent policy and apply explicit
 * overrides on top of the inherited rules.
 */
export interface InheritablePolicy extends Policy {
  parentId?: string;
  overrides?: PolicyOverride[];
  activationAt?: number;
  expiresAt?: number;
}

export interface ResolvedPolicyResult {
  policy: Policy | null;
  /** Chain of policy ids from root to leaf, when resolution succeeded. */
  chain: string[];
  error?: string;
  errorCode?: PolicyReasonCode;
}

/**
 * Named policy templates that operators can use as a starting point when
 * configuring a wallet policy. Each template is a list of rules that is
 * validated against the same rule schemas used by the server's
 * `PolicyRequestSchema`.
 */
export const POLICY_TEMPLATES: Record<string, PolicyRule[]> = {
  conservative: [
    {
      type: "spend_limit",
      asset: "native",
      maxPerTx: "100",
      maxDaily: "500",
    } as SpendLimit,
    {
      type: "velocity",
      windowMinutes: 60,
      maxTransactions: 10,
    } as VelocityRule,
    {
      type: "max_operations",
      maxOperations: 5,
    } as MaxOperationsRule,
    {
      type: "timebounds",
      maxWindowSeconds: 300,
      allowUnbounded: false,
    } as TimeBoundsRule,
  ],
  payroll: [
    {
      type: "spend_limit",
      asset: "native",
      maxPerTx: "10000",
      maxDaily: "50000",
    } as SpendLimit,
    {
      type: "velocity",
      windowMinutes: 1440,
      maxTransactions: 100,
    } as VelocityRule,
    {
      type: "max_operations",
      maxOperations: 100,
    } as MaxOperationsRule,
  ],
  "dapp-session": [
    {
      type: "velocity",
      windowMinutes: 15,
      maxTransactions: 20,
    } as VelocityRule,
    {
      type: "max_operations",
      maxOperations: 10,
    } as MaxOperationsRule,
    {
      type: "fee_limit",
      maxFeeStroops: 100000,
    } as FeeLimitRule,
  ],
};

/**
 * Return a copy of the named template's rules, or `null` if the template does
 * not exist.
 */
export function getTemplate(name: string): PolicyRule[] | null {
  const template = POLICY_TEMPLATES[name];
  if (!template) {
    return null;
  }
  return template.map((rule) => ({ ...rule }));
}

/**
 * Validate a list of policy rules against the rule schemas.
 *
 * This mirrors the validation performed by the server's `PolicyRequestSchema`
 * so that templates and imported policies are rejected before they are stored.
 * Returns `{ valid: true }` on success or `{ valid: false, errors }` with a
 * list of human-readable problems.
 */
export function validatePolicyRules(
  rules: unknown,
): { valid: true } | { valid: false; errors: string[] } {
  const errors: string[] = [];

  if (!Array.isArray(rules)) {
    return { valid: false, errors: ["rules must be an array"] };
  }

  const isFiniteNumber = (v: unknown): v is number =>
    typeof v === "number" && Number.isFinite(v);
  const isNonEmptyString = (v: unknown): v is string =>
    typeof v === "string" && v.length > 0;
  const isAmountString = (v: unknown): v is string =>
    typeof v === "string" && v.length > 0 && !Number.isNaN(parseFloat(v));

  rules.forEach((rule, index) => {
    const prefix = `rules[${index}]`;
    if (!rule || typeof rule !== "object") {
      errors.push(`${prefix} must be an object`);
      return;
    }
    const r = rule as Record<string, unknown>;
    if (typeof r.type !== "string") {
      errors.push(`${prefix}.type must be a string`);
      return;
    }

    switch (r.type) {
      case "spend_limit":
        if (!isAmountString(r.maxPerTx)) {
          errors.push(`${prefix}.maxPerTx must be a numeric string`);
        }
        if (!isAmountString(r.maxDaily)) {
          errors.push(`${prefix}.maxDaily must be a numeric string`);
        }
        break;
      case "velocity":
        if (!isFiniteNumber(r.windowMinutes) || r.windowMinutes < 0) {
          errors.push(`${prefix}.windowMinutes must be a non-negative number`);
        }
        if (!isFiniteNumber(r.maxTransactions) || r.maxTransactions < 0) {
          errors.push(`${prefix}.maxTransactions must be a non-negative number`);
        }
        break;
      case "allowlist":
      case "blocklist":
        if (!Array.isArray(r.destinations) || !r.destinations.every(isNonEmptyString)) {
          errors.push(`${prefix}.destinations must be an array of strings`);
        }
        break;
      case "asset_allowlist":
        if (!Array.isArray(r.assets) || !r.assets.every(isNonEmptyString)) {
          errors.push(`${prefix}.assets must be an array of strings`);
        }
        if (
          r.allowedIssuers !== undefined &&
          (!Array.isArray(r.allowedIssuers) || !r.allowedIssuers.every(isNonEmptyString))
        ) {
          errors.push(`${prefix}.allowedIssuers must be an array of strings`);
        }
        if (
          r.deniedIssuers !== undefined &&
          (!Array.isArray(r.deniedIssuers) || !r.deniedIssuers.every(isNonEmptyString))
        ) {
          errors.push(`${prefix}.deniedIssuers must be an array of strings`);
        }
        break;
      case "payment":
        if (r.memoRequirement !== undefined) {
          if (!r.memoRequirement || typeof r.memoRequirement !== "object") {
            errors.push(`${prefix}.memoRequirement must be an object`);
          } else {
            const memo = r.memoRequirement as Record<string, unknown>;
            if (memo.required !== undefined && typeof memo.required !== "boolean") {
              errors.push(`${prefix}.memoRequirement.required must be a boolean`);
            }
            if (
              memo.type !== undefined &&
              memo.type !== "text" &&
              memo.type !== "id" &&
              memo.type !== "hash" &&
              memo.type !== "return"
            ) {
              errors.push(`${prefix}.memoRequirement.type is not a known memo type`);
            }
            if (memo.pattern !== undefined && typeof memo.pattern !== "string") {
              errors.push(`${prefix}.memoRequirement.pattern must be a string`);
            }
            if (
              memo.maxLength !== undefined &&
              (!isFiniteNumber(memo.maxLength) || memo.maxLength < 0)
            ) {
              errors.push(`${prefix}.memoRequirement.maxLength must be a non-negative number`);
            }
          }
        }
        break;
      case "policy_window":
        if (r.activationAt !== undefined && !isFiniteNumber(r.activationAt)) {
          errors.push(`${prefix}.activationAt must be a number`);
        }
        if (r.expiresAt !== undefined && !isFiniteNumber(r.expiresAt)) {
          errors.push(`${prefix}.expiresAt must be a number`);
        }
        if (
          isFiniteNumber(r.activationAt) &&
          isFiniteNumber(r.expiresAt) &&
          r.expiresAt <= r.activationAt
        ) {
          errors.push(`${prefix}.expiresAt must be greater than activationAt`);
        }
        break;
      case "session_key":
        if (!isNonEmptyString(r.sessionPublicKey)) {
          errors.push(`${prefix}.sessionPublicKey must be a string`);
        }
        if (!isFiniteNumber(r.expiresAt)) {
          errors.push(`${prefix}.expiresAt must be a number`);
        }
        if (!isAmountString(r.maxSpend)) {
          errors.push(`${prefix}.maxSpend must be a numeric string`);
        }
        break;
      case "timebounds":
        if (!isFiniteNumber(r.maxWindowSeconds) || r.maxWindowSeconds < 0) {
          errors.push(`${prefix}.maxWindowSeconds must be a non-negative number`);
        }
        break;
      case "max_operations":
        if (!isFiniteNumber(r.maxOperations) || r.maxOperations < 0) {
          errors.push(`${prefix}.maxOperations must be a non-negative number`);
        }
        break;
      case "fee_limit":
        if (!isFiniteNumber(r.maxFeeStroops) || r.maxFeeStroops < 0) {
          errors.push(`${prefix}.maxFeeStroops must be a non-negative number`);
        }
        break;
      case "contract_allowlist":
        if (!Array.isArray(r.allowedContracts)) {
          errors.push(`${prefix}.allowedContracts must be an array`);
        }
        break;
      default:
        errors.push(`${prefix}.type "${r.type}" is not a known rule type`);
    }
  });

  return errors.length === 0 ? { valid: true } : { valid: false, errors };
}

export class PolicyEngine {
  private policies: Map<string, Policy> = new Map();
  private readonly defaultPolicy: "allow" | "deny";
  private readonly clock: () => number;

  // In-memory tracking for spend limit and velocity
  private readonly spendTracking: Map<
    string,
    Map<string, { dailyTotal: number; txCount: number }>
  > = new Map();
  private readonly velocityTracking: Map<string, number[]> = new Map();
  private readonly sessionSpendTracking: Map<string, number> = new Map();

  // Cache of resolved (inheritance-merged) policies keyed by walletId.
  private readonly resolvedCache: Map<string, Policy> = new Map();

  constructor(options: PolicyEngineOptions = {}) {
    this.defaultPolicy = options.defaultPolicy ?? "allow";
    this.clock = options.now ?? (() => Date.now());
  }

  addPolicy(policy: Policy): void {
    // Store the policy as-is so that the `version` field (used for ETag-based
    // optimistic concurrency control in the server) is preserved unchanged.
    this.policies.set(policy.walletId, policy);
    this.resolvedCache.clear();
  }

  removePolicy(walletId: string): void {
    this.policies.delete(walletId);
    this.spendTracking.delete(walletId);
    this.velocityTracking.delete(walletId);
    this.resolvedCache.clear();
  }

  /**
   * Invalidate the cached policy and all in-memory tracking state for a wallet.
   *
   * This is the entry point used by the Redis pub/sub subscriber
   * (`lumen:policies:updated`) so that every cluster replica drops stale
   * policy data as soon as an admin update is published. The next evaluation
   * for the wallet will fall back to the default policy until the updated
   * policy is re-loaded into the engine.
   */
  invalidatePolicy(walletId: string): void {
    this.removePolicy(walletId);
  }

  /**
   * Invalidate every cached policy and all tracking state.
   *
   * Useful when a bulk policy update event is received and the subscriber
   * cannot determine which wallets were affected.
   */
  invalidateAllPolicies(): void {
    this.policies.clear();
    this.spendTracking.clear();
    this.velocityTracking.clear();
    this.sessionSpendTracking.clear();
    this.resolvedCache.clear();
  }

  /**
   * Resolve a policy, walking its `parentId` chain and applying explicit
   * `overrides` with child-wins precedence.
   *
   * Resolution order: root rules first, then each descendant's rules (which
   * replace same-typed rules from the parent), then the descendant's explicit
   * `overrides` (which replace or remove matching rules). Results are cached
   * until the policy set is mutated.
   *
   * Failure semantics (fail closed):
   * - Missing parent -> `INHERITANCE_PARENT_MISSING`
   * - Cycle in the chain -> `INHERITANCE_CYCLE`
   */
  resolvePolicy(walletId: string): ResolvedPolicyResult {
    const cached = this.resolvedCache.get(walletId);
    if (cached) {
      return { policy: cached, chain: this.buildChain(walletId) };
    }

    const chain: string[] = [];
    const seen = new Set<string>();
    let currentId: string | undefined = walletId;
    const chainPolicies: InheritablePolicy[] = [];

    while (currentId !== undefined) {
      if (seen.has(currentId)) {
        return {
          policy: null,
          chain,
          error: `Policy inheritance cycle detected at ${currentId}`,
          errorCode: "INHERITANCE_CYCLE",
        };
      }
      seen.add(currentId);
      const policy = this.policies.get(currentId) as InheritablePolicy | undefined;
      if (!policy) {
        return {
          policy: null,
          chain,
          error: `Policy parent ${currentId} not found`,
          errorCode: "INHERITANCE_PARENT_MISSING",
        };
      }
      chain.push(currentId);
      chainPolicies.push(policy);
      currentId = policy.parentId;
    }

    // Merge from root to leaf so that children win over parents.
    const merged: PolicyRule[] = [];
    for (let i = chainPolicies.length - 1; i >= 0; i--) {
      const p = chainPolicies[i];
      if (Array.isArray(p.rules)) {
        for (const rule of p.rules) {
          const existingIndex = merged.findIndex((r) => r.type === rule.type);
          if (existingIndex >= 0) {
            merged[existingIndex] = rule;
          } else {
            merged.push(rule);
          }
        }
      }
      if (Array.isArray(p.overrides)) {
        for (const override of p.overrides) {
          const existingIndex = merged.findIndex((r) => r.type === override.type);
          if (override.rule === undefined) {
            if (existingIndex >= 0) {
              merged.splice(existingIndex, 1);
            }
          } else if (existingIndex >= 0) {
            merged[existingIndex] = override.rule;
          } else {
            merged.push(override.rule);
          }
        }
      }
    }

    const leaf = chainPolicies[0];
    const resolved: Policy = {
      ...leaf,
      rules: merged,
    };
    this.resolvedCache.set(walletId, resolved);
    return { policy: resolved, chain };
  }

  private buildChain(walletId: string): string[] {
    const chain: string[] = [];
    const seen = new Set<string>();
    let currentId: string | undefined = walletId;
    while (currentId !== undefined && !seen.has(currentId)) {
      seen.add(currentId);
      const policy = this.policies.get(currentId) as InheritablePolicy | undefined;
      if (!policy) break;
      chain.push(currentId);
      currentId = policy.parentId;
    }
    return chain;
  }

  /**
   * Evaluate a policy's activation/expiry window against the effective clock.
   * Returns `null` when the policy is active, or a rejection result otherwise.
   */
  private evaluatePolicyWindow(
    policy: Policy,
    opts: EvaluateOpts,
  ): EvaluateResult | null {
    const window = policy as unknown as PolicyWindow;
    const now = this.getNow(opts);

    if (typeof window.activationAt === "number" && Number.isFinite(window.activationAt)) {
      if (now < window.activationAt) {
        return {
          approved: false,
          reason: `Policy is not active until ${new Date(window.activationAt).toISOString()}`,
          reasonCode: "POLICY_NOT_ACTIVE",
        };
      }
    }

    if (typeof window.expiresAt === "number" && Number.isFinite(window.expiresAt)) {
      if (now >= window.expiresAt) {
        return {
          approved: false,
          reason: `Policy expired at ${new Date(window.expiresAt).toISOString()}`,
          reasonCode: "POLICY_EXPIRED",
        };
      }
    }

    return null;
  }

  private getNow(opts?: EvaluateOpts): number {
    if (opts && typeof opts.now === "function") {
      return opts.now();
    }
    return this.clock();
  }

  /**
   * Return the stored policy for a wallet, including its `version` field.
   *
   * The server uses this to compare the stored version against the
   * `If-Match` header on PUT /policy/:walletId.
   */
  getPolicy(walletId: string): Policy | null {
    return this.policies.get(walletId) ?? null;
  }

  listPolicies(): Policy[] {
    return Array.from(this.policies.values());
  }

  evaluate(opts: EvaluateOpts): EvaluateResult {
    const { approved, reason, reasonCode } = this.evaluateWithAudit(opts);
    const result: EvaluateResult = { approved };
    if (reason !== undefined) {
      result.reason = reason;
    }
    if (reasonCode !== undefined) {
      result.reasonCode = reasonCode;
    }
    return result;
  }

  /**
   * Evaluate a transaction against the stored policy without mutating any
   * state (spend/velocity/session tracking) and without recording anything.
   *
   * This is the entry point for the dry-run endpoint
   * (`POST /policy/:walletId/evaluate`) and the CLI `policy-simulate` command.
   * It returns the overall decision plus the per-rule results.
   */
  evaluateDryRun(opts: EvaluateOpts): EvaluateWithDetailsResult {
    try {
      if (!opts || typeof opts !== "object") {
        return {
          approved: false,
          reason: "Malformed evaluation options",
          reasonCode: "MALFORMED_OPTIONS",
          results: [],
        };
      }

      const resolved = this.resolvePolicy(opts.walletAddress);
      if (resolved.errorCode) {
        return {
          approved: false,
          reason: resolved.error,
          reasonCode: resolved.errorCode,
          results: [],
        };
      }
      const policy = resolved.policy;

      if (!policy) {
        const approved = this.defaultPolicy === "allow";
        return {
          approved,
          reason: approved
            ? undefined
            : `No policy found for wallet ${opts.walletAddress}`,
          reasonCode: approved ? undefined : "NO_POLICY",
          results: [],
        };
      }

      if (!Array.isArray(policy.rules)) {
        return {
          approved: false,
          reason: "Policy has malformed rules",
          reasonCode: "MALFORMED_POLICY",
          results: [],
        };
      }

      const windowResult = this.evaluatePolicyWindow(policy, opts);
      if (windowResult) {
        return { ...windowResult, results: [] };
      }

      // Reuse the pure trace evaluator so dry-run and preview share semantics.
      const trace = evaluatePolicyWithTrace(
        {
          walletAddress: opts.walletAddress,
          transaction: opts.transaction,
          now: this.getNow(opts),
        },
        policy,
        { defaultPolicy: this.defaultPolicy },
      );

      const results: RuleEvaluationResult[] = trace.decisions.map((decision, index) => ({
        index,
        type: decision.type,
        approved: decision.effect !== "deny",
        reason: decision.reason,
        reasonCode: decision.reasonCode,
      }));

      return {
        approved: trace.approved,
        reason: trace.reason,
        reasonCode: trace.reasonCode,
        results,
      };
    } catch (err) {
      return {
        approved: false,
        reason: `Policy evaluation failed closed: ${err instanceof Error ? err.message : String(err)}`,
        reasonCode: "EVALUATION_ERROR",
        results: [],
      };
    }
  }

  evaluateWithAudit(opts: EvaluateOpts): EvaluateResult & { rulesEvaluated: string[] } {
    const rulesEvaluated: string[] = [];
    const trace = this.createTraceCollector(opts);
    try {
      if (!opts || typeof opts !== "object") {
        return {
          approved: false,
          reason: "Malformed evaluation options",
          reasonCode: "MALFORMED_OPTIONS",
          rulesEvaluated,
          trace: trace.finish(),
        };
      }

      const resolved = this.resolvePolicy(opts.walletAddress);
      if (resolved.errorCode) {
        return {
          approved: false,
          reason: resolved.error,
          reasonCode: resolved.errorCode,
          rulesEvaluated,
          trace: trace.finish(),
        };
      }
      const policy = resolved.policy;

      if (!policy) {
        const approved = this.defaultPolicy === "allow";
        return {
          approved,
          reason: approved
            ? undefined
            : `No policy found for wallet ${opts.walletAddress}`,
          reasonCode: approved ? undefined : "NO_POLICY",
          rulesEvaluated,
          trace: trace.finish(),
        };
      }

      if (!Array.isArray(policy.rules)) {
        return {
          approved: false,
          reason: "Policy has malformed rules",
          reasonCode: "MALFORMED_POLICY",
          rulesEvaluated,
          trace: trace.finish(),
        };
      }

      const windowResult = this.evaluatePolicyWindow(policy, opts);
      if (windowResult) {
        return { ...windowResult, rulesEvaluated, trace: trace.finish() };
      }

      for (let index = 0; index < policy.rules.length; index++) {
        const rule = policy.rules[index];
        const ruleType = typeof rule?.type === "string" ? rule.type : "unknown";
        rulesEvaluated.push(ruleType);
        const result = this.evaluateRule(rule, opts);
        trace.record(ruleType, index, rule, opts, result);
        if (!result.approved) {
          return { ...result, rulesEvaluated, trace: trace.finish() };
        }
      }

      return { approved: true, rulesEvaluated, trace: trace.finish() };
    } catch (err) {
      return {
        approved: false,
        reason: `Policy evaluation failed closed: ${err instanceof Error ? err.message : String(err)}`,
        reasonCode: "EVALUATION_ERROR",
        rulesEvaluated,
        trace: trace.finish(),
      };
    }
  }

  /**
   * Build a bounded, ordered explain-trace collector for a single evaluation.
   * Entries beyond the configured maximum are dropped and counted so callers
   * can persist a truncation marker alongside the trace.
   */
  private createTraceCollector(opts: EvaluateOpts): {
    record: (
      ruleType: string,
      index: number,
      rule: PolicyRule,
      evalOpts: EvaluateOpts,
      result: EvaluateResult,
    ) => void;
    finish: () => PolicyTrace;
  } {
    const entries: PolicyTraceEntry[] = [];
    const redactAmounts = opts?.redactAmounts === true;
    const rawMax = opts?.maxTraceEntries;
    const maxEntries =
      typeof rawMax === "number" && Number.isFinite(rawMax) && rawMax >= 0
        ? Math.floor(rawMax)
        : DEFAULT_MAX_TRACE_ENTRIES;
    let omittedCount = 0;

    return {
      record: (ruleType, index, rule, evalOpts, result) => {
        if (entries.length >= maxEntries) {
          omittedCount++;
          return;
        }
        const inputs = this.buildTraceInputs(rule, evalOpts, redactAmounts);
        const entry: PolicyTraceEntry = {
          ruleId: `${ruleType}:${index}`,
          inputs,
          outcome: result.approved ? "approved" : "rejected",
        };
        if (result.reason !== undefined) {
          entry.reason = result.reason;
        }
        if (result.reasonCode !== undefined) {
          entry.reasonCode = result.reasonCode;
        }
        entries.push(entry);
      },
      finish: () => ({
        entries: entries.slice(),
        truncated: omittedCount > 0,
        omittedCount,
      }),
    };
  }

  /**
   * Extract the relevant inputs a rule was evaluated against, redacting
   * amount-bearing fields when requested.
   */
  private buildTraceInputs(
    rule: PolicyRule,
    opts: EvaluateOpts,
    redactAmounts: boolean,
  ): Record<string, unknown> {
    const inputs: Record<string, unknown> = {};
    try {
      const typedRule = rule as unknown as Record<string, unknown>;

      if (typedRule && typeof typedRule === "object") {
        if ("asset" in typedRule) {
          inputs.asset = this.getAssetIdentifier(
            typedRule.asset as Asset | string | undefined,
          );
        }
        if ("windowMinutes" in typedRule) {
          inputs.windowMinutes = typedRule.windowMinutes;
        }
        if ("maxTransactions" in typedRule) {
          inputs.maxTransactions = typedRule.maxTransactions;
        }
        if ("maxPerTx" in typedRule) {
          inputs.maxPerTx = redactAmounts ? REDACTED_AMOUNT : typedRule.maxPerTx;
        }
        if ("maxDaily" in typedRule) {
          inputs.maxDaily = redactAmounts ? REDACTED_AMOUNT : typedRule.maxDaily;
        }
        if ("maxSpend" in typedRule) {
          inputs.maxSpend = redactAmounts ? REDACTED_AMOUNT : typedRule.maxSpend;
        }
        if ("maxFeeStroops" in typedRule) {
          inputs.maxFeeStroops = redactAmounts ? REDACTED_AMOUNT : typedRule.maxFeeStroops;
        }
        if ("maxOperations" in typedRule) {
          inputs.maxOperations = typedRule.maxOperations;
        }
      }

      const destinations: string[] = [];
      const amounts: string[] = [];
      for (const op of this.getOperations(opts)) {
        if ("destination" in op && op.destination) {
          destinations.push(op.destination.toString());
        }
        if ("amount" in op && typeof (op as { amount: unknown }).amount === "string") {
          amounts.push(
            redactAmounts ? REDACTED_AMOUNT : (op as { amount: string }).amount,
          );
        }
      }
      if (destinations.length > 0) {
        inputs.destinations = destinations;
      }
      if (amounts.length > 0) {
        inputs.amounts = amounts;
      }
    } catch {
      // Trace input extraction must never affect the decision outcome.
      inputs.unavailable = true;
    }
    return inputs;
  }

  private evaluateRule(rule: PolicyRule, opts: EvaluateOpts): EvaluateResult {
    try {
      if (!rule || typeof rule !== "object" || typeof rule.type !== "string") {
        return {
          approved: false,
          reason: "Malformed policy rule",
          reasonCode: "MALFORMED_RULE",
        };
      }

      switch (rule.type) {
        case "spend_limit":
          return this.evaluateSpendLimit(rule as SpendLimit, opts);
        case "velocity":
          return this.evaluateVelocity(rule as VelocityRule, opts);
        case "allowlist":
          return this.evaluateAllowlist(rule as AllowlistRule, opts);
        case "blocklist":
          return this.evaluateBlocklist(rule as BlocklistRule, opts);
        case "asset_allowlist":
          return this.evaluateAssetAllowlist(rule as AssetAllowlistRule, opts);
        case "payment":
          return this.evaluatePaymentRule(rule as unknown as PaymentRule, opts);
        case "session_key":
          return this.evaluateSessionKey(rule as SessionKeyPolicyRule, opts);
        case "timebounds":
          return this.evaluateTimeBounds(rule as TimeBoundsRule, opts);
        case "max_operations":
          return this.evaluateMaxOperations(rule as MaxOperationsRule, opts);
        case "fee_limit":
          return this.evaluateFeeLimit(rule as FeeLimitRule, opts);
        case "contract_allowlist":
          return this.evaluateContractAllowlist(rule as ContractAllowlistRule, opts);
        default:
          return {
            approved: false,
            reason: `Unknown policy rule type: ${rule.type}`,
            reasonCode: "UNKNOWN_RULE_TYPE",
          };
      }
    } catch (err) {
      return {
        approved: false,
        reason: `Rule evaluation failed closed: ${err instanceof Error ? err.message : String(err)}`,
        reasonCode: "EVALUATION_ERROR",
      };
    }
  }

  private getOperations(opts: EvaluateOpts): Operation[] {
    const tx = opts?.transaction as unknown as { operations?: unknown } | undefined;
    if (!tx || !Array.isArray(tx.operations)) {
      return [];
    }
    return tx.operations as Operation[];
  }

  /**
   * Evaluate every rule in a wallet's policy and return the individual result
   * for each one, instead of short-circuiting on the first failure.
   *
   * This is intended for offline/dry-run tooling (e.g. the CLI policy
   * simulation command) that needs to display rule-by-rule outcomes.
   *
   * Note: this method is side-effect free. It does not mutate spend/velocity
   * tracking state, so it can be safely used for simulation.
   */
  evaluateWithDetails(opts: EvaluateOpts): EvaluateWithDetailsResult {
    const resolved = this.resolvePolicy(opts.walletAddress);
    if (resolved.errorCode) {
      return {
        approved: false,
        reason: resolved.error,
        reasonCode: resolved.errorCode,
        results: [],
      };
    }
    const policy = resolved.policy;

    if (!policy) {
      const approved = this.defaultPolicy === "allow";
      return {
        approved,
        reason: approved
          ? undefined
          : `No policy found for wallet ${opts.walletAddress}`,
        reasonCode: approved ? undefined : "NO_POLICY",
        results: [],
      };
    }

    const windowResult = this.evaluatePolicyWindow(policy, opts);
    if (windowResult) {
      return { ...windowResult, results: [] };
    }

    const results: RuleEvaluationResult[] = [];
    let firstFailure: string | undefined;
    let firstFailureCode: PolicyReasonCode | undefined;

    policy.rules.forEach((rule, index) => {
      const result = this.evaluateRuleDryRun(rule, opts);
      const entry: RuleEvaluationResult = {
        index,
        type: rule.type,
        approved: result.approved,
        reason: result.reason,
        reasonCode: result.reasonCode,
        remaining: result.remaining,
      };
      results.push(entry);

      if (!result.approved && firstFailure === undefined) {
        firstFailure = result.reason;
        firstFailureCode = result.reasonCode;
      }
    });

    const approved = results.every((r) => r.approved);
    return {
      approved,
      reason: approved ? undefined : firstFailure,
      reasonCode: approved ? undefined : firstFailureCode,
      results,
    };
  }

  /**
   * Evaluate a single rule without mutating tracking state, returning the
   * result plus any remaining allowance information.
   *
   * Exposed as an internal helper so the pure `evaluatePolicyWithTrace`
   * function can reuse rule evaluation logic without duplicating it.
   */
  evaluateRuleDryRun(
    rule: PolicyRule,
    opts: EvaluateOpts,
  ): {
    approved: boolean;
    reason?: string;
    reasonCode?: PolicyReasonCode;
    remaining?: RuleEvaluationResult["remaining"];
  } {
    try {
      if (!rule || typeof rule !== "object" || typeof rule.type !== "string") {
        return {
          approved: false,
          reason: "Malformed policy rule",
          reasonCode: "MALFORMED_RULE",
        };
      }

      switch (rule.type) {
        case "velocity":
          return this.evaluateVelocityDryRun(rule as VelocityRule, opts);
        case "spend_limit":
          return this.evaluateSpendLimitDryRun(rule as SpendLimit, opts);
        case "payment":
          return this.evaluatePaymentRule(rule as unknown as PaymentRule, opts);
        case "session_key":
          return this.evaluateSessionKeyDryRun(rule as SessionKeyPolicyRule, opts);
        default: {
          // Route through the non-recording internal helpers so that no
          // tracking state is mutated during a dry run.
          const result = this.evaluateRuleNonRecording(rule, opts);
          return {
            approved: result.approved,
            reason: result.reason,
            reasonCode: result.reasonCode,
          };
        }
      }
    } catch (err) {
      return {
        approved: false,
        reason: `Rule evaluation failed closed: ${err instanceof Error ? err.message : String(err)}`,
        reasonCode: "EVALUATION_ERROR",
      };
    }
  }

  /**
   * Evaluate a rule using the non-recording variants of the stateful rule
   * helpers. Used by the dry-run path for rule types that are not already
   * handled by a dedicated dry-run helper.
   */
  private evaluateRuleNonRecording(rule: PolicyRule, opts: EvaluateOpts): EvaluateResult {
    switch (rule.type) {
      case "spend_limit":
        return this.evaluateSpendLimitInternal(rule as SpendLimit, opts, false);
      case "velocity":
        return this.evaluateVelocityInternal(rule as VelocityRule, opts, false);
      case "session_key":
        return this.evaluateSessionKeyInternal(rule as SessionKeyPolicyRule, opts, false);
      default:
        return this.evaluateRule(rule, opts);
    }
  }

  private evaluateVelocityDryRun(
    rule: VelocityRule,
    opts: EvaluateOpts,
  ): {
    approved: boolean;
    reason?: string;
    reasonCode?: PolicyReasonCode;
    remaining?: RuleEvaluationResult["remaining"];
  } {
    const { walletAddress } = opts;
    const txTimes = this.velocityTracking.get(walletAddress) ?? [];

    const windowMs = rule.windowMinutes * 60 * 1000;
    const cutoff = Date.now() - windowMs;
    const recentCount = txTimes.filter((t) => t > cutoff).length;

    // The simulated transaction would be the (recentCount + 1)-th in the window.
    const projectedCount = recentCount + 1;
    const velocityRemaining = Math.max(0, rule.maxTransactions - recentCount);

    if (projectedCount > rule.maxTransactions) {
      return {
        approved: false,
        reason: `Too many transactions (${projectedCount}) in ${rule.windowMinutes}-minute window (max: ${rule.maxTransactions})`,
        reasonCode: "VELOCITY_EXCEEDED",
        remaining: { velocityRemaining },
      };
    }

    return { approved: true, remaining: { velocityRemaining } };
  }

  private evaluateSpendLimitDryRun(
    rule: SpendLimit,
    opts: EvaluateOpts,
  ): {
    approved: boolean;
    reason?: string;
    reasonCode?: PolicyReasonCode;
    remaining?: RuleEvaluationResult["remaining"];
  } {
    const { walletAddress } = opts;
    const targetAsset = this.getAssetIdentifier(rule.asset);

    let txAmount = 0;
    let matchedOps = 0;

    for (const op of opts.transaction.operations) {
      if (!("amount" in op) || typeof (op as { amount: unknown }).amount !== "string") {
        continue;
      }

      const typedOp = op as
        | Operation.Payment
        | Operation.PathPaymentStrictSend
        | Operation.PathPaymentStrictReceive;
      const opAsset: Asset | undefined =
        "asset" in typedOp
          ? (typedOp as Operation.Payment).asset
          : "sendAsset" in typedOp
            ? (typedOp as Operation.PathPaymentStrictSend).sendAsset
            : "destAsset" in typedOp
              ? (typedOp as Operation.PathPaymentStrictReceive).destAsset
              : undefined;
      const opAssetId = this.getAssetIdentifier(opAsset);

      if (opAssetId === targetAsset) {
        txAmount += parseFloat((typedOp as { amount: string }).amount);
        matchedOps++;
      }
    }

    if (matchedOps === 0) {
      return { approved: true };
    }

    const maxPerTx = parseFloat(rule.maxPerTx);
    const maxDaily = parseFloat(rule.maxDaily);

    if (txAmount > maxPerTx) {
      return {
        approved: false,
        reason: `Transaction spending ${txAmount} exceeds per-tx limit ${rule.maxPerTx}`,
        reasonCode: "SPEND_LIMIT_PER_TX_EXCEEDED",
      };
    }

    const today = new Date().toISOString().split("T")[0];
    const trackKey = `${today}:${targetAsset}`;
    const track = this.spendTracking.get(walletAddress)?.get(trackKey);
    const dailyTotal = track?.dailyTotal ?? 0;
    const projectedDaily = dailyTotal + txAmount;
    const spendRemaining = Math.max(0, maxDaily - projectedDaily);

    if (projectedDaily > maxDaily) {
      return {
        approved: false,
        reason: `Daily spending ${projectedDaily} exceeds limit ${rule.maxDaily}`,
        reasonCode: "SPEND_LIMIT_DAILY_EXCEEDED",
        remaining: { spendRemaining: spendRemaining.toString() },
      };
    }

    return {
      approved: true,
      remaining: { spendRemaining: spendRemaining.toString() },
    };
  }

  private evaluateSessionKeyDryRun(
    rule: SessionKeyPolicyRule,
    opts: EvaluateOpts,
  ): {
    approved: boolean;
    reason?: string;
    reasonCode?: PolicyReasonCode;
    remaining?: RuleEvaluationResult["remaining"];
  } {
    const now = this.getNow(opts);
    const expiryMs = rule.expiresAt < 1e11 ? rule.expiresAt * 1000 : rule.expiresAt;

    if (now > expiryMs) {
      return {
        approved: false,
        reason: `Session key ${rule.sessionPublicKey} has expired`,
        reasonCode: "SESSION_KEY_EXPIRED",
      };
    }

    const paymentOp = opts.transaction.operations.find(
      (op): op is Operation.Payment => "amount" in op && "destination" in op,
    ) as Operation.Payment | undefined;

    const txAmount = paymentOp ? parseFloat(paymentOp.amount) : 0;
    const currentSpend = this.sessionSpendTracking.get(rule.sessionPublicKey) ?? 0;
    const maxSpend = parseFloat(rule.maxSpend);
    const projectedSpend = currentSpend + txAmount;
    const sessionSpendRemaining = Math.max(0, maxSpend - projectedSpend);

    if (projectedSpend > maxSpend) {
      return {
        approved: false,
        reason: `Session key spend cap exceeded (${projectedSpend} > ${maxSpend})`,
        reasonCode: "SESSION_KEY_SPEND_EXCEEDED",
        remaining: { sessionSpendRemaining: sessionSpendRemaining.toString() },
      };
    }

    return {
      approved: true,
      remaining: { sessionSpendRemaining: sessionSpendRemaining.toString() },
    };
  }



  private evaluateSpendLimit(rule: SpendLimit, opts: EvaluateOpts): EvaluateResult {
    return this.evaluateSpendLimitInternal(rule, opts, true);
  }

  private evaluateSpendLimitInternal(
    rule: SpendLimit,
    opts: EvaluateOpts,
    record: boolean,
  ): EvaluateResult {
    const { walletAddress } = opts;
    const targetAsset = this.getAssetIdentifier(rule.asset);

    const maxPerTx = this.parseAmount(rule.maxPerTx);
    const maxDaily = this.parseAmount(rule.maxDaily);
    if (maxPerTx === null || maxDaily === null) {
      return {
        approved: false,
        reason: "Spend limit rule has malformed limits",
        reasonCode: "MALFORMED_RULE",
      };
    }

    let txAmount = 0;
    let matchedOps = 0;

    for (const op of this.getOperations(opts)) {
      // Type guard: only operations that carry an `amount` field (Payment, PathPayment, etc.)
      if (!("amount" in op) || typeof (op as { amount: unknown }).amount !== "string") {
        continue;
      }

      const typedOp = op as
        Operation.Payment | Operation.PathPaymentStrictSend | Operation.PathPaymentStrictReceive;
      const opAsset: Asset | undefined =
        "asset" in typedOp
          ? (typedOp as Operation.Payment).asset
          : "sendAsset" in typedOp
            ? (typedOp as Operation.PathPaymentStrictSend).sendAsset
            : "destAsset" in typedOp
              ? (typedOp as Operation.PathPaymentStrictReceive).destAsset
              : undefined;
      const opAssetId = this.getAssetIdentifier(opAsset);

      if (opAssetId === targetAsset) {
        const amount = this.parseAmount((typedOp as { amount: string }).amount);
        if (amount === null) {
          return {
            approved: false,
            reason: "Transaction contains a malformed amount",
            reasonCode: "MALFORMED_AMOUNT",
          };
        }
        txAmount += amount;
        matchedOps++;
      }
    }

    if (matchedOps === 0) {
      return { approved: true };
    }

    if (txAmount > maxPerTx) {
      return {
        approved: false,
        reason: `Transaction spending ${txAmount} exceeds per-tx limit ${rule.maxPerTx}`,
        reasonCode: "SPEND_LIMIT_PER_TX_EXCEEDED",
      };
    }

    const today = new Date().toISOString().split("T")[0];
    const trackKey = `${today}:${targetAsset}`;
    const existingTrack = this.spendTracking.get(walletAddress)?.get(trackKey);
    const dailyTotal = existingTrack?.dailyTotal ?? 0;

    if (dailyTotal + txAmount > maxDaily) {
      return {
        approved: false,
        reason: `Daily spending ${dailyTotal + txAmount} exceeds limit ${rule.maxDaily}`,
        reasonCode: "SPEND_LIMIT_DAILY_EXCEEDED",
      };
    }

    if (!record) {
      return { approved: true };
    }

    if (!this.spendTracking.has(walletAddress)) {
      this.spendTracking.set(walletAddress, new Map());
    }
    const walletTrack = this.spendTracking.get(walletAddress)!;

    if (!walletTrack.has(trackKey)) {
      walletTrack.set(trackKey, { dailyTotal: 0, txCount: 0 });
    }
    const track = walletTrack.get(trackKey)!;

    track.dailyTotal += txAmount;
    track.txCount++;

    return { approved: true };
  }

  private getAssetIdentifier(asset: Asset | string | undefined | null): string {
    try {
      if (!asset) return "native";
      if (typeof asset === "string") {
        if (asset.toLowerCase() === "native" || asset.toUpperCase() === "XLM") {
          return "native";
        }
        return asset;
      }
      if (typeof asset.isNative === "function" && asset.isNative()) {
        return "native";
      }
      if (asset.code && asset.issuer) {
        return `${asset.code}:${asset.issuer}`;
      }
      if (asset.code) {
        return asset.code;
      }
      return "native";
    } catch {
      // Malformed asset objects must not throw; treat as an opaque identifier
      // so that allowlist checks fail closed rather than bypassing.
      return "__malformed_asset__";
    }
  }

  private evaluateVelocity(rule: VelocityRule, opts: EvaluateOpts): EvaluateResult {
    return this.evaluateVelocityInternal(rule, opts, true);
  }

  private evaluateVelocityInternal(
    rule: VelocityRule,
    opts: EvaluateOpts,
    record: boolean,
  ): EvaluateResult {
    const { walletAddress } = opts;

    if (
      !Number.isFinite(rule.windowMinutes) ||
      !Number.isFinite(rule.maxTransactions) ||
      rule.windowMinutes < 0
    ) {
      return {
        approved: false,
        reason: "Velocity rule has malformed parameters",
        reasonCode: "MALFORMED_RULE",
      };
    }

    const txTimes = this.velocityTracking.get(walletAddress) ?? [];

    // Remove timestamps outside the window
    const windowMs = rule.windowMinutes * 60 * 1000;
    const cutoff = Date.now() - windowMs;
    const recentTxs = txTimes.filter((t) => t > cutoff);

    // The current transaction would be the (recentTxs.length + 1)-th in the window.
    const projectedCount = recentTxs.length + 1;

    if (projectedCount > rule.maxTransactions) {
      return {
        approved: false,
        reason: `Too many transactions (${projectedCount}) in ${rule.windowMinutes}-minute window (max: ${rule.maxTransactions})`,
        reasonCode: "VELOCITY_EXCEEDED",
      };
    }

    if (!record) {
      return { approved: true };
    }

    // Add current transaction timestamp and update tracking
    recentTxs.push(Date.now());
    this.velocityTracking.set(walletAddress, recentTxs);

    return { approved: true };
  }

  private evaluateAllowlist(rule: AllowlistRule, opts: EvaluateOpts): EvaluateResult {
    if (!Array.isArray(rule.destinations)) {
      return {
        approved: false,
        reason: "Allowlist rule has malformed destinations",
        reasonCode: "MALFORMED_RULE",
      };
    }

    for (const op of this.getOperations(opts)) {
      if ("destination" in op && op.destination) {
        const destination = op.destination.toString();
        if (!rule.destinations.includes(destination)) {
          return {
            approved: false,
            reason: `Destination ${destination} is not on the allowlist`,
            reasonCode: "DESTINATION_NOT_ALLOWED",
          };
        }
      }
    }

    return { approved: true };
  }

  private evaluateBlocklist(rule: BlocklistRule, opts: EvaluateOpts): EvaluateResult {
    if (!Array.isArray(rule.destinations)) {
      return {
        approved: false,
        reason: "Blocklist rule has malformed destinations",
        reasonCode: "MALFORMED_RULE",
      };
    }

    for (const op of this.getOperations(opts)) {
      if ("destination" in op && op.destination) {
        const destination = op.destination.toString();
        if (rule.destinations.includes(destination)) {
          return {
            approved: false,
            reason: `Destination ${destination} is on the blocklist`,
            reasonCode: "DESTINATION_BLOCKED",
          };
        }
      }
    }

    return { approved: true };
  }

  private evaluateAssetAllowlist(rule: AssetAllowlistRule, opts: EvaluateOpts): EvaluateResult {
    if (!Array.isArray(rule.assets)) {
      return {
        approved: false,
        reason: "Asset allowlist rule has malformed assets",
        reasonCode: "MALFORMED_RULE",
      };
    }

    const extended = rule as AssetAllowlistRule & {
      allowedIssuers?: string[];
      deniedIssuers?: string[];
    };
    const allowedIssuers = extended.allowedIssuers;
    const deniedIssuers = extended.deniedIssuers;

    if (allowedIssuers !== undefined && !Array.isArray(allowedIssuers)) {
      return {
        approved: false,
        reason: "Asset allowlist rule has malformed allowedIssuers",
        reasonCode: "MALFORMED_RULE",
      };
    }
    if (deniedIssuers !== undefined && !Array.isArray(deniedIssuers)) {
      return {
        approved: false,
        reason: "Asset allowlist rule has malformed deniedIssuers",
        reasonCode: "MALFORMED_RULE",
      };
    }

    for (const op of this.getOperations(opts)) {
      let assets: Array<Asset | undefined> = [];
      if (op.type === "payment") {
        assets = [(op as Operation.Payment).asset];
      } else if (op.type === "pathPaymentStrictSend") {
        const pathPayment = op as Operation.PathPaymentStrictSend;
        assets = [pathPayment.sendAsset, pathPayment.destAsset];
      } else if (op.type === "pathPaymentStrictReceive") {
        const pathPayment = op as Operation.PathPaymentStrictReceive;
        assets = [pathPayment.sendAsset, pathPayment.destAsset];
      }

      for (const asset of assets) {
        const identifier = this.getAssetIdentifier(asset);
        if (!rule.assets.some((allowed) => this.getAssetIdentifier(allowed) === identifier)) {
          return {
            approved: false,
            reason: `Asset ${identifier} is not on the allowlist`,
            reasonCode: "ASSET_NOT_ALLOWED",
          };
        }

        const issuer = this.getAssetIssuer(asset);
        if (issuer !== null) {
          if (deniedIssuers && deniedIssuers.includes(issuer)) {
            return {
              approved: false,
              reason: `Asset issuer ${issuer} is denied`,
              reasonCode: "ASSET_ISSUER_DENIED",
            };
          }
          if (allowedIssuers && allowedIssuers.length > 0 && !allowedIssuers.includes(issuer)) {
            return {
              approved: false,
              reason: `Asset issuer ${issuer} is not on the issuer allowlist`,
              reasonCode: "ASSET_ISSUER_NOT_ALLOWED",
            };
          }
        } else if (allowedIssuers && allowedIssuers.length > 0) {
          // Native assets have no issuer; when an issuer allowlist is
          // configured, native assets fail closed unless explicitly allowed.
          if (!allowedIssuers.includes("native")) {
            return {
              approved: false,
              reason: `Asset ${identifier} has no issuer and is not on the issuer allowlist`,
              reasonCode: "ASSET_ISSUER_NOT_ALLOWED",
            };
          }
        }
      }
    }

    return { approved: true };
  }

  /**
   * Extract the issuer of an asset, or `null` for native assets.
   */
  private getAssetIssuer(asset: Asset | string | undefined | null): string | null {
    try {
      if (!asset) return null;
      if (typeof asset === "string") {
        const parts = asset.split(":");
        return parts.length === 2 && parts[1] ? parts[1] : null;
      }
      if (typeof asset.isNative === "function" && asset.isNative()) {
        return null;
      }
      return asset.issuer ?? null;
    } catch {
      return null;
    }
  }

  /**
   * Evaluate a payment rule, including destination memo requirements.
   *
   * Memo semantics:
   * - When `memoRequirement.required` is true, a transaction memo must be
   *   present; otherwise `MEMO_REQUIRED` is returned.
   * - When `memoRequirement.type` is set, the memo type must match; otherwise
   *   `MEMO_TYPE_MISMATCH` is returned.
   * - When `memoRequirement.maxLength` is set, the memo value must not exceed
   *   it; otherwise `MEMO_TOO_LONG` is returned.
   * - When `memoRequirement.pattern` is set, the memo value must match the
   *   regular expression; otherwise `MEMO_PATTERN_MISMATCH` is returned.
   */
  private evaluatePaymentRule(rule: PaymentRule, opts: EvaluateOpts): EvaluateResult {
    const requirement = rule.memoRequirement;
    if (!requirement) {
      return { approved: true };
    }

    const tx = opts?.transaction as unknown as
      | { memo?: { type?: string; value?: unknown } | null }
      | undefined;
    const memo = tx?.memo ?? null;
    const memoValue = memo?.value !== undefined && memo?.value !== null ? String(memo.value) : "";

    if (requirement.required && (!memo || memoValue.length === 0)) {
      return {
        approved: false,
        reason: "Transaction memo is required by policy",
        reasonCode: "MEMO_REQUIRED",
      };
    }

    if (!memo || memoValue.length === 0) {
      return { approved: true };
    }

    if (requirement.type && memo.type !== requirement.type) {
      return {
        approved: false,
        reason: `Memo type ${memo.type ?? "(none)"} does not match required type ${requirement.type}`,
        reasonCode: "MEMO_TYPE_MISMATCH",
      };
    }

    if (
      typeof requirement.maxLength === "number" &&
      Number.isFinite(requirement.maxLength) &&
      memoValue.length > requirement.maxLength
    ) {
      return {
        approved: false,
        reason: `Memo length ${memoValue.length} exceeds maximum ${requirement.maxLength}`,
        reasonCode: "MEMO_TOO_LONG",
      };
    }

    if (requirement.pattern) {
      let regex: RegExp;
      try {
        regex = new RegExp(requirement.pattern);
      } catch {
        return {
          approved: false,
          reason: "Memo requirement has a malformed pattern",
          reasonCode: "MALFORMED_RULE",
        };
      }
      if (!regex.test(memoValue)) {
        return {
          approved: false,
          reason: "Memo does not match the required pattern",
          reasonCode: "MEMO_PATTERN_MISMATCH",
        };
      }
    }

    return { approved: true };
  }

  private evaluateSessionKey(rule: SessionKeyPolicyRule, opts: EvaluateOpts): EvaluateResult {
    return this.evaluateSessionKeyInternal(rule, opts, true);
  }

  private evaluateSessionKeyInternal(
    rule: SessionKeyPolicyRule,
    opts: EvaluateOpts,
    record: boolean,
  ): EvaluateResult {
    const now = this.getNow(opts);

    if (!Number.isFinite(rule.expiresAt)) {
      return {
        approved: false,
        reason: "Session key rule has malformed expiry",
        reasonCode: "MALFORMED_RULE",
      };
    }

    const expiryMs = rule.expiresAt < 1e11 ? rule.expiresAt * 1000 : rule.expiresAt;

    if (now > expiryMs) {
      return {
        approved: false,
        reason: `Session key ${rule.sessionPublicKey} has expired`,
        reasonCode: "SESSION_KEY_EXPIRED",
      };
    }

    const paymentOp = this.getOperations(opts).find(
      (op): op is Operation.Payment => "amount" in op && "destination" in op,
    ) as Operation.Payment | undefined;

    let txAmount = 0;
    if (paymentOp) {
      const parsed = this.parseAmount(paymentOp.amount);
      if (parsed === null) {
        return {
          approved: false,
          reason: "Session key transaction has a malformed amount",
          reasonCode: "MALFORMED_AMOUNT",
        };
      }
      txAmount = parsed;
    }

    const currentSpend = this.sessionSpendTracking.get(rule.sessionPublicKey) ?? 0;
    const maxSpend = this.parseAmount(rule.maxSpend);
    if (maxSpend === null) {
      return {
        approved: false,
        reason: "Session key rule has malformed spend cap",
        reasonCode: "MALFORMED_RULE",
      };
    }

    if (currentSpend + txAmount > maxSpend) {
      return {
        approved: false,
        reason: `Session key spend cap exceeded (${currentSpend + txAmount} > ${maxSpend})`,
        reasonCode: "SESSION_KEY_SPEND_EXCEEDED",
      };
    }

    if (record) {
      this.sessionSpendTracking.set(rule.sessionPublicKey, currentSpend + txAmount);
    }
    return { approved: true };
  }

  private evaluateTimeBounds(rule: TimeBoundsRule, opts: EvaluateOpts): EvaluateResult {
    if (!opts?.transaction) {
      return { approved: false, reason: "Time bounds rule received a malformed transaction" };
    }

    const result = validateTimeBounds(opts.transaction, {
      maxWindowSeconds: rule.maxWindowSeconds,
      allowUnbounded: rule.allowUnbounded ?? false,
    });

    if (!result.valid) {
      return { approved: false, reason: result.reason };
    }

    return { approved: true };
  }

  evaluateMaxOperations(
    rule: MaxOperationsRule,
    optsOrTx: EvaluateOpts | Transaction | { operations: unknown[] },
  ): EvaluateResult {
    if (!Number.isFinite(rule.maxOperations) || rule.maxOperations < 0) {
      return { approved: false, reason: "Max operations rule has malformed limit" };
    }

    const tx =
      "transaction" in optsOrTx
        ? (optsOrTx as EvaluateOpts).transaction
        : (optsOrTx as { operations: unknown[] });
    const opCount = Array.isArray(tx?.operations) ? tx.operations.length : 0;
    if (opCount > rule.maxOperations) {
      return {
        approved: false,
        reason: `Transaction operation count ${opCount} exceeds limit of ${rule.maxOperations}`,
      };
    }

    return { approved: true };
  }

  private evaluateFeeLimit(rule: FeeLimitRule, opts: EvaluateOpts): EvaluateResult {
    if (!Number.isFinite(rule.maxFeeStroops)) {
      return { approved: false, reason: "Fee limit rule has malformed limit" };
    }

    const rawFee = (opts?.transaction as unknown as { fee?: unknown } | undefined)?.fee;
    const fee = typeof rawFee === "number" ? rawFee : parseInt(String(rawFee), 10);
    if (!Number.isFinite(fee)) {
      return { approved: false, reason: "Transaction has a malformed fee" };
    }

    if (fee > rule.maxFeeStroops) {
      return {
        approved: false,
        reason: `Transaction fee exceeds maximum allowed fee limit`,
      };
    }

    return { approved: true };
  }

  private evaluateContractAllowlist(rule: ContractAllowlistRule, opts: EvaluateOpts): EvaluateResult {
    for (const op of opts.transaction.operations) {
      // Soroban contract invocations have type 'invokeHostFunction'
      if (op.type !== "invokeHostFunction") {
        continue;
      }

      const invokeOp = op as unknown as {
        type: string;
        func?: {
          contractAddress?: { contractId?: () => string; toString?: () => string };
          functionName?: string;
        };
      };

      // Extract the contract ID from the host function
      const contractId =
        invokeOp.func?.contractAddress?.contractId?.() ??
        invokeOp.func?.contractAddress?.toString?.() ??
        null;

      if (!contractId) {
        return {
          approved: false,
          reason: "Contract invocation is missing a contract address",
        };
      }

      const allowedEntry = rule.allowedContracts.find(
        (c: { contractId: string; methods?: string[] }) => c.contractId === contractId,
      );

      if (!allowedEntry) {
        return {
          approved: false,
          reason: `Contract ${contractId} is not in the allowlist`,
        };
      }

      // If methods are specified, verify the invoked function matches
      if (allowedEntry.methods && allowedEntry.methods.length > 0) {
        const invokedMethod = invokeOp.func?.functionName;
        if (!invokedMethod || !allowedEntry.methods.includes(invokedMethod)) {
          return {
            approved: false,
            reason: `Method ${invokedMethod ?? "(unknown)"} is not allowed for contract ${contractId}`,
          };
        }
      }
    }

    return { approved: true };
  }

  /**
   * Evaluates a Soroban authorization entry against the wallet's
   * `contract_allowlist` rules. Every invocation in the entry's tree must be
   * allowed.
   */
  evaluateAuthEntry(opts: EvaluateAuthEntryOpts): EvaluateResult & { rulesEvaluated: string[] } {
    const rulesEvaluated: string[] = [];
    const resolved = this.resolvePolicy(opts.walletAddress);
    if (resolved.errorCode) {
      return {
        approved: false,
        reason: resolved.error,
        reasonCode: resolved.errorCode,
        rulesEvaluated,
      };
    }
    const policy = resolved.policy;

    if (!policy) {
      return {
        approved: this.defaultPolicy === "allow",
        reason:
          this.defaultPolicy === "deny"
            ? `No policy found for wallet ${opts.walletAddress}`
            : undefined,
        rulesEvaluated,
      };
    }

    if (!Array.isArray(policy.rules)) {
      return { approved: false, reason: "Policy has malformed rules", rulesEvaluated };
    }

    for (const rule of policy.rules) {
      if (rule?.type !== "contract_allowlist") {
        continue;
      }
      rulesEvaluated.push(rule.type);
      const allowlist = rule as ContractAllowlistRule;

      for (const { contractId, functionName } of opts.invocations) {
        const allowedEntry = allowlist.allowedContracts.find((c) => c.contractId === contractId);
        if (!allowedEntry) {
          return {
            approved: false,
            reason: `Contract ${contractId} is not in the allowlist`,
            rulesEvaluated,
          };
        }
        if (
          allowedEntry.methods &&
          allowedEntry.methods.length > 0 &&
          !allowedEntry.methods.includes(functionName)
        ) {
          return {
            approved: false,
            reason: `Method ${functionName} is not allowed for contract ${contractId}`,
            rulesEvaluated,
          };
        }
      }
    }

    return { approved: true, rulesEvaluated };
  }
}
