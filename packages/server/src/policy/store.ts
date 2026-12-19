import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Policy, PolicyStore } from "@lumen/types";
import { validatePolicyRules } from "../engine.js";

/**
 * Immutable snapshot of a policy at a point in time. Created on every
 * create/update so operators can audit and roll back changes (#500).
 *
 * Snapshots are append-only: once created they are deep-frozen and must never
 * be mutated. Each snapshot carries a deterministic `hash` of its content so
 * evaluation results can reference the exact policy state that was applied
 * (#643).
 */
export interface PolicyVersion {
  policyId: string;
  version: number;
  author: string;
  timestamp: number;
  /** ISO timestamp of when the snapshot was created. */
  createdAt?: string;
  /** Deterministic content hash of the snapshot policy. */
  hash?: string;
  policy: Policy;
  /**
   * Whether this version has been approved and is therefore eligible as a
   * rollback target (#655). Defaults to `true` for backwards compatibility
   * with snapshots created before approval tracking existed.
   */
  approved?: boolean;
}

/** Error thrown when a caller attempts to mutate an immutable snapshot. */
export class PolicySnapshotImmutableError extends Error {
  constructor(message: string = "Policy snapshots are immutable and cannot be modified") {
    super(message);
    this.name = "PolicySnapshotImmutableError";
  }
}

/** Error thrown when a requested policy version does not exist. */
export class PolicyVersionNotFoundError extends Error {
  readonly policyId: string;
  readonly version: number;

  constructor(policyId: string, version: number) {
    super(`Policy version ${version} not found for ${policyId}`);
    this.name = "PolicyVersionNotFoundError";
    this.policyId = policyId;
    this.version = version;
  }
}

/** Reference to the exact policy snapshot used for an evaluation. */
export interface PolicyVersionReference {
  policyId: string;
  version: number;
  hash: string;
}

/** Result of evaluating a policy against a specific immutable snapshot. */
export interface PolicyVersionEvaluation {
  policyId: string;
  version: number;
  hash: string;
  policy: Policy;
  evaluatedAt: number;
}

/** Canonical JSON serialisation with sorted object keys for stable hashing. */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (value instanceof Date) {
    return JSON.stringify(value.toISOString());
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries = keys
    .filter((key) => obj[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalize(obj[key])}`);
  return `{${entries.join(",")}}`;
}

/** Computes a deterministic content hash for a policy snapshot. */
export function computePolicyHash(policy: Policy): string {
  const normalised: Record<string, unknown> = {
    ...(policy as unknown as Record<string, unknown>),
    createdAt:
      policy.createdAt instanceof Date
        ? policy.createdAt.toISOString()
        : policy.createdAt,
  };
  return crypto.createHash("sha256").update(canonicalize(normalised)).digest("hex");
}

function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== "object") return value;
  if (value instanceof Date) return value;
  if (Object.isFrozen(value)) return value;
  Object.freeze(value);
  for (const key of Object.keys(value as Record<string, unknown>)) {
    deepFreeze((value as Record<string, unknown>)[key]);
  }
  return value;
}

/**
 * Creates a deep-frozen, immutable snapshot record. Any attempt to mutate the
 * returned object (or nested policy data) throws in strict mode.
 */
function createSnapshot(
  policy: Policy,
  version: number,
  author: string,
  approved: boolean,
  timestamp: number = Date.now(),
): PolicyVersion {
  const cloned = clonePolicy(policy);
  const snapshot: PolicyVersion = {
    policyId: policy.walletId,
    version,
    author,
    timestamp,
    createdAt: new Date(timestamp).toISOString(),
    hash: computePolicyHash(cloned),
    policy: cloned,
    approved,
  };
  return deepFreeze(snapshot);
}

/** Ensures a loaded snapshot is frozen and carries a hash/createdAt. */
function normaliseSnapshot(snapshot: PolicyVersion): PolicyVersion {
  if (!snapshot.hash) {
    snapshot.hash = computePolicyHash(snapshot.policy);
  }
  if (!snapshot.createdAt) {
    snapshot.createdAt = new Date(snapshot.timestamp).toISOString();
  }
  return deepFreeze(snapshot);
}

/** Serialises a snapshot for persistence, dropping frozen-ness. */
function serialiseSnapshot(snapshot: PolicyVersion): PolicyVersion {
  return JSON.parse(JSON.stringify(snapshot)) as PolicyVersion;
}

/**
 * Serialisable representation of a policy for import/export (#501).
 */
export interface PolicyExport {
  walletId: string;
  version: number;
  createdAt: string;
  rules: Policy["rules"];
}

/** Schema version emitted by {@link toExport} and accepted by {@link fromExport}. */
export const POLICY_EXPORT_SCHEMA_VERSION = 1;

/** Error thrown when an imported policy payload fails schema validation. */
export class PolicyImportValidationError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`Invalid policy export: ${issues.join("; ")}`);
    this.name = "PolicyImportValidationError";
    this.issues = issues;
  }
}

/** Error thrown when a rollback target is missing or not approved. */
export class PolicyRollbackError extends Error {
  readonly code: "NOT_FOUND" | "NOT_APPROVED" | "INVALID_VERSION";

  constructor(code: "NOT_FOUND" | "NOT_APPROVED" | "INVALID_VERSION", message: string) {
    super(message);
    this.name = "PolicyRollbackError";
    this.code = code;
  }
}

/** Audit/telemetry event emitted for policy export, import and rollback. */
export interface PolicyAuditEvent {
  action: "export" | "import" | "rollback";
  policyId: string;
  author?: string;
  version?: number;
  targetVersion?: number;
  timestamp: number;
}

export type PolicyAuditHandler = (event: PolicyAuditEvent) => void;

const auditHandlers = new Set<PolicyAuditHandler>();

/**
 * Registers a global audit/telemetry listener for policy lifecycle events.
 * Returns an unsubscribe function.
 */
export function onPolicyAudit(handler: PolicyAuditHandler): () => void {
  auditHandlers.add(handler);
  return () => {
    auditHandlers.delete(handler);
  };
}

function emitPolicyAudit(event: PolicyAuditEvent): void {
  for (const handler of auditHandlers) {
    try {
      handler(event);
    } catch {
      // Audit listeners must never break policy operations.
    }
  }
}

function clonePolicy(policy: Policy): Policy {
  return JSON.parse(JSON.stringify(policy)) as Policy;
}

/**
 * Optional policy fields introduced by activation/expiry windows (#645),
 * inheritance (#646), issuer allowlists (#647) and memo requirements (#652).
 * They are read/written defensively so older stored policies without them
 * continue to load and round-trip unchanged.
 */
type OptionalPolicyFields = {
  activationAt?: string | number | Date;
  expiresAt?: string | number | Date;
  parentId?: string;
  overrides?: unknown;
  allowedIssuers?: unknown;
  issuerAllowlist?: unknown;
  memoRequired?: unknown;
  memoRequirement?: unknown;
  requireMemo?: unknown;
  memo?: unknown;
};

function toIsoOrUndefined(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? undefined : value.toISOString();
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? new Date(value).toISOString() : undefined;
  }
  if (typeof value === "string") {
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? undefined : parsed.toISOString();
  }
  return undefined;
}

function copyOptionalFields(source: unknown, target: Record<string, unknown>): void {
  if (!source || typeof source !== "object") return;
  const src = source as Record<string, unknown>;
  const keys: Array<keyof OptionalPolicyFields> = [
    "activationAt",
    "expiresAt",
    "parentId",
    "overrides",
    "allowedIssuers",
    "issuerAllowlist",
    "memoRequired",
    "memoRequirement",
    "requireMemo",
    "memo",
  ];
  for (const key of keys) {
    if (src[key] !== undefined) {
      target[key] = JSON.parse(JSON.stringify(src[key]));
    }
  }
}

function toExport(policy: Policy): PolicyExport {
  const createdAt =
    policy.createdAt instanceof Date ? policy.createdAt.toISOString() : String(policy.createdAt);
  const cloned = clonePolicy(policy);
  const exported: PolicyExport & Record<string, unknown> = {
    walletId: policy.walletId,
    version: typeof policy.version === "number" ? policy.version : 1,
    createdAt,
    rules: cloned.rules,
  };
  copyOptionalFields(cloned, exported as Record<string, unknown>);
  return exported;
}

function validateOptionalPolicyFields(obj: Record<string, unknown>, issues: string[]): void {
  const activationAt = toIsoOrUndefined(obj.activationAt);
  const expiresAt = toIsoOrUndefined(obj.expiresAt);
  if (obj.activationAt !== undefined && activationAt === undefined) {
    issues.push("activationAt must be a valid date");
  }
  if (obj.expiresAt !== undefined && expiresAt === undefined) {
    issues.push("expiresAt must be a valid date");
  }
  if (activationAt && expiresAt && new Date(expiresAt).getTime() <= new Date(activationAt).getTime()) {
    issues.push("expiresAt must be after activationAt");
  }
  if (obj.parentId !== undefined) {
    if (typeof obj.parentId !== "string" || !obj.parentId.trim()) {
      issues.push("parentId must be a non-empty string");
    } else if (obj.walletId !== undefined && obj.parentId === obj.walletId) {
      issues.push("parentId must not reference the policy itself");
    }
  }
  if (obj.overrides !== undefined) {
    if (!obj.overrides || typeof obj.overrides !== "object" || Array.isArray(obj.overrides)) {
      issues.push("overrides must be an object");
    }
  }
  for (const key of ["allowedIssuers", "issuerAllowlist"] as const) {
    const value = obj[key];
    if (value === undefined) continue;
    if (!Array.isArray(value) || value.some((v) => typeof v !== "string" || !v.trim())) {
      issues.push(`${key} must be an array of non-empty strings`);
    }
  }
  for (const key of ["memoRequired", "requireMemo"] as const) {
    const value = obj[key];
    if (value !== undefined && typeof value !== "boolean") {
      issues.push(`${key} must be a boolean`);
    }
  }
  if (obj.memoRequirement !== undefined) {
    const value = obj.memoRequirement;
    if (typeof value !== "boolean" && (typeof value !== "object" || value === null || Array.isArray(value))) {
      issues.push("memoRequirement must be a boolean or object");
    }
  }
  if (obj.memo !== undefined) {
    const value = obj.memo;
    if (typeof value !== "boolean" && (typeof value !== "object" || value === null || Array.isArray(value))) {
      issues.push("memo must be a boolean or object");
    }
  }
}

/**
 * Validates an untrusted export payload against the shared export schema and
 * returns a normalised {@link Policy}. Throws {@link PolicyImportValidationError}
 * with a list of issues when the payload is invalid.
 */
function fromExport(data: unknown): Policy {
  const issues: string[] = [];
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new PolicyImportValidationError(["expected an object"]);
  }
  const obj = data as Record<string, unknown>;
  if (typeof obj.walletId !== "string" || !obj.walletId.trim()) {
    issues.push("missing or invalid walletId");
  }
  if (!obj.rules || typeof obj.rules !== "object" || Array.isArray(obj.rules)) {
    issues.push("missing or invalid rules");
  }
  if (obj.version !== undefined) {
    if (typeof obj.version !== "number" || !Number.isFinite(obj.version) || obj.version < 1) {
      issues.push("version must be a positive number");
    }
  }
  let createdAt = new Date();
  if (obj.createdAt !== undefined) {
    if (typeof obj.createdAt !== "string" || !obj.createdAt) {
      issues.push("createdAt must be a non-empty ISO date string");
    } else {
      const parsed = new Date(obj.createdAt);
      if (Number.isNaN(parsed.getTime())) {
        issues.push("createdAt is not a valid date");
      } else {
        createdAt = parsed;
      }
    }
  }
  validateOptionalPolicyFields(obj, issues);
  if (issues.length > 0) {
    throw new PolicyImportValidationError(issues);
  }
  const policy: Policy & Record<string, unknown> = {
    walletId: (obj.walletId as string).trim(),
    version: typeof obj.version === "number" ? obj.version : 1,
    createdAt,
    rules: obj.rules as Policy["rules"],
  };
  copyOptionalFields(obj, policy as Record<string, unknown>);
  return policy;
}

function parseImportPayload(json: string | unknown): unknown {
  if (typeof json !== "string") return json;
  try {
    return JSON.parse(json);
  } catch (err) {
    throw new PolicyImportValidationError([
      `malformed JSON: ${err instanceof Error ? err.message : String(err)}`,
    ]);
  }
}

function isVersionApproved(version: PolicyVersion): boolean {
  return version.approved !== false;
}

export class InMemoryPolicyStore implements PolicyStore {
  private policies: Map<string, Policy> = new Map();
  private versions: Map<string, PolicyVersion[]> = new Map();
  private spendTracking: Map<string, Map<string, { dailyTotal: number; txCount: number }>> =
    new Map();
  private velocityTracking: Map<string, number[]> = new Map();

  async getPolicy(walletId: string): Promise<Policy | null> {
    return this.policies.get(walletId) ?? null;
  }

  /**
   * Resolves a policy together with its inheritance chain (#646). The chain is
   * ordered from the most specific policy to the root ancestor. Cycles are
   * detected and truncated so lookup always terminates.
   */
  async resolvePolicyChain(walletId: string): Promise<Policy[]> {
    const chain: Policy[] = [];
    const seen = new Set<string>();
    let currentId: string | undefined = walletId;
    while (currentId && !seen.has(currentId)) {
      seen.add(currentId);
      const policy = this.policies.get(currentId);
      if (!policy) break;
      chain.push(policy);
      const parentId = (policy as Policy & { parentId?: unknown }).parentId;
      currentId = typeof parentId === "string" && parentId.trim() ? parentId : undefined;
    }
    return chain;
  }

  async listPolicies(): Promise<Policy[]> {
    return Array.from(this.policies.values());
  }

  async savePolicy(policy: Policy, author: string = "system"): Promise<void> {
    // Serialise concurrent updates per wallet so version numbers stay monotonic.
    await this.withWalletLock(policy.walletId, async () => {
      const snapshot = await this.savePolicyVersion(policy, author);
      const active = clonePolicy(policy);
      active.version = snapshot.version;
      this.policies.set(policy.walletId, active);
    });
  }

  private locks: Map<string, Promise<unknown>> = new Map();

  private async withWalletLock<T>(walletId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(walletId) ?? Promise.resolve();
    const run = previous.then(fn, fn);
    this.locks.set(
      walletId,
      run.then(
        () => undefined,
        () => undefined,
      ),
    );
    try {
      return await run;
    } finally {
      if (this.locks.get(walletId) === run) {
        this.locks.delete(walletId);
      }
    }
  }

  async savePolicyVersion(
    policy: Policy,
    author: string = "system",
    approved: boolean = true,
  ): Promise<PolicyVersion> {
    return this.withWalletLock(policy.walletId, async () => {
      const existing = this.versions.get(policy.walletId) ?? [];
      const nextVersion =
        existing.length > 0 ? existing[existing.length - 1].version + 1 : policy.version || 1;
      const snapshot = createSnapshot(policy, nextVersion, author, approved);
      existing.push(snapshot);
      this.versions.set(policy.walletId, existing);
      return snapshot;
    });
  }

  async listPolicyVersions(policyId: string): Promise<PolicyVersion[]> {
    return [...(this.versions.get(policyId) ?? [])];
  }

  async getPolicyVersion(policyId: string, version: number): Promise<PolicyVersion | null> {
    const list = this.versions.get(policyId) ?? [];
    return list.find((v) => v.version === version) ?? null;
  }

  async getPolicyVersionByHash(
    policyId: string,
    hash: string,
  ): Promise<PolicyVersion | null> {
    const list = this.versions.get(policyId) ?? [];
    return list.find((v) => v.hash === hash) ?? null;
  }

  /**
   * Evaluates a policy against a specific immutable snapshot. When `version`
   * is omitted the active policy is used (treated as version 1 when no
   * snapshots exist for backwards compatibility).
   */
  async evaluatePolicyVersion(
    policyId: string,
    version?: number,
  ): Promise<PolicyVersionEvaluation> {
    let snapshot: PolicyVersion | null = null;
    if (version !== undefined) {
      snapshot = await this.getPolicyVersion(policyId, version);
      if (!snapshot) {
        throw new PolicyVersionNotFoundError(policyId, version);
      }
    } else {
      const list = this.versions.get(policyId) ?? [];
      snapshot = list.length > 0 ? list[list.length - 1] : null;
      if (!snapshot) {
        const active = this.policies.get(policyId);
        if (!active) {
          throw new PolicyVersionNotFoundError(policyId, 1);
        }
        snapshot = createSnapshot(active, active.version || 1, "system", true);
      }
    }
    return {
      policyId,
      version: snapshot.version,
      hash: snapshot.hash ?? computePolicyHash(snapshot.policy),
      policy: snapshot.policy,
      evaluatedAt: Date.now(),
    };
  }

  async rollbackPolicy(
    policyId: string,
    targetVersion: number,
    author: string = "system",
  ): Promise<Policy | null> {
    if (!Number.isInteger(targetVersion) || targetVersion < 1) {
      throw new PolicyRollbackError(
        "INVALID_VERSION",
        `Invalid rollback target version: ${targetVersion}`,
      );
    }
    const target = await this.getPolicyVersion(policyId, targetVersion);
    if (!target) {
      throw new PolicyRollbackError(
        "NOT_FOUND",
        `Policy version ${targetVersion} not found for ${policyId}`,
      );
    }
    if (!isVersionApproved(target)) {
      throw new PolicyRollbackError(
        "NOT_APPROVED",
        `Policy version ${targetVersion} for ${policyId} has not been approved`,
      );
    }
    const restored = clonePolicy(target.policy);
    restored.walletId = policyId;
    await this.withWalletLock(policyId, async () => {
      const list = this.versions.get(policyId) ?? [];
      const nextVersion = list.length > 0 ? list[list.length - 1].version + 1 : targetVersion + 1;
      restored.version = nextVersion;
      const snapshot = createSnapshot(restored, nextVersion, author, true);
      list.push(snapshot);
      this.versions.set(policyId, list);
      this.policies.set(policyId, restored);
    });
    emitPolicyAudit({
      action: "rollback",
      policyId,
      author,
      version: restored.version,
      targetVersion,
      timestamp: Date.now(),
    });
    return restored;
  }

  async exportPolicy(policyId: string): Promise<PolicyExport | null> {
    const policy = this.policies.get(policyId);
    if (!policy) return null;
    const exported = toExport(policy);
    emitPolicyAudit({
      action: "export",
      policyId,
      version: exported.version,
      timestamp: Date.now(),
    });
    return exported;
  }

  async importPolicy(json: string | unknown, author: string = "system"): Promise<Policy> {
    const parsed = parseImportPayload(json);
    const policy = fromExport(parsed);
    const validation = validatePolicyRules(policy.rules);
    if (!validation.valid) {
      throw new PolicyImportValidationError(validation.errors);
    }
    const parentId = (policy as Policy & { parentId?: unknown }).parentId;
    if (typeof parentId === "string" && parentId.trim()) {
      const chain = await this.resolvePolicyChain(parentId);
      if (chain.some((p) => p.walletId === policy.walletId)) {
        throw new PolicyImportValidationError([
          `parentId ${parentId} creates an inheritance cycle`,
        ]);
      }
    }
    await this.savePolicy(policy, author);
    emitPolicyAudit({
      action: "import",
      policyId: policy.walletId,
      author,
      version: policy.version,
      timestamp: Date.now(),
    });
    return policy;
  }

  async deletePolicy(walletId: string): Promise<void> {
    this.policies.delete(walletId);
    this.versions.delete(walletId);
    this.spendTracking.delete(walletId);
    this.velocityTracking.delete(walletId);
  }

  async recordSpend(
    walletId: string,
    date: string,
    amount: number,
    asset: string = "native",
  ): Promise<{ dailyTotal: number; txCount: number }> {
    if (!this.spendTracking.has(walletId)) {
      this.spendTracking.set(walletId, new Map());
    }
    const walletTrack = this.spendTracking.get(walletId)!;
    const trackKey = `${date}:${asset}`;

    if (!walletTrack.has(trackKey)) {
      walletTrack.set(trackKey, { dailyTotal: 0, txCount: 0 });
    }
    const track = walletTrack.get(trackKey)!;
    track.dailyTotal += amount;
    track.txCount += 1;

    return { dailyTotal: track.dailyTotal, txCount: track.txCount };
  }

  async recordVelocity(walletId: string, timestamp: number, windowMs: number): Promise<number> {
    if (!this.velocityTracking.has(walletId)) {
      this.velocityTracking.set(walletId, []);
    }
    const txTimes = this.velocityTracking.get(walletId)!;
    const cutoff = timestamp - windowMs;
    const recentTxs = txTimes.filter((t) => t > cutoff);
    recentTxs.push(timestamp);
    this.velocityTracking.set(walletId, recentTxs);

    return recentTxs.length;
  }
}

export class FilePolicyStore implements PolicyStore {
  private readonly filePath: string;
  private policies: Map<string, Policy> = new Map();
  private versions: Map<string, PolicyVersion[]> = new Map();
  private spendTracking: Map<string, Map<string, { dailyTotal: number; txCount: number }>> =
    new Map();
  private velocityTracking: Map<string, number[]> = new Map();

  constructor(filePath: string) {
    this.filePath = filePath;
    this.loadFromFile();
  }

  private loadFromFile(): void {
    try {
      if (fs.existsSync(this.filePath)) {
        const raw = fs.readFileSync(this.filePath, "utf-8");
        if (raw.trim()) {
          const parsed = JSON.parse(raw);
          let policyItems: unknown[] = [];
          let versionItems: unknown[] = [];
          if (Array.isArray(parsed)) {
            policyItems = parsed;
          } else if (typeof parsed === "object" && parsed !== null) {
            const obj = parsed as Record<string, unknown>;
            if (Array.isArray(obj.versions)) {
              versionItems = obj.versions;
            }
            if (Array.isArray(obj.policies)) {
              policyItems = obj.policies;
            } else {
              for (const item of Object.values(obj)) {
                if (item && typeof item === "object" && "walletId" in (item as object)) {
                  policyItems.push(item);
                }
              }
            }
          }
          for (const item of policyItems) {
            const p = item as Policy;
            if (p && p.walletId) {
              if (p.createdAt && typeof p.createdAt === "string") {
                p.createdAt = new Date(p.createdAt);
              }
              if (typeof p.version !== "number") {
                p.version = 1;
              }
              this.policies.set(p.walletId, p);
            }
          }
          for (const item of versionItems) {
            const v = item as PolicyVersion;
            if (v && typeof v.policyId === "string" && v.policy) {
              if (v.policy.createdAt && typeof v.policy.createdAt === "string") {
                (v.policy as unknown as { createdAt: unknown }).createdAt = new Date(
                  v.policy.createdAt,
                );
              }
              const list = this.versions.get(v.policyId) ?? [];
              list.push(normaliseSnapshot(v));
              list.sort((a, b) => a.version - b.version);
              this.versions.set(v.policyId, list);
            }
          }
          // Backwards compatibility: policies without snapshots are treated as version 1.
          for (const p of this.policies.values()) {
            if (!this.versions.has(p.walletId)) {
              const snapshot = createSnapshot(p, p.version || 1, "system", true);
              this.versions.set(p.walletId, [snapshot]);
            }
          }
        }
      }
    } catch {
      // In case of read/parse failure, initialize with empty state
    }
  }

  private async persist(): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fs.promises.mkdir(dir, { recursive: true });

    const tempPath = `${this.filePath}.tmp.${Date.now()}.${Math.random().toString(36).slice(2)}`;
    const allVersions: PolicyVersion[] = [];
    for (const list of this.versions.values()) {
      for (const snapshot of list) {
        allVersions.push(serialiseSnapshot(snapshot));
      }
    }
    const data = JSON.stringify(
      { policies: Array.from(this.policies.values()), versions: allVersions },
      null,
      2,
    );

    await fs.promises.writeFile(tempPath, data, "utf-8");
    await fs.promises.rename(tempPath, this.filePath);
  }

  async getPolicy(walletId: string): Promise<Policy | null> {
    return this.policies.get(walletId) ?? null;
  }

  /**
   * Resolves a policy together with its inheritance chain (#646), ordered from
   * the most specific policy to the root ancestor. Cycles are detected and
   * truncated so lookup always terminates.
   */
  async resolvePolicyChain(walletId: string): Promise<Policy[]> {
    const chain: Policy[] = [];
    const seen = new Set<string>();
    let currentId: string | undefined = walletId;
    while (currentId && !seen.has(currentId)) {
      seen.add(currentId);
      const policy = this.policies.get(currentId);
      if (!policy) break;
      chain.push(policy);
      const parentId = (policy as Policy & { parentId?: unknown }).parentId;
      currentId = typeof parentId === "string" && parentId.trim() ? parentId : undefined;
    }
    return chain;
  }

  async listPolicies(): Promise<Policy[]> {
    return Array.from(this.policies.values());
  }

  private locks: Map<string, Promise<unknown>> = new Map();

  private async withWalletLock<T>(walletId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(walletId) ?? Promise.resolve();
    const run = previous.then(fn, fn);
    this.locks.set(
      walletId,
      run.then(
        () => undefined,
        () => undefined,
      ),
    );
    try {
      return await run;
    } finally {
      if (this.locks.get(walletId) === run) {
        this.locks.delete(walletId);
      }
    }
  }

  async savePolicy(policy: Policy, author: string = "system"): Promise<void> {
    await this.withWalletLock(policy.walletId, async () => {
      const snapshot = await this.savePolicyVersion(policy, author);
      const active = clonePolicy(policy);
      active.version = snapshot.version;
      this.policies.set(policy.walletId, active);
      await this.persist();
    });
  }

  async savePolicyVersion(
    policy: Policy,
    author: string = "system",
    approved: boolean = true,
  ): Promise<PolicyVersion> {
    return this.withWalletLock(policy.walletId, async () => {
      const existing = this.versions.get(policy.walletId) ?? [];
      const nextVersion =
        existing.length > 0 ? existing[existing.length - 1].version + 1 : policy.version || 1;
      const snapshot = createSnapshot(policy, nextVersion, author, approved);
      existing.push(snapshot);
      this.versions.set(policy.walletId, existing);
      return snapshot;
    });
  }

  async listPolicyVersions(policyId: string): Promise<PolicyVersion[]> {
    return [...(this.versions.get(policyId) ?? [])];
  }

  async getPolicyVersion(policyId: string, version: number): Promise<PolicyVersion | null> {
    const list = this.versions.get(policyId) ?? [];
    return list.find((v) => v.version === version) ?? null;
  }

  async getPolicyVersionByHash(
    policyId: string,
    hash: string,
  ): Promise<PolicyVersion | null> {
    const list = this.versions.get(policyId) ?? [];
    return list.find((v) => v.hash === hash) ?? null;
  }

  /**
   * Evaluates a policy against a specific immutable snapshot. When `version`
   * is omitted the active policy is used (treated as version 1 when no
   * snapshots exist for backwards compatibility).
   */
  async evaluatePolicyVersion(
    policyId: string,
    version?: number,
  ): Promise<PolicyVersionEvaluation> {
    let snapshot: PolicyVersion | null = null;
    if (version !== undefined) {
      snapshot = await this.getPolicyVersion(policyId, version);
      if (!snapshot) {
        throw new PolicyVersionNotFoundError(policyId, version);
      }
    } else {
      const list = this.versions.get(policyId) ?? [];
      snapshot = list.length > 0 ? list[list.length - 1] : null;
      if (!snapshot) {
        const active = this.policies.get(policyId);
        if (!active) {
          throw new PolicyVersionNotFoundError(policyId, 1);
        }
        snapshot = createSnapshot(active, active.version || 1, "system", true);
      }
    }
    return {
      policyId,
      version: snapshot.version,
      hash: snapshot.hash ?? computePolicyHash(snapshot.policy),
      policy: snapshot.policy,
      evaluatedAt: Date.now(),
    };
  }

  async rollbackPolicy(
    policyId: string,
    targetVersion: number,
    author: string = "system",
  ): Promise<Policy | null> {
    if (!Number.isInteger(targetVersion) || targetVersion < 1) {
      throw new PolicyRollbackError(
        "INVALID_VERSION",
        `Invalid rollback target version: ${targetVersion}`,
      );
    }
    const target = await this.getPolicyVersion(policyId, targetVersion);
    if (!target) {
      throw new PolicyRollbackError(
        "NOT_FOUND",
        `Policy version ${targetVersion} not found for ${policyId}`,
      );
    }
    if (!isVersionApproved(target)) {
      throw new PolicyRollbackError(
        "NOT_APPROVED",
        `Policy version ${targetVersion} for ${policyId} has not been approved`,
      );
    }
    const restored = clonePolicy(target.policy);
    restored.walletId = policyId;
    await this.withWalletLock(policyId, async () => {
      const list = this.versions.get(policyId) ?? [];
      const nextVersion = list.length > 0 ? list[list.length - 1].version + 1 : targetVersion + 1;
      restored.version = nextVersion;
      const snapshot = createSnapshot(restored, nextVersion, author, true);
      list.push(snapshot);
      this.versions.set(policyId, list);
      this.policies.set(policyId, restored);
      await this.persist();
    });
    emitPolicyAudit({
      action: "rollback",
      policyId,
      author,
      version: restored.version,
      targetVersion,
      timestamp: Date.now(),
    });
    return restored;
  }

  async exportPolicy(policyId: string): Promise<PolicyExport | null> {
    const policy = this.policies.get(policyId);
    if (!policy) return null;
    const exported = toExport(policy);
    emitPolicyAudit({
      action: "export",
      policyId,
      version: exported.version,
      timestamp: Date.now(),
    });
    return exported;
  }

  async importPolicy(json: string | unknown, author: string = "system"): Promise<Policy> {
    const parsed = parseImportPayload(json);
    const policy = fromExport(parsed);
    const validation = validatePolicyRules(policy.rules);
    if (!validation.valid) {
      throw new PolicyImportValidationError(validation.errors);
    }
    const parentId = (policy as Policy & { parentId?: unknown }).parentId;
    if (typeof parentId === "string" && parentId.trim()) {
      const chain = await this.resolvePolicyChain(parentId);
      if (chain.some((p) => p.walletId === policy.walletId)) {
        throw new PolicyImportValidationError([
          `parentId ${parentId} creates an inheritance cycle`,
        ]);
      }
    }
    await this.savePolicy(policy, author);
    emitPolicyAudit({
      action: "import",
      policyId: policy.walletId,
      author,
      version: policy.version,
      timestamp: Date.now(),
    });
    return policy;
  }

  async deletePolicy(walletId: string): Promise<void> {
    this.policies.delete(walletId);
    this.versions.delete(walletId);
    this.spendTracking.delete(walletId);
    this.velocityTracking.delete(walletId);
    await this.persist();
  }

  async recordSpend(
    walletId: string,
    date: string,
    amount: number,
    asset: string = "native",
  ): Promise<{ dailyTotal: number; txCount: number }> {
    if (!this.spendTracking.has(walletId)) {
      this.spendTracking.set(walletId, new Map());
    }
    const walletTrack = this.spendTracking.get(walletId)!;
    const trackKey = `${date}:${asset}`;

    if (!walletTrack.has(trackKey)) {
      walletTrack.set(trackKey, { dailyTotal: 0, txCount: 0 });
    }
    const track = walletTrack.get(trackKey)!;
    track.dailyTotal += amount;
    track.txCount += 1;

    return { dailyTotal: track.dailyTotal, txCount: track.txCount };
  }

  async recordVelocity(walletId: string, timestamp: number, windowMs: number): Promise<number> {
    if (!this.velocityTracking.has(walletId)) {
      this.velocityTracking.set(walletId, []);
    }
    const txTimes = this.velocityTracking.get(walletId)!;
    const cutoff = timestamp - windowMs;
    const recentTxs = txTimes.filter((t) => t > cutoff);
    recentTxs.push(timestamp);
    this.velocityTracking.set(walletId, recentTxs);

    return recentTxs.length;
  }
}

export interface RedisClientInterface {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<unknown>;
  del(key: string): Promise<unknown>;
  incrbyfloat(key: string, increment: number | string): Promise<string>;
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
  zadd(key: string, score: number, member: string): Promise<number>;
  zremrangebyscore(key: string, min: string | number, max: string | number): Promise<number>;
  zcard(key: string): Promise<number>;
  keys(pattern: string): Promise<string[]>;
  publish?(channel: string, message: string): Promise<number>;
}

/**
 * Dedicated subscriber connection used for pub/sub. Redis clients in subscriber
 * mode cannot issue regular commands, so this must be a separate connection
 * from the one used by {@link RedisPolicyStore}.
 */
export interface RedisSubscriberInterface {
  subscribe(channel: string, listener: (channel: string, message: string) => void): Promise<unknown>;
  unsubscribe(channel: string): Promise<unknown>;
  on(event: "error" | "end" | "close" | "reconnecting", listener: (...args: unknown[]) => void): unknown;
  quit?(): Promise<unknown>;
  disconnect?(): void;
}

export const POLICY_UPDATE_CHANNEL = "lumen:policies:updated";

export interface PolicyUpdateEvent {
  walletId: string;
  action: "save" | "delete";
  timestamp: number;
}

/**
 * Publishes a policy update event so every replica can invalidate its local
 * cache. Best-effort: failures are swallowed (and logged) so they never block
 * or fail the originating API request.
 */
export async function publishPolicyUpdate(
  redis: RedisClientInterface | null | undefined,
  walletId: string,
  action: "save" | "delete" = "save",
): Promise<void> {
  if (!redis || typeof redis.publish !== "function") return;
  const event: PolicyUpdateEvent = { walletId, action, timestamp: Date.now() };
  try {
    await redis.publish(POLICY_UPDATE_CHANNEL, JSON.stringify(event));
  } catch (err) {
    // Best-effort: never propagate publish failures to the caller.
    console.warn(
      `[policy] failed to publish update for wallet ${walletId}:`,
      err instanceof Error ? err.message : err,
    );
  }
}

export type PolicyInvalidationHandler = (event: PolicyUpdateEvent) => void | Promise<void>;

/**
 * Subscribes to the policy update channel and invokes the registered handler
 * for each event. Automatically re-subscribes when the connection drops.
 */
export class PolicyUpdateSubscriber {
  private readonly subscriber: RedisSubscriberInterface;
  private readonly channel: string;
  private handler: PolicyInvalidationHandler | null = null;
  private subscribed = false;
  private closed = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly reconnectDelayMs: number;

  constructor(
    subscriber: RedisSubscriberInterface,
    channel: string = POLICY_UPDATE_CHANNEL,
    reconnectDelayMs: number = 1000,
  ) {
    this.subscriber = subscriber;
    this.channel = channel;
    this.reconnectDelayMs = reconnectDelayMs;
  }

  onInvalidate(handler: PolicyInvalidationHandler): void {
    this.handler = handler;
  }

  async start(): Promise<void> {
    this.closed = false;
    this.subscriber.on("error", (err) => {
      console.warn(
        "[policy] subscriber connection error:",
        err instanceof Error ? err.message : err,
      );
      this.scheduleReconnect();
    });
    this.subscriber.on("end", () => this.scheduleReconnect());
    this.subscriber.on("close", () => this.scheduleReconnect());
    await this.subscribe();
  }

  private async subscribe(): Promise<void> {
    if (this.closed || this.subscribed) return;
    try {
      await this.subscriber.subscribe(this.channel, (_channel, message) => {
        this.handleMessage(message);
      });
      this.subscribed = true;
    } catch (err) {
      console.warn(
        "[policy] failed to subscribe to policy updates:",
        err instanceof Error ? err.message : err,
      );
      this.scheduleReconnect();
    }
  }

  private handleMessage(message: string): void {
    let event: PolicyUpdateEvent;
    try {
      const parsed = JSON.parse(message);
      if (!parsed || typeof parsed.walletId !== "string") return;
      event = {
        walletId: parsed.walletId,
        action: parsed.action === "delete" ? "delete" : "save",
        timestamp: typeof parsed.timestamp === "number" ? parsed.timestamp : Date.now(),
      };
    } catch {
      return;
    }
    if (!this.handler) return;
    try {
      const result = this.handler(event);
      if (result && typeof (result as Promise<void>).catch === "function") {
        (result as Promise<void>).catch((err) => {
          console.warn("[policy] invalidation handler failed:", err);
        });
      }
    } catch (err) {
      console.warn("[policy] invalidation handler threw:", err);
    }
  }

  private scheduleReconnect(): void {
    if (this.closed || this.reconnectTimer) return;
    this.subscribed = false;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this.subscribe();
    }, this.reconnectDelayMs);
    // Do not keep the event loop alive solely for reconnection.
    if (typeof this.reconnectTimer === "object" && this.reconnectTimer !== null) {
      (this.reconnectTimer as { unref?: () => void }).unref?.();
    }
  }

  async stop(): Promise<void> {
    this.closed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.subscribed) {
      try {
        await this.subscriber.unsubscribe(this.channel);
      } catch {
        // ignore
      }
      this.subscribed = false;
    }
  }
}

export class RedisPolicyStore implements PolicyStore {
  private redis: RedisClientInterface;
  private keyPrefix: string;

  constructor(redisClient: RedisClientInterface, keyPrefix: string = "lumen:") {
    this.redis = redisClient;
    this.keyPrefix = keyPrefix;
  }

  async getPolicy(walletId: string): Promise<Policy | null> {
    const raw = await this.redis.get(`${this.keyPrefix}policy:${walletId}`);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      if (parsed.createdAt) {
        parsed.createdAt = new Date(parsed.createdAt);
      }
      return parsed as Policy;
    } catch {
      return null;
    }
  }

  /**
   * Resolves a policy together with its inheritance chain (#646), ordered from
   * the most specific policy to the root ancestor. Cycles are detected and
   * truncated so lookup always terminates.
   */
  async resolvePolicyChain(walletId: string): Promise<Policy[]> {
    const chain: Policy[] = [];
    const seen = new Set<string>();
    let currentId: string | undefined = walletId;
    while (currentId && !seen.has(currentId)) {
      seen.add(currentId);
      const policy = await this.getPolicy(currentId);
      if (!policy) break;
      chain.push(policy);
      const parentId = (policy as Policy & { parentId?: unknown }).parentId;
      currentId = typeof parentId === "string" && parentId.trim() ? parentId : undefined;
    }
    return chain;
  }

  async listPolicies(): Promise<Policy[]> {
    const keys = await this.redis.keys(`${this.keyPrefix}policy:*`);
    const policies: Policy[] = [];
    for (const key of keys) {
      const raw = await this.redis.get(key);
      if (!raw) continue;
      try {
        const parsed = JSON.parse(raw);
        if (parsed.createdAt) {
          parsed.createdAt = new Date(parsed.createdAt);
        }
        policies.push(parsed as Policy);
      } catch {
        // skip unparseable entries
      }
    }
    return policies;
  }

  private versionsKey(policyId: string): string {
    return `${this.keyPrefix}policies:versions:${policyId}`;
  }

  private locks: Map<string, Promise<unknown>> = new Map();

  private async withWalletLock<T>(walletId: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(walletId) ?? Promise.resolve();
    const run = previous.then(fn, fn);
    this.locks.set(
      walletId,
      run.then(
        () => undefined,
        () => undefined,
      ),
    );
    try {
      return await run;
    } finally {
      if (this.locks.get(walletId) === run) {
        this.locks.delete(walletId);
      }
    }
  }

  async savePolicy(policy: Policy, author: string = "system"): Promise<void> {
    await this.withWalletLock(policy.walletId, async () => {
      const snapshot = await this.savePolicyVersion(policy, author);
      const active = clonePolicy(policy);
      active.version = snapshot.version;
      const key = `${this.keyPrefix}policy:${policy.walletId}`;
      await this.redis.set(key, JSON.stringify(active));
    });
    // Best-effort broadcast; never blocks or fails the save.
    void publishPolicyUpdate(this.redis, policy.walletId, "save");
  }

  async savePolicyVersion(
    policy: Policy,
    author: string = "system",
    approved: boolean = true,
  ): Promise<PolicyVersion> {
    return this.withWalletLock(policy.walletId, async () => {
      const existing = await this.listPolicyVersions(policy.walletId);
      const nextVersion =
        existing.length > 0 ? existing[existing.length - 1].version + 1 : policy.version || 1;
      const snapshot = createSnapshot(policy, nextVersion, author, approved);
      existing.push(snapshot);
      await this.redis.set(
        this.versionsKey(policy.walletId),
        JSON.stringify(existing.map(serialiseSnapshot)),
      );
      return snapshot;
    });
  }

  async listPolicyVersions(policyId: string): Promise<PolicyVersion[]> {
    const raw = await this.redis.get(this.versionsKey(policyId));
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      if (!Array.isArray(parsed)) return [];
      return (parsed as PolicyVersion[])
        .map((v) => normaliseSnapshot(v))
        .sort((a, b) => a.version - b.version);
    } catch {
      return [];
    }
  }

  async getPolicyVersion(policyId: string, version: number): Promise<PolicyVersion | null> {
    const list = await this.listPolicyVersions(policyId);
    return list.find((v) => v.version === version) ?? null;
  }

  async getPolicyVersionByHash(
    policyId: string,
    hash: string,
  ): Promise<PolicyVersion | null> {
    const list = await this.listPolicyVersions(policyId);
    return list.find((v) => v.hash === hash) ?? null;
  }

  /**
   * Evaluates a policy against a specific immutable snapshot. When `version`
   * is omitted the active policy is used (treated as version 1 when no
   * snapshots exist for backwards compatibility).
   */
  async evaluatePolicyVersion(
    policyId: string,
    version?: number,
  ): Promise<PolicyVersionEvaluation> {
    let snapshot: PolicyVersion | null = null;
    if (version !== undefined) {
      snapshot = await this.getPolicyVersion(policyId, version);
      if (!snapshot) {
        throw new PolicyVersionNotFoundError(policyId, version);
      }
    } else {
      const list = await this.listPolicyVersions(policyId);
      snapshot = list.length > 0 ? list[list.length - 1] : null;
      if (!snapshot) {
        const active = await this.getPolicy(policyId);
        if (!active) {
          throw new PolicyVersionNotFoundError(policyId, 1);
        }
        snapshot = createSnapshot(active, active.version || 1, "system", true);
      }
    }
    return {
      policyId,
      version: snapshot.version,
      hash: snapshot.hash ?? computePolicyHash(snapshot.policy),
      policy: snapshot.policy,
      evaluatedAt: Date.now(),
    };
  }

  async rollbackPolicy(
    policyId: string,
    targetVersion: number,
    author: string = "system",
  ): Promise<Policy | null> {
    if (!Number.isInteger(targetVersion) || targetVersion < 1) {
      throw new PolicyRollbackError(
        "INVALID_VERSION",
        `Invalid rollback target version: ${targetVersion}`,
      );
    }
    const target = await this.getPolicyVersion(policyId, targetVersion);
    if (!target) {
      throw new PolicyRollbackError(
        "NOT_FOUND",
        `Policy version ${targetVersion} not found for ${policyId}`,
      );
    }
    if (!isVersionApproved(target)) {
      throw new PolicyRollbackError(
        "NOT_APPROVED",
        `Policy version ${targetVersion} for ${policyId} has not been approved`,
      );
    }
    const restored = clonePolicy(target.policy);
    restored.walletId = policyId;
    await this.withWalletLock(policyId, async () => {
      const list = await this.listPolicyVersions(policyId);
      const nextVersion = list.length > 0 ? list[list.length - 1].version + 1 : targetVersion + 1;
      restored.version = nextVersion;
      const snapshot = createSnapshot(restored, nextVersion, author, true);
      list.push(snapshot);
      await this.redis.set(
        this.versionsKey(policyId),
        JSON.stringify(list.map(serialiseSnapshot)),
      );
      const key = `${this.keyPrefix}policy:${policyId}`;
      await this.redis.set(key, JSON.stringify(restored));
    });
    void publishPolicyUpdate(this.redis, policyId, "save");
    emitPolicyAudit({
      action: "rollback",
      policyId,
      author,
      version: restored.version,
      targetVersion,
      timestamp: Date.now(),
    });
    return restored;
  }

  async exportPolicy(policyId: string): Promise<PolicyExport | null> {
    const policy = await this.getPolicy(policyId);
    if (!policy) return null;
    const exported = toExport(policy);
    emitPolicyAudit({
      action: "export",
      policyId,
      version: exported.version,
      timestamp: Date.now(),
    });
    return exported;
  }

  async importPolicy(json: string | unknown, author: string = "system"): Promise<Policy> {
    const parsed = parseImportPayload(json);
    const policy = fromExport(parsed);
    const validation = validatePolicyRules(policy.rules);
    if (!validation.valid) {
      throw new PolicyImportValidationError(validation.errors);
    }
    const parentId = (policy as Policy & { parentId?: unknown }).parentId;
    if (typeof parentId === "string" && parentId.trim()) {
      const chain = await this.resolvePolicyChain(parentId);
      if (chain.some((p) => p.walletId === policy.walletId)) {
        throw new PolicyImportValidationError([
          `parentId ${parentId} creates an inheritance cycle`,
        ]);
      }
    }
    await this.savePolicy(policy, author);
    emitPolicyAudit({
      action: "import",
      policyId: policy.walletId,
      author,
      version: policy.version,
      timestamp: Date.now(),
    });
    return policy;
  }

  async deletePolicy(walletId: string): Promise<void> {
    const key = `${this.keyPrefix}policy:${walletId}`;
    await this.redis.del(key);
    await this.redis.del(this.versionsKey(walletId));
    void publishPolicyUpdate(this.redis, walletId, "delete");
  }

  async recordSpend(
    walletId: string,
    date: string,
    amount: number,
    asset: string = "native",
  ): Promise<{ dailyTotal: number; txCount: number }> {
    const totalKey = `${this.keyPrefix}spend:${walletId}:${asset}:${date}:total`;
    const countKey = `${this.keyPrefix}spend:${walletId}:${asset}:${date}:count`;

    const newTotalStr = await this.redis.incrbyfloat(totalKey, amount);
    const newCount = await this.redis.incr(countKey);

    // Set 48 hour TTL for daily spend keys
    const ttlSeconds = 172800;
    await this.redis.expire(totalKey, ttlSeconds);
    await this.redis.expire(countKey, ttlSeconds);

    return {
      dailyTotal: parseFloat(newTotalStr || "0"),
      txCount: newCount,
    };
  }

  async recordVelocity(walletId: string, timestamp: number, windowMs: number): Promise<number> {
    const key = `${this.keyPrefix}velocity:${walletId}`;
    const cutoff = timestamp - windowMs;
    const member = `${timestamp}-${Math.random().toString(36).substring(2, 9)}`;

    await this.redis.zadd(key, timestamp, member);
    await this.redis.zremrangebyscore(key, "-inf", cutoff);

    const count = await this.redis.zcard(key);

    const ttlSeconds = Math.max(Math.ceil(windowMs / 1000) * 2, 3600);
    await this.redis.expire(key, ttlSeconds);

    return count;
  }
}
