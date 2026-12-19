/**
 * Supported Stellar networks.
 *
 * @remarks
 * - `"testnet"` — Stellar test network, safe for development and testing.
 * - `"mainnet"` — Stellar public network, real assets and real value.
 * - `"local"` — A locally running Stellar network (e.g. via Docker or `stellar quickstart`).
 * - `"futurenet"` — Stellar's experimental network for upcoming protocol features.
 *
 * @example
 * ```ts
 * const network: StellarNetwork = "testnet";
 * ```
 */
export type StellarNetwork = "testnet" | "mainnet" | "local" | "futurenet";

/**
 * Configuration for a transaction signer.
 *
 * @remarks
 * A signer is identified by its public key and carries a weight that
 * contributes to meeting the account's signing thresholds.
 *
 * @example
 * ```ts
 * const signer: SignerConfig = {
 *   publicKey: "GABCD...XYZ",
 *   weight: 1,
 * };
 * ```
 */
export interface SignerConfig {
  /**
   * The Stellar public key (account ID) of the signer, e.g. `"GABCD...XYZ"`.
   */
  publicKey: string;

  /**
   * The signing weight of this signer. Higher weights contribute more toward
   * meeting the account's signing thresholds.
   */
  weight: number;
}

/**
 * The result of a submitted Stellar transaction.
 *
 * @example
 * ```ts
 * const result: TransactionResult = {
 *   hash: "abc123...",
 *   ledger: 123456,
 *   success: true,
 * };
 * ```
 */
export interface TransactionResult {
  /**
   * The transaction hash.
   */
  hash: string;

  /**
   * The ledger sequence number in which the transaction was included.
   */
  ledger: number;

  /**
   * Whether the transaction succeeded.
   */
  success: boolean;

  /**
   * An optional error message describing why the transaction failed.
   * Present only when {@link TransactionResult.success} is `false`.
   */
  error?: string;
}

/**
 * Network configuration describing the endpoints and passphrase for a
 * Stellar network. This is the canonical shape reused by the core
 * `networks.ts` module and downstream packages.
 */
export interface NetworkConfig {
  network: StellarNetwork;

  /**
   * The base URL of the Horizon API for the selected network.
   *
   * @example
   * ```ts
   * const horizonUrl = "https://horizon-testnet.stellar.org";
   * ```
   */
  horizonUrl: string;

  /**
   * The base URL of the Soroban RPC endpoint for the selected network.
   *
   * @example
   * ```ts
   * const rpcUrl = "https://soroban-testnet.stellar.org";
   * ```
   */
  rpcUrl: string;

  /**
   * The network passphrase used to sign transactions for the selected network.
   *
   * @example
   * ```ts
   * const networkPassphrase = "Test SDF Network ; September 2015";
   * ```
   */
  networkPassphrase: string;
}

/**
 * Stellar configuration. Kept structurally compatible with
 * `NetworkConfig` so downstream packages can import either type from
 * `@lumen/types`.
 */
export interface StellarConfig extends NetworkConfig {}

/**
 * A single Horizon endpoint participating in failover selection.
 *
 * @remarks
 * Endpoints are tried in the order they are configured. Each endpoint may
 * carry an optional weight used by health-aware selection to prefer
 * healthier endpoints when multiple are available.
 *
 * @example
 * ```ts
 * const endpoint: HorizonEndpointConfig = {
 *   url: "https://horizon-testnet.stellar.org",
 *   weight: 1,
 * };
 * ```
 */
export interface HorizonEndpointConfig {
  /**
   * The base URL of the Horizon endpoint.
   */
  url: string;

  /**
   * Optional relative weight used for health-aware selection. Must be a
   * positive finite number. Defaults to `1` when omitted.
   */
  weight?: number;
}

/**
 * Health state tracked for a single Horizon endpoint.
 *
 * @remarks
 * - `"healthy"` — the endpoint responded successfully within the configured
 *   timeout and is eligible for selection.
 * - `"degraded"` — the endpoint recently failed but may still be tried as a
 *   fallback.
 * - `"unhealthy"` — the endpoint is considered unavailable and is skipped
 *   until its cooldown period elapses.
 */
export type HorizonEndpointHealth = "healthy" | "degraded" | "unhealthy";

/**
 * Options controlling Horizon endpoint failover and health-aware selection.
 *
 * @remarks
 * All fields are optional; omitted fields fall back to backwards-compatible
 * defaults (single endpoint, no retries, conservative timeouts).
 *
 * @example
 * ```ts
 * const options: HorizonFailoverOptions = {
 *   endpoints: [
 *     { url: "https://horizon-testnet.stellar.org" },
 *     { url: "https://horizon-testnet-backup.stellar.org" },
 *   ],
 *   maxRetries: 2,
 *   timeoutMs: 5000,
 *   failureThreshold: 3,
 *   cooldownMs: 30000,
 * };
 * ```
 */
export interface HorizonFailoverOptions {
  /**
   * Ordered list of Horizon endpoints to use for failover. When omitted or
   * empty, the single `horizonUrl` from the network configuration is used.
   */
  endpoints?: HorizonEndpointConfig[];

  /**
   * Maximum number of retry attempts across endpoints after the initial
   * request fails. Defaults to `0`.
   */
  maxRetries?: number;

  /**
   * Per-request timeout in milliseconds. Defaults to `10000`.
   */
  timeoutMs?: number;

  /**
   * Number of consecutive failures after which an endpoint is marked
   * `"unhealthy"`. Defaults to `3`.
   */
  failureThreshold?: number;

  /**
   * Duration in milliseconds an `"unhealthy"` endpoint is skipped before it
   * becomes eligible again. Defaults to `30000`.
   */
  cooldownMs?: number;
}

/**
 * Identifier for a workload that consumes sponsor funds.
 *
 * @remarks
 * Workloads are free-form, caller-defined labels (for example `"payments"`,
 * `"onboarding"`, or `"batch-payouts"`). They are used together with a
 * {@link StellarNetwork} to select the sponsor account that should fund a
 * given operation.
 *
 * @example
 * ```ts
 * const workload: SponsorWorkload = "payments";
 * ```
 */
export type SponsorWorkload = string;

/**
 * Configuration for a single sponsor account.
 *
 * @remarks
 * A sponsor account funds transaction fees and reserves on behalf of
 * workloads. The `publicKey` is the Stellar account ID of the sponsor.
 *
 * @example
 * ```ts
 * const account: SponsorAccountConfig = {
 *   publicKey: "GABCD...XYZ",
 *   label: "primary-testnet-sponsor",
 * };
 * ```
 */
export interface SponsorAccountConfig {
  /**
   * The Stellar public key (account ID) of the sponsor account.
   */
  publicKey: string;

  /**
   * Optional human-readable label used in logs and audit records.
   */
  label?: string;

  /**
   * Optional workloads this account is allowed to fund. When omitted, the
   * account is eligible for any workload on its network.
   */
  workloads?: SponsorWorkload[];

  /**
   * Optional secret key used for signing. Should only be provided in trusted
   * server-side configuration and never logged.
   */
  secretKey?: string;
}

/**
 * Sponsor configuration scoped to a single network.
 *
 * @example
 * ```ts
 * const config: SponsorNetworkConfig = {
 *   network: "testnet",
 *   accounts: [{ publicKey: "GABCD...XYZ" }],
 * };
 * ```
 */
export interface SponsorNetworkConfig {
  /**
   * The network these sponsor accounts belong to.
   */
  network: StellarNetwork;

  /**
   * Sponsor accounts available on this network.
   */
  accounts: SponsorAccountConfig[];

  /**
   * Optional default account (by public key) used when no workload-specific
   * account matches.
   */
  defaultAccount?: string;
}

/**
 * Multi-account sponsor configuration keyed by network and workload.
 *
 * @remarks
 * Backwards compatible with single-account setups: when `accounts` is omitted
 * or empty, callers fall back to the legacy single sponsor account.
 *
 * @example
 * ```ts
 * const config: SponsorConfig = {
 *   networks: {
 *     testnet: {
 *       network: "testnet",
 *       accounts: [{ publicKey: "GABCD...XYZ", workloads: ["payments"] }],
 *     },
 *   },
 * };
 * ```
 */
export interface SponsorConfig {
  /**
   * Sponsor accounts grouped by network.
   */
  networks: Partial<Record<StellarNetwork, SponsorNetworkConfig>>;

  /**
   * Optional legacy single sponsor public key, used when no network-specific
   * account is configured.
   */
  publicKey?: string;

  /**
   * Optional legacy single sponsor secret key.
   */
  secretKey?: string;
}

/**
 * A single discrepancy found while reconciling a sponsor balance against
 * internal sponsorship records.
 *
 * @remarks
 * - `"missing-record"` — on-chain balance exceeds recorded sponsorship, or a
 *   transfer has no matching internal record.
 * - `"missing-transfer"` — an internal record has no matching on-chain
 *   transfer.
 * - `"amount-mismatch"` — a matching record and transfer disagree on amount.
 * - `"balance-mismatch"` — the aggregate on-chain balance disagrees with the
 *   aggregate of internal records.
 */
export type SponsorReconciliationDiscrepancyKind =
  | "missing-record"
  | "missing-transfer"
  | "amount-mismatch"
  | "balance-mismatch";

/**
 * A single reconciliation discrepancy.
 *
 * @example
 * ```ts
 * const discrepancy: SponsorReconciliationDiscrepancy = {
 *   kind: "amount-mismatch",
 *   expected: "100.0000000",
 *   actual: "90.0000000",
 *   reference: "tx-abc123",
 * };
 * ```
 */
export interface SponsorReconciliationDiscrepancy {
  /**
   * The category of discrepancy.
   */
  kind: SponsorReconciliationDiscrepancyKind;

  /**
   * The expected amount (from internal records) as a decimal string, when
   * applicable.
   */
  expected?: string;

  /**
   * The actual amount (from the network) as a decimal string, when applicable.
   */
  actual?: string;

  /**
   * An optional reference such as a transaction hash or record ID.
   */
  reference?: string;

  /**
   * Optional human-readable description of the discrepancy.
   */
  message?: string;
}

/**
 * The result of reconciling a sponsor balance against internal records.
 *
 * @example
 * ```ts
 * const result: SponsorReconciliationResult = {
 *   network: "testnet",
 *   publicKey: "GABCD...XYZ",
 *   reconciled: true,
 *   discrepancies: [],
 * };
 * ```
 */
export interface SponsorReconciliationResult {
  /**
   * The network the reconciliation ran against.
   */
  network: StellarNetwork;

  /**
   * The sponsor account public key that was reconciled.
   */
  publicKey: string;

  /**
   * Whether the on-chain balance matched the internal records with no
   * discrepancies.
   */
  reconciled: boolean;

  /**
   * The on-chain balance observed, as a decimal string, when available.
   */
  onChainBalance?: string;

  /**
   * The balance derived from internal records, as a decimal string, when
   * available.
   */
  recordedBalance?: string;

  /**
   * The discrepancies found. Empty when {@link SponsorReconciliationResult.reconciled}
   * is `true`.
   */
  discrepancies: SponsorReconciliationDiscrepancy[];
}

/**
 * The outcome of a sponsor top-up request with idempotency handling.
 *
 * @remarks
 * - `"applied"` — the top-up was executed and recorded.
 * - `"duplicate"` — the idempotency key was already used; no new transfer was
 *   submitted.
 * - `"duplicate-transfer"` — a transfer with the same source, destination,
 *   and amount was already detected; no new transfer was submitted.
 * - `"rejected"` — the request was rejected (e.g. invalid input).
 */
export type SponsorTopUpStatus =
  | "applied"
  | "duplicate"
  | "duplicate-transfer"
  | "rejected";

/**
 * The result of a sponsor top-up request.
 *
 * @example
 * ```ts
 * const result: SponsorTopUpResult = {
 *   status: "applied",
 *   idempotencyKey: "topup-123",
 *   transactionHash: "abc123...",
 * };
 * ```
 */
export interface SponsorTopUpResult {
  /**
   * The outcome of the top-up request.
   */
  status: SponsorTopUpStatus;

  /**
   * The idempotency key supplied by the caller, when provided.
   */
  idempotencyKey?: string;

  /**
   * The transaction hash of the submitted transfer, when one was submitted.
   */
  transactionHash?: string;

  /**
   * The amount transferred, as a decimal string, when applicable.
   */
  amount?: string;

  /**
   * An optional error message when {@link SponsorTopUpResult.status} is
   * `"rejected"`.
   */
  error?: string;
}

/**
 * The outcome of a sponsor withdrawal request subject to approval thresholds.
 *
 * @remarks
 * - `"approved"` — the withdrawal met the approval threshold and was executed.
 * - `"pending-approval"` — the withdrawal requires additional approvals before
 *   it can be executed.
 * - `"rejected"` — the withdrawal was rejected (e.g. invalid input or policy).
 */
export type SponsorWithdrawalStatus =
  | "approved"
  | "pending-approval"
  | "rejected";

/**
 * An audit record for a sponsor withdrawal request.
 *
 * @example
 * ```ts
 * const record: SponsorWithdrawalAuditRecord = {
 *   id: "wd-123",
 *   network: "testnet",
 *   publicKey: "GABCD...XYZ",
 *   amount: "50.0000000",
 *   destination: "GDEST...ABC",
 *   approvals: ["GAPPROVER...1"],
 *   requiredApprovals: 2,
 *   status: "pending-approval",
 *   createdAt: "2024-01-01T00:00:00.000Z",
 * };
 * ```
 */
export interface SponsorWithdrawalAuditRecord {
  /**
   * A unique identifier for the withdrawal request.
   */
  id: string;

  /**
   * The network the withdrawal applies to.
   */
  network: StellarNetwork;

  /**
   * The sponsor account public key the withdrawal is drawn from.
   */
  publicKey: string;

  /**
   * The withdrawal amount as a decimal string.
   */
  amount: string;

  /**
   * The destination account public key.
   */
  destination: string;

  /**
   * Public keys of approvers who have approved this withdrawal.
   */
  approvals: string[];

  /**
   * The number of approvals required before the withdrawal can execute.
   */
  requiredApprovals: number;

  /**
   * The current status of the withdrawal request.
   */
  status: SponsorWithdrawalStatus;

  /**
   * The transaction hash, present once the withdrawal has been executed.
   */
  transactionHash?: string;

  /**
   * An optional error message when {@link SponsorWithdrawalAuditRecord.status}
   * is `"rejected"`.
   */
  error?: string;

  /**
   * ISO-8601 timestamp of when the request was created.
   */
  createdAt: string;

  /**
   * ISO-8601 timestamp of when the request was last updated, when applicable.
   */
  updatedAt?: string;
}

/**
 * The result of a sponsor withdrawal request.
 *
 * @example
 * ```ts
 * const result: SponsorWithdrawalResult = {
 *   status: "pending-approval",
 *   record: auditRecord,
 * };
 * ```
 */
export interface SponsorWithdrawalResult {
  /**
   * The outcome of the withdrawal request.
   */
  status: SponsorWithdrawalStatus;

  /**
   * The audit record associated with the request.
   */
  record: SponsorWithdrawalAuditRecord;

  /**
   * The transaction hash, present once the withdrawal has been executed.
   */
  transactionHash?: string;

  /**
   * An optional error message when {@link SponsorWithdrawalResult.status} is
   * `"rejected"`.
   */
  error?: string;
}

/**
 * Configuration enforcing a maximum number of operations on submitted
 * transactions.
 *
 * @remarks
 * Stellar limits a single transaction to 100 operations at the protocol
 * level. This configuration allows callers to enforce a stricter, policy-level
 * cap before a transaction is signed or submitted.
 *
 * When `maxOperations` is omitted, the protocol limit (`100`) is used as a
 * backwards-compatible default. A value of `0` is invalid and rejected.
 *
 * @example
 * ```ts
 * const config: MaxOperationsConfig = { maxOperations: 50 };
 * ```
 */
export interface MaxOperationsConfig {
  /**
   * Maximum number of operations permitted in a single transaction. Must be a
   * positive integer no greater than the Stellar protocol limit of `100`.
   * Defaults to `100` when omitted.
   */
  maxOperations?: number;
}

/**
 * Machine-readable codes describing why a fee-bump transaction failed
 * invariant validation.
 *
 * @remarks
 * - `"missing-inner-transaction"` — the fee-bump envelope has no inner
 *   transaction.
 * - `"missing-fee-source"` — the outer fee-bump transaction has no fee source
 *   account.
 * - `"missing-fee-bump-signature"` — the outer fee-bump transaction is not
 *   signed by the fee source account.
 * - `"inner-signature-missing"` — the inner transaction is not signed by its
 *   source account.
 * - `"fee-too-low"` — the outer max fee is lower than the inner transaction
 *   fee.
 * - `"inner-sequence-invalid"` — the inner transaction sequence number is not
 *   a valid positive integer.
 * - `"network-mismatch"` — the transaction was built for a different network
 *   passphrase than the one being validated against.
 * - `"invalid-envelope"` — the envelope could not be parsed or is malformed.
 */
export type FeeBumpInvariantCode =
  | "missing-inner-transaction"
  | "missing-fee-source"
  | "missing-fee-bump-signature"
  | "inner-signature-missing"
  | "fee-too-low"
  | "inner-sequence-invalid"
  | "network-mismatch"
  | "invalid-envelope";

/**
 * A single fee-bump invariant violation.
 *
 * @example
 * ```ts
 * const violation: FeeBumpInvariantViolation = {
 *   code: "fee-too-low",
 *   message: "Outer max fee (100) is lower than inner fee (200).",
 * };
 * ```
 */
export interface FeeBumpInvariantViolation {
  /**
   * The machine-readable violation code.
   */
  code: FeeBumpInvariantCode;

  /**
   * A human-readable description of the violation.
   */
  message: string;
}

/**
 * The result of validating fee-bump inner and outer transaction invariants.
 *
 * @example
 * ```ts
 * const result: FeeBumpValidationResult = {
 *   valid: false,
 *   violations: [{ code: "fee-too-low", message: "..." }],
 * };
 * ```
 */
export interface FeeBumpValidationResult {
  /**
   * Whether the fee-bump transaction satisfied every invariant.
   */
  valid: boolean;

  /**
   * The invariant violations found. Empty when {@link FeeBumpValidationResult.valid}
   * is `true`.
   */
  violations: FeeBumpInvariantViolation[];
}

/**
 * A cosign approval cryptographically bound to a specific transaction hash and
 * network passphrase.
 *
 * @remarks
 * Binding approvals to both the transaction hash and the network passphrase
 * prevents an approval collected for one transaction (or one network) from
 * being replayed against a different transaction or network.
 *
 * @example
 * ```ts
 * const approval: CosignApprovalBinding = {
 *   transactionHash: "abc123...",
 *   networkPassphrase: "Test SDF Network ; September 2015",
 *   approver: "GAPPROVER...1",
 * };
 * ```
 */
export interface CosignApprovalBinding {
  /**
   * The hex-encoded transaction hash the approval is bound to.
   */
  transactionHash: string;

  /**
   * The network passphrase the approval is bound to.
   */
  networkPassphrase: string;

  /**
   * The Stellar public key of the approver, when available.
   */
  approver?: string;
}