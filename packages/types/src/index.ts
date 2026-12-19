/**
 * @packageDocumentation
 *
 * Public type definitions for the Stellar SDK packages.
 *
 * This module re-exports all public types from the individual type modules
 * (`stellar`, `wallet`, `intent`, `policy`, `signer`, `soroban`, and `webhook`).
 * Every export is documented with a description and a usage example so that
 * the generated TypeDoc reference is complete.
 */

/**
 * Supported Stellar networks.
 *
 * @example
 * ```ts
 * const network: StellarNetwork = "testnet";
 * ```
 */
export type { StellarNetwork } from "./stellar.js";

/**
 * Configuration for a Stellar client connection.
 *
 * @example
 * ```ts
 * const config: StellarConfig = {
 *   network: "testnet",
 *   rpcUrl: "https://soroban-testnet.stellar.org",
 *   timeoutMs: 30_000,
 * };
 * ```
 */
export type { StellarConfig } from "./stellar.js";

/**
 * Configuration for a transaction signer.
 *
 * @example
 * ```ts
 * const signer: SignerConfig = {
 *   publicKey: "G...",
 *   secretKey: "S...",
 * };
 * ```
 */
export type { SignerConfig } from "./stellar.js";

/**
 * Result of a submitted Stellar transaction.
 *
 * @example
 * ```ts
 * const result: TransactionResult = {
 *   hash: "abc123...",
 *   status: "success",
 *   ledger: 12345,
 * };
 * ```
 */
export type { TransactionResult } from "./stellar.js";

/**
 * Observable state of a wallet instance.
 *
 * @example
 * ```ts
 * const state: WalletState = {
 *   status: "connected",
 *   publicKey: "G...",
 * };
 * ```
 */
export type { WalletState } from "./wallet.js";

/**
 * Configuration used to create a wallet.
 *
 * @example
 * ```ts
 * const config: WalletConfig = {
 *   network: "testnet",
 *   sponsor: "G...",
 * };
 * ```
 */
export type { WalletConfig } from "./wallet.js";

/**
 * A wallet instance exposing signing and transaction helpers.
 *
 * @example
 * ```ts
 * const wallet: WalletInstance = await createWallet(config);
 * await wallet.sign(transaction);
 * ```
 */
export type { WalletInstance } from "./wallet.js";

/**
 * Base intent describing a desired on-chain action.
 *
 * @example
 * ```ts
 * const intent: Intent = {
 *   type: "payment",
 *   amount: "10",
 *   asset: "XLM",
 * };
 * ```
 */
export type { Intent } from "./intent.js";

/**
 * Intent describing a payment transfer.
 *
 * @example
 * ```ts
 * const intent: PaymentIntent = {
 *   type: "payment",
 *   destination: "G...",
 *   amount: "10",
 *   asset: "XLM",
 * };
 * ```
 */
export type { PaymentIntent } from "./intent.js";

/**
 * Intent describing an asset swap.
 *
 * @example
 * ```ts
 * const intent: SwapIntent = {
 *   type: "swap",
 *   fromAsset: "XLM",
 *   toAsset: "USDC",
 *   amount: "10",
 * };
 * ```
 */
export type { SwapIntent } from "./intent.js";

/**
 * A policy composed of one or more rules applied to intents. Policies may
 * declare activation/expiry windows, inherit from a parent policy, and apply
 * explicit overrides.
 *
 * @example
 * ```ts
 * const policy: Policy = {
 *   id: "default",
 *   rules: [spendLimit, allowlist],
 *   activeFrom: Date.now(),
 *   expiresAt: Date.now() + 86_400_000,
 * };
 * ```
 */
export { PolicySchema, PolicyRuleSchema } from "./schemas/policy.js";
export type { PolicyFromSchema } from "./schemas/policy.js";
export type { Policy } from "./policy.js";

/**
 * A single rule within a policy.
 *
 * @example
 * ```ts
 * const rule: PolicyRule = {
 *   type: "spend-limit",
 *   limit: "100",
 * };
 * ```
 */
export type { PolicyRule } from "./policy.js";

/**
 * Rule limiting total spend over a period.
 *
 * @example
 * ```ts
 * const limit: SpendLimit = { amount: "100", period: "day" };
 * ```
 */
export type { SpendLimit } from "./policy.js";

/**
 * Rule limiting the number of operations within a time window.
 *
 * @example
 * ```ts
 * const rule: VelocityRule = { maxOperations: 5, windowMs: 60_000 };
 * ```
 */
export type { VelocityRule } from "./policy.js";

/**
 * Rule restricting destinations to an allowlist.
 *
 * @example
 * ```ts
 * const rule: AllowlistRule = { addresses: ["G..."] };
 * ```
 */
export type { AllowlistRule } from "./policy.js";

/**
 * Rule blocking destinations on a blocklist.
 *
 * @example
 * ```ts
 * const rule: BlocklistRule = { addresses: ["G..."] };
 * ```
 */
export type { BlocklistRule } from "./policy.js";

/**
 * Rule restricting which assets may be used, optionally narrowed by issuer.
 *
 * @example
 * ```ts
 * const rule: AssetAllowlistRule = {
 *   assets: ["XLM", "USDC"],
 *   issuers: ["G..."],
 * };
 * ```
 */
export type { AssetAllowlistRule } from "./policy.js";

/**
 * Requirement describing the destination memo that a payment intent must carry.
 *
 * @example
 * ```ts
 * const requirement: PolicyMemoRequirement = {
 *   required: true,
 *   maxLength: 28,
 * };
 * ```
 */
export type { PolicyMemoRequirement } from "./policy.js";

/**
 * Explicit per-policy overrides applied on top of inherited parent policies.
 *
 * @example
 * ```ts
 * const overrides: PolicyOverrides = {
 *   rules: [spendLimit],
 *   disabledRules: ["velocity"],
 * };
 * ```
 */
export type { PolicyOverrides } from "./policy.js";

/**
 * Rule governing session key usage.
 *
 * @example
 * ```ts
 * const rule: SessionKeyPolicyRule = { maxUses: 10, expiresAt: Date.now() + 60_000 };
 * ```
 */
export type { SessionKeyPolicyRule } from "./policy.js";

/**
 * Rule constraining when a transaction may be submitted.
 *
 * @example
 * ```ts
 * const rule: TimeBoundsRule = { minTime: 0, maxTime: 1_700_000_000 };
 * ```
 */
export type { TimeBoundsRule } from "./policy.js";

/**
 * Rule limiting the number of operations per transaction.
 *
 * @example
 * ```ts
 * const rule: MaxOperationsRule = { maxOperations: 10 };
 * ```
 */
export type { MaxOperationsRule } from "./policy.js";

/**
 * Rule limiting the transaction fee.
 *
 * @example
 * ```ts
 * const rule: FeeLimitRule = { maxFee: "1000" };
 * ```
 */
export type { FeeLimitRule } from "./policy.js";

/**
 * Rule restricting which contracts may be invoked.
 *
 * @example
 * ```ts
 * const rule: ContractAllowlistRule = { contracts: ["C..."] };
 * ```
 */
export type { ContractAllowlistRule } from "./policy.js";

/**
 * Storage interface for persisting policies.
 *
 * @example
 * ```ts
 * const store: PolicyStore = {
 *   get: async (id) => policies[id],
 *   set: async (id, policy) => { policies[id] = policy; },
 * };
 * ```
 */
export type { PolicyStore } from "./policy.js";

/**
 * Stable machine-readable reason codes returned when a policy evaluation
 * rejects an intent. Consumers can branch on these values without parsing
 * human-readable messages.
 *
 * @example
 * ```ts
 * const code: PolicyReasonCode = "POLICY_SPEND_LIMIT_EXCEEDED";
 * ```
 */
export type { PolicyReasonCode } from "./policy.js";

/**
 * Structured result of evaluating a policy against an intent, including the
 * stable reason code and the rule that produced it.
 *
 * @example
 * ```ts
 * const result: PolicyEvaluationResult = {
 *   allowed: false,
 *   reasonCode: "POLICY_SPEND_LIMIT_EXCEEDED",
 *   ruleType: "spend-limit",
 * };
 * ```
 */
export type { PolicyEvaluationResult } from "./policy.js";

/**
 * Versioned, schema-validated representation of a policy suitable for export
 * and import across environments.
 *
 * @example
 * ```ts
 * const payload: PolicyExportPayload = {
 *   schemaVersion: 1,
 *   exportedAt: Date.now(),
 *   policy,
 * };
 * ```
 */
export type { PolicyExportPayload } from "./policy.js";

/**
 * Result of importing a policy from an exported payload.
 *
 * @example
 * ```ts
 * const result: PolicyImportResult = {
 *   policy,
 *   schemaVersion: 1,
 * };
 * ```
 */
export type { PolicyImportResult } from "./policy.js";

/**
 * Metadata describing a previously approved policy version that can be
 * restored via rollback.
 *
 * @example
 * ```ts
 * const version: PolicyVersionMetadata = {
 *   version: 2,
 *   policyId: "default",
 *   approvedAt: Date.now(),
 *   approvedBy: "G...",
 * };
 * ```
 */
export type { PolicyVersionMetadata } from "./policy.js";

/**
 * Result of rolling a policy back to a previously approved version.
 *
 * @example
 * ```ts
 * const result: PolicyRollbackResult = {
 *   policy,
 *   restoredVersion: 1,
 *   previousVersion: 2,
 * };
 * ```
 */
export type { PolicyRollbackResult } from "./policy.js";

/**
 * Structured decision produced for a single rule during a policy dry-run.
 *
 * @example
 * ```ts
 * const decision: PolicyRuleDecision = {
 *   ruleType: "spend-limit",
 *   allowed: false,
 *   reasonCode: "POLICY_SPEND_LIMIT_EXCEEDED",
 *   message: "Spend limit exceeded",
 * };
 * ```
 */
export type { PolicyRuleDecision } from "./policy.js";

/**
 * Result of a policy dry-run evaluation, containing the overall outcome and
 * the structured decision for every evaluated rule.
 *
 * @example
 * ```ts
 * const result: PolicyDryRunResult = {
 *   allowed: false,
 *   reasonCode: "POLICY_SPEND_LIMIT_EXCEEDED",
 *   decisions: [decision],
 * };
 * ```
 */
export type { PolicyDryRunResult } from "./policy.js";

/**
 * Options controlling a policy dry-run evaluation.
 *
 * @example
 * ```ts
 * const options: PolicyDryRunOptions = {
 *   policyId: "default",
 *   includePassingRules: true,
 * };
 * ```
 */
export type { PolicyDryRunOptions } from "./policy.js";

/**
 * Immutable snapshot of a policy at a specific version, used for evaluation
 * and auditing.
 *
 * @example
 * ```ts
 * const snapshot: PolicyEvaluationSnapshot = {
 *   policyId: "default",
 *   version: 1,
 *   policy,
 *   createdAt: Date.now(),
 * };
 * ```
 */
export type { PolicyEvaluationSnapshot } from "./policy.js";

/**
 * Result of creating a new immutable policy version.
 *
 * @example
 * ```ts
 * const result: PolicyVersionResult = {
 *   snapshot,
 *   previousVersion: 1,
 * };
 * ```
 */
export type { PolicyVersionResult } from "./policy.js";

/**
 * Summary of the impact of a proposed policy change compared to the current
 * policy version.
 *
 * @example
 * ```ts
 * const summary: PolicyImpactSummary = {
 *   policyId: "default",
 *   addedRules: ["velocity"],
 *   removedRules: [],
 *   changedRules: ["spend-limit"],
 * };
 * ```
 */
export type { PolicyImpactSummary } from "./policy.js";

/**
 * Result of previewing a proposed policy change, including the impact summary
 * and dry-run decisions for sample intents.
 *
 * @example
 * ```ts
 * const preview: PolicyChangePreview = {
 *   impact: summary,
 *   dryRun: dryRunResult,
 * };
 * ```
 */
export type { PolicyChangePreview } from "./policy.js";

/**
 * A signer capable of signing transactions or payloads.
 *
 * @example
 * ```ts
 * const signer: Signer = {
 *   publicKey: "G...",
 *   sign: async (data) => signature,
 * };
 * ```
 */
export type { Signer } from "./signer.js";

/**
 * Supported Soroban smart contract value types.
 *
 * @example
 * ```ts
 * const type: ScValType = "u32";
 * ```
 */
export type { ScValType } from "./soroban.js";

/**
 * Input value convertible to a Soroban `ScVal`.
 *
 * @example
 * ```ts
 * const input: ScValInput = { type: "u32", value: 42 };
 * ```
 */
export type { ScValInput } from "./soroban.js";

/**
 * A single argument passed to a contract invocation.
 *
 * @example
 * ```ts
 * const arg: ContractArg = { name: "amount", value: { type: "i128", value: "100" } };
 * ```
 */
export type { ContractArg } from "./soroban.js";

/**
 * Description of a Soroban contract invocation.
 *
 * @example
 * ```ts
 * const invocation: ContractInvocation = {
 *   contractId: "C...",
 *   method: "transfer",
 *   args: [],
 * };
 * ```
 */
export type { ContractInvocation } from "./soroban.js";

/**
 * Result of simulating a contract invocation.
 *
 * @example
 * ```ts
 * const result: ContractSimulationResult = {
 *   success: true,
 *   returnValue: { type: "bool", value: true },
 * };
 * ```
 */
export type { ContractSimulationResult } from "./soroban.js";

/**
 * Types of webhook events emitted by the SDK.
 *
 * @example
 * ```ts
 * const type: WebhookEventType = "transaction.cosigned";
 * ```
 */
export type { WebhookEventType } from "./webhook.js";

/**
 * Configuration for a webhook endpoint.
 *
 * @example
 * ```ts
 * const config: WebhookConfig = {
 *   url: "https://example.com/hooks",
 *   secret: "whsec_...",
 *   events: ["transaction.cosigned"],
 * };
 * ```
 */
export type { WebhookConfig } from "./webhook.js";

/**
 * Payload delivered to a webhook endpoint.
 *
 * @example
 * ```ts
 * const payload: WebhookPayload = {
 *   id: "evt_123",
 *   type: "transaction.cosigned",
 *   data: { transactionHash: "abc..." },
 * };
 * ```
 */
export type { WebhookPayload } from "./webhook.js";

/**
 * Result of a webhook delivery attempt.
 *
 * @example
 * ```ts
 * const result: WebhookDeliveryResult = {
 *   success: true,
 *   statusCode: 200,
 * };
 * ```
 */
export type { WebhookDeliveryResult } from "./webhook.js";

/**
 * A single entry in the webhook delivery log.
 *
 * @example
 * ```ts
 * const entry: WebhookDeliveryLogEntry = {
 *   eventId: "evt_123",
 *   attempt: 1,
 *   deliveredAt: Date.now(),
 * };
 * ```
 */
export type { WebhookDeliveryLogEntry } from "./webhook.js";

/**
 * Mapping of webhook event types to their data shapes.
 *
 * @example
 * ```ts
 * const data: WebhookEventDataMap["transaction.cosigned"] = {
 *   transactionHash: "abc...",
 * };
 * ```
 */
export type { WebhookEventDataMap } from "./webhook.js";

/**
 * Data for a `wallet.created` webhook event.
 *
 * @example
 * ```ts
 * const data: WalletCreatedEventData = { publicKey: "G..." };
 * ```
 */
export type { WalletCreatedEventData } from "./webhook.js";

/**
 * Data for a `transaction.cosigned` webhook event.
 *
 * @example
 * ```ts
 * const data: TransactionCosignedEventData = { transactionHash: "abc..." };
 * ```
 */
export type { TransactionCosignedEventData } from "./webhook.js";

/**
 * Data for a `transaction.sponsored` webhook event.
 *
 * @example
 * ```ts
 * const data: TransactionSponsoredEventData = {
 *   transactionHash: "abc...",
 *   sponsor: "G...",
 * };
 * ```
 */
export type { TransactionSponsoredEventData } from "./webhook.js";

/**
 * Data for a `transaction.feeBumpSubmitted` webhook event.
 *
 * @example
 * ```ts
 * const data: TransactionFeeBumpSubmittedEventData = {
 *   transactionHash: "abc...",
 *   feeBumpHash: "def...",
 * };
 * ```
 */
export type { TransactionFeeBumpSubmittedEventData } from "./webhook.js";

/**
 * Data for a `policy.violated` webhook event.
 *
 * @example
 * ```ts
 * const data: PolicyViolatedEventData = {
 *   policyId: "default",
 *   ruleType: "spend-limit",
 * };
 * ```
 */
export type { PolicyViolatedEventData } from "./webhook.js";

/**
 * Data for a `balance.low` webhook event.
 *
 * @example
 * ```ts
 * const data: BalanceLowEventData = {
 *   asset: "XLM",
 *   balance: "1",
 *   threshold: "5",
 * };
 * ```
 */
export type { BalanceLowEventData } from "./webhook.js";

/**
 * Health status of a Horizon endpoint.
 *
 * @example
 * ```ts
 * const status: HorizonEndpointHealth = "healthy";
 * ```
 */
export type { HorizonEndpointHealth } from "./horizon.js";

/**
 * Configuration for a single Horizon endpoint.
 *
 * @example
 * ```ts
 * const endpoint: HorizonEndpointConfig = {
 *   url: "https://horizon-testnet.stellar.org",
 *   weight: 1,
 * };
 * ```
 */
export type { HorizonEndpointConfig } from "./horizon.js";

/**
 * Configuration for Horizon endpoint failover.
 *
 * @example
 * ```ts
 * const config: HorizonFailoverConfig = {
 *   endpoints: [{ url: "https://horizon-testnet.stellar.org" }],
 *   failureThreshold: 3,
 *   cooldownMs: 30_000,
 * };
 * ```
 */
export type { HorizonFailoverConfig } from "./horizon.js";

/**
 * Snapshot of a Horizon endpoint's health state.
 *
 * @example
 * ```ts
 * const state: HorizonEndpointState = {
 *   url: "https://horizon-testnet.stellar.org",
 *   health: "healthy",
 *   consecutiveFailures: 0,
 * };
 * ```
 */
export type { HorizonEndpointState } from "./horizon.js";

/**
 * Configuration for the Stellar RPC client.
 *
 * @example
 * ```ts
 * const config: StellarRpcConfig = {
 *   url: "https://soroban-testnet.stellar.org",
 *   timeoutMs: 30_000,
 * };
 * ```
 */
export type { StellarRpcConfig } from "./rpc.js";

/**
 * Result of a Stellar RPC health check.
 *
 * @example
 * ```ts
 * const health: StellarRpcHealth = { status: "healthy" };
 * ```
 */
export type { StellarRpcHealth } from "./rpc.js";

/**
 * Lifecycle state of a submitted transaction.
 *
 * @example
 * ```ts
 * const status: TransactionTrackingStatus = "pending";
 * ```
 */
export type { TransactionTrackingStatus } from "./tracking.js";

/**
 * Configuration for tracking a submitted transaction.
 *
 * @example
 * ```ts
 * const config: TransactionTrackingConfig = {
 *   hash: "abc123...",
 *   pollIntervalMs: 1_000,
 *   timeoutMs: 60_000,
 * };
 * ```
 */
export type { TransactionTrackingConfig } from "./tracking.js";

/**
 * Snapshot of a tracked transaction's state.
 *
 * @example
 * ```ts
 * const state: TransactionTrackingState = {
 *   hash: "abc123...",
 *   status: "pending",
 *   attempts: 1,
 * };
 * ```
 */
export type { TransactionTrackingState } from "./tracking.js";

/**
 * Event emitted as a tracked transaction changes state.
 *
 * @example
 * ```ts
 * const event: TransactionTrackingEvent = {
 *   hash: "abc123...",
 *   status: "success",
 *   timestamp: Date.now(),
 * };
 * ```
 */
export type { TransactionTrackingEvent } from "./tracking.js";

/**
 * Configuration for a sponsor account bound to a network and workload.
 *
 * @example
 * ```ts
 * const account: SponsorAccountConfig = {
 *   id: "sponsor-testnet-payments",
 *   publicKey: "G...",
 *   network: "testnet",
 *   workload: "payments",
 * };
 * ```
 */
export type { SponsorAccountConfig } from "./sponsor.js";

/**
 * Configuration for resolving sponsor accounts by network and workload.
 *
 * @example
 * ```ts
 * const config: SponsorAccountRegistryConfig = {
 *   accounts: [sponsorAccount],
 *   defaultAccountId: "sponsor-testnet-payments",
 * };
 * ```
 */
export type { SponsorAccountRegistryConfig } from "./sponsor.js";

/**
 * Result of reconciling a sponsor balance against internal sponsorship records.
 *
 * @example
 * ```ts
 * const result: SponsorReconciliationResult = {
 *   sponsorId: "sponsor-testnet-payments",
 *   onChainBalance: "1000",
 *   recordedBalance: "1000",
 *   difference: "0",
 *   status: "matched",
 * };
 * ```
 */
export type { SponsorReconciliationResult } from "./sponsor.js";

/**
 * Configuration for sponsor balance reconciliation.
 *
 * @example
 * ```ts
 * const config: SponsorReconciliationConfig = {
 *   tolerance: "0",
 *   failOnMismatch: true,
 * };
 * ```
 */
export type { SponsorReconciliationConfig } from "./sponsor.js";

/**
 * Record of a sponsor top-up operation, used for idempotency.
 *
 * @example
 * ```ts
 * const record: SponsorTopUpRecord = {
 *   idempotencyKey: "topup-123",
 *   sponsorId: "sponsor-testnet-payments",
 *   amount: "100",
 *   transactionHash: "abc123...",
 *   createdAt: Date.now(),
 * };
 * ```
 */
export type { SponsorTopUpRecord } from "./sponsor.js";

/**
 * Result of a sponsor top-up request.
 *
 * @example
 * ```ts
 * const result: SponsorTopUpResult = {
 *   status: "completed",
 *   record: topUpRecord,
 * };
 * ```
 */
export type { SponsorTopUpResult } from "./sponsor.js";

/**
 * Configuration for sponsor top-up idempotency and duplicate detection.
 *
 * @example
 * ```ts
 * const config: SponsorTopUpConfig = {
 *   idempotencyWindowMs: 86_400_000,
 *   rejectDuplicateTransfers: true,
 * };
 * ```
 */
export type { SponsorTopUpConfig } from "./sponsor.js";

/**
 * Configuration for sponsor withdrawal approval thresholds.
 *
 * @example
 * ```ts
 * const config: SponsorWithdrawalThresholds = {
 *   requireApprovalAbove: "1000",
 *   requiredApprovals: 2,
 * };
 * ```
 */
export type { SponsorWithdrawalThresholds } from "./sponsor.js";

/**
 * Audit record for a sponsor withdrawal request.
 *
 * @example
 * ```ts
 * const record: SponsorWithdrawalAuditRecord = {
 *   id: "wd_123",
 *   sponsorId: "sponsor-testnet-payments",
 *   amount: "500",
 *   approvals: ["G..."],
 *   status: "pending",
 *   createdAt: Date.now(),
 * };
 * ```
 */
export type { SponsorWithdrawalAuditRecord } from "./sponsor.js";

/**
 * Result of a sponsor withdrawal request.
 *
 * @example
 * ```ts
 * const result: SponsorWithdrawalResult = {
 *   status: "approved",
 *   record: withdrawalRecord,
 * };
 * ```
 */
export type { SponsorWithdrawalResult } from "./sponsor.js";

/**
 * Configuration for enforcing the maximum number of operations allowed in a
 * submitted transaction.
 *
 * @example
 * ```ts
 * const config: MaxOperationsConfig = { maxOperations: 100 };
 * ```
 */
export type { MaxOperationsConfig } from "./security.js";

/**
 * Stable machine-readable reason codes returned when fee-bump inner and outer
 * transaction invariants are violated.
 *
 * @example
 * ```ts
 * const code: FeeBumpInvariantCode = "FEE_BUMP_INNER_NOT_FEE_BUMPABLE";
 * ```
 */
export type { FeeBumpInvariantCode } from "./security.js";

/**
 * Result of validating fee-bump inner and outer transaction invariants.
 *
 * @example
 * ```ts
 * const result: FeeBumpValidationResult = {
 *   valid: false,
 *   code: "FEE_BUMP_INNER_NOT_FEE_BUMPABLE",
 *   message: "Inner transaction cannot be fee-bumped",
 * };
 * ```
 */
export type { FeeBumpValidationResult } from "./security.js";

/**
 * Binding of a cosign approval to a specific transaction hash and network so
 * approvals cannot be replayed across transactions or networks.
 *
 * @example
 * ```ts
 * const binding: CosignApprovalBinding = {
 *   transactionHash: "abc123...",
 *   network: "testnet",
 * };
 * ```
 */
export type { CosignApprovalBinding } from "./security.js";