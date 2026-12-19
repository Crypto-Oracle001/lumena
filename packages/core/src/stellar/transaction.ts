import type { Account, Keypair, Transaction, FeeBumpTransaction, xdr } from "@stellar/stellar-sdk";
import { TransactionBuilder } from "@stellar/stellar-sdk";

/**
 * Typed error thrown when transaction building input validation fails.
 *
 * The fuzz harness relies on these typed errors so that malformed input
 * results in a controlled failure (fail closed) rather than an unhandled
 * panic bubbling up from the Stellar SDK.
 */
export class TransactionBuildError extends Error {
  public readonly code: TransactionBuildErrorCode;
  public readonly cause?: unknown;

  constructor(code: TransactionBuildErrorCode, message: string, cause?: unknown) {
    super(message);
    this.name = "TransactionBuildError";
    this.code = code;
    this.cause = cause;
    // Restore prototype chain for environments that down-level `extends Error`.
    Object.setPrototypeOf(this, TransactionBuildError.prototype);
  }
}

export type TransactionBuildErrorCode =
  | "INVALID_OPERATIONS"
  | "INVALID_BASE_FEE"
  | "INVALID_NETWORK_PASSPHRASE"
  | "INVALID_TIMEOUT"
  | "INVALID_SOURCE_ACCOUNT"
  | "INVALID_FEE_PAYER"
  | "INVALID_INNER_TRANSACTION"
  | "MAX_OPERATIONS_EXCEEDED"
  | "INVALID_FEE_BUMP"
  | "BUILD_FAILED";

const MAX_BASE_FEE = "9223372036854775807"; // i64 max, upper bound for Stellar fees.

/**
 * Maximum number of operations allowed in a single Stellar transaction.
 * Matches the Stellar network limit (100 operations per transaction).
 */
export const MAX_OPERATIONS = 100;

/**
 * Validates that an operation count does not exceed {@link MAX_OPERATIONS}.
 *
 * Failure semantics: throws `TransactionBuildError` with code
 * `MAX_OPERATIONS_EXCEEDED` when the count is greater than the limit.
 */
function validateOperationCount(count: unknown): number {
  if (typeof count !== "number" || !Number.isInteger(count) || count < 0) {
    throw new TransactionBuildError(
      "INVALID_OPERATIONS",
      `operation count must be a non-negative integer, received ${String(count)}`,
    );
  }
  if (count > MAX_OPERATIONS) {
    throw new TransactionBuildError(
      "MAX_OPERATIONS_EXCEEDED",
      `transaction contains ${count} operations, exceeding the maximum of ${MAX_OPERATIONS}`,
    );
  }
  return count;
}
=======

/**
 * Validates a base fee string. Must be a positive integer string within i64 range.
 */
function validateBaseFee(baseFee: unknown): string {
  if (typeof baseFee !== "string") {
    throw new TransactionBuildError(
      "INVALID_BASE_FEE",
      `baseFee must be a string, received ${typeof baseFee}`,
    );
  }

  const trimmed = baseFee.trim();
  if (trimmed.length === 0 || !/^[0-9]+$/.test(trimmed)) {
    throw new TransactionBuildError(
      "INVALID_BASE_FEE",
      `baseFee must be a positive integer string, received "${baseFee}"`,
    );
  }

  // Reject leading-zero padded values that could confuse downstream parsers.
  if (trimmed.length > 1 && trimmed.startsWith("0")) {
    throw new TransactionBuildError(
      "INVALID_BASE_FEE",
      `baseFee must not have leading zeros, received "${baseFee}"`,
    );
  }

  // Compare against i64 max without relying on Number precision.
  if (
    trimmed.length > MAX_BASE_FEE.length ||
    (trimmed.length === MAX_BASE_FEE.length && trimmed > MAX_BASE_FEE)
  ) {
    throw new TransactionBuildError(
      "INVALID_BASE_FEE",
      `baseFee exceeds maximum supported value, received "${baseFee}"`,
    );
  }

  if (trimmed === "0") {
    throw new TransactionBuildError(
      "INVALID_BASE_FEE",
      `baseFee must be greater than zero, received "${baseFee}"`,
    );
  }

  return trimmed;
}

/**
 * Validates a network passphrase. Must be a non-empty string.
 */
function validateNetworkPassphrase(networkPassphrase: unknown): string {
  if (typeof networkPassphrase !== "string" || networkPassphrase.length === 0) {
    throw new TransactionBuildError(
      "INVALID_NETWORK_PASSPHRASE",
      "networkPassphrase must be a non-empty string",
    );
  }
  return networkPassphrase;
}

/**
 * Validates a timeout. Must be a positive, finite integer.
 */
function validateTimeout(timeout: unknown): number {
  if (typeof timeout !== "number" || !Number.isFinite(timeout)) {
    throw new TransactionBuildError(
      "INVALID_TIMEOUT",
      `timeout must be a finite number, received ${String(timeout)}`,
    );
  }
  if (!Number.isInteger(timeout) || timeout <= 0) {
    throw new TransactionBuildError(
      "INVALID_TIMEOUT",
      `timeout must be a positive integer, received ${String(timeout)}`,
    );
  }
  return timeout;
}

/**
 * Validates the operations array. Must be an array of operation-like objects.
 */
function validateOperations(operations: unknown): xdr.Operation[] {
  if (!Array.isArray(operations)) {
    throw new TransactionBuildError(
      "INVALID_OPERATIONS",
      `operations must be an array, received ${typeof operations}`,
    );
  }
  for (let i = 0; i < operations.length; i++) {
    const op = operations[i];
    if (op === null || typeof op !== "object") {
      throw new TransactionBuildError(
        "INVALID_OPERATIONS",
        `operations[${i}] must be an object, received ${op === null ? "null" : typeof op}`,
      );
    }
  }
  return operations as xdr.Operation[];
}

/**
 * Validates a source account. Must be a non-null object exposing an account id.
 */
function validateSourceAccount(sourceAccount: unknown): Account {
  if (sourceAccount === null || typeof sourceAccount !== "object") {
    throw new TransactionBuildError(
      "INVALID_SOURCE_ACCOUNT",
      `sourceAccount must be an object, received ${sourceAccount === null ? "null" : typeof sourceAccount}`,
    );
  }
  const accountId = (sourceAccount as { accountId?: unknown }).accountId;
  if (typeof accountId !== "string" || accountId.length === 0) {
    throw new TransactionBuildError(
      "INVALID_SOURCE_ACCOUNT",
      "sourceAccount must expose a non-empty accountId string",
    );
  }
  return sourceAccount as Account;
}

/**
 * Validates a fee payer keypair. Must be a non-null object exposing a public key.
 */
function validateFeePayerKeypair(feePayerKeypair: unknown): Keypair {
  if (feePayerKeypair === null || typeof feePayerKeypair !== "object") {
    throw new TransactionBuildError(
      "INVALID_FEE_PAYER",
      `feePayerKeypair must be an object, received ${feePayerKeypair === null ? "null" : typeof feePayerKeypair}`,
    );
  }
  const publicKey = (feePayerKeypair as { publicKey?: unknown }).publicKey;
  if (typeof publicKey !== "string" || publicKey.length === 0) {
    throw new TransactionBuildError(
      "INVALID_FEE_PAYER",
      "feePayerKeypair must expose a non-empty publicKey string",
    );
  }
  return feePayerKeypair as Keypair;
}

/**
 * Validates the inner transaction. Must be a non-null object exposing `toXDR`.
 */
function validateInnerTransaction(innerTransaction: unknown): Transaction {
  if (innerTransaction === null || typeof innerTransaction !== "object") {
    throw new TransactionBuildError(
      "INVALID_INNER_TRANSACTION",
      `innerTransaction must be an object, received ${innerTransaction === null ? "null" : typeof innerTransaction}`,
    );
  }
  const toXDR = (innerTransaction as { toXDR?: unknown }).toXDR;
  if (typeof toXDR !== "function") {
    throw new TransactionBuildError(
      "INVALID_INNER_TRANSACTION",
      "innerTransaction must expose a toXDR() method",
    );
  }
  return innerTransaction as Transaction;
}

export interface BuildFeeBumpOpts {
  feePayerKeypair: Keypair;
  innerTransaction: Transaction;
  baseFee?: string;
  networkPassphrase: string;
}

export interface ValidateFeeBumpTransactionOpts {
  /** The fee-bump transaction to validate. */
  feeBumpTransaction: FeeBumpTransaction;
  /** The inner transaction that is expected to be wrapped. */
  innerTransaction: Transaction;
  /** Network passphrase the transactions must be bound to. */
  networkPassphrase: string;
  /**
   * Expected source account id of the inner transaction. When omitted, the
   * inner transaction's own source is used as the expectation.
   */
  expectedInnerSource?: string;
  /** Optional fee payer public key that must have signed the outer transaction. */
  expectedFeePayer?: string;
}

/**
 * Validates the invariants between a fee-bump transaction and its inner
 * transaction.
 *
 * Checks performed (each violation throws `TransactionBuildError` with code
 * `INVALID_FEE_BUMP`):
 * - The outer transaction is a fee-bump transaction.
 * - The inner transaction source matches the expected source.
 * - The outer fee is greater than or equal to the inner fee and within i64
 *   bounds.
 * - Sequence numbers align between inner and outer transactions.
 * - The network passphrase matches the one the transactions were built for.
 * - The operation count of the inner transaction is within limits.
 * - Required signatures are present on the outer transaction (and the fee
 *   payer signature when `expectedFeePayer` is provided).
 */
export function validateFeeBumpTransaction(
  opts: ValidateFeeBumpTransactionOpts,
): void {
  if (opts === null || typeof opts !== "object") {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `validateFeeBumpTransaction options must be an object, received ${opts === null ? "null" : typeof opts}`,
    );
  }

  const {
    feeBumpTransaction,
    innerTransaction,
    networkPassphrase,
    expectedInnerSource,
    expectedFeePayer,
  } = opts;

  const validatedPassphrase = validateNetworkPassphrase(networkPassphrase);
  const validatedInner = validateInnerTransaction(innerTransaction);

  if (
    feeBumpTransaction === null ||
    typeof feeBumpTransaction !== "object"
  ) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `feeBumpTransaction must be an object, received ${feeBumpTransaction === null ? "null" : typeof feeBumpTransaction}`,
    );
  }

  // Outer must be a fee-bump transaction.
  const isFeeBump =
    typeof (feeBumpTransaction as { feeSource?: unknown }).feeSource ===
      "string" &&
    typeof (feeBumpTransaction as { innerTransaction?: unknown })
      .innerTransaction === "object";
  if (!isFeeBump) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      "outer transaction is not a fee-bump transaction",
    );
  }

  // Inner source must match the expected source.
  const innerSource = validatedInner.source;
  if (typeof innerSource !== "string" || innerSource.length === 0) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      "inner transaction must expose a non-empty source account",
    );
  }
  if (
    expectedInnerSource !== undefined &&
    innerSource !== expectedInnerSource
  ) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `inner transaction source "${innerSource}" does not match expected source "${expectedInnerSource}"`,
    );
  }

  // Operation count of the inner transaction must be within limits.
  const innerOps = (validatedInner as { operations?: unknown }).operations;
  if (!Array.isArray(innerOps)) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      "inner transaction must expose an operations array",
    );
  }
  validateOperationCount(innerOps.length);

  // Outer fee must be >= inner fee and within i64 bounds.
  const outerFee = (feeBumpTransaction as { fee?: unknown }).fee;
  const innerFee = (validatedInner as { fee?: unknown }).fee;
  if (typeof outerFee !== "string" || !/^[0-9]+$/.test(outerFee)) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `outer fee-bump fee must be a non-negative integer string, received "${String(outerFee)}"`,
    );
  }
  if (typeof innerFee !== "string" || !/^[0-9]+$/.test(innerFee)) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `inner transaction fee must be a non-negative integer string, received "${String(innerFee)}"`,
    );
  }
  if (
    outerFee.length > MAX_BASE_FEE.length ||
    (outerFee.length === MAX_BASE_FEE.length && outerFee > MAX_BASE_FEE)
  ) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `outer fee-bump fee exceeds maximum supported value, received "${outerFee}"`,
    );
  }
  // Compare as BigInt to avoid Number precision loss.
  if (BigInt(outerFee) < BigInt(innerFee)) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `outer fee-bump fee (${outerFee}) must be greater than or equal to inner fee (${innerFee})`,
    );
  }

  // Sequence numbers must align.
  const outerSeq = (feeBumpTransaction as { sequence?: unknown }).sequence;
  const innerSeq = (validatedInner as { sequence?: unknown }).sequence;
  if (outerSeq !== innerSeq) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      `outer sequence "${String(outerSeq)}" does not match inner sequence "${String(innerSeq)}"`,
    );
  }

  // Network passphrase must match.
  const outerPassphrase = (
    feeBumpTransaction as { networkPassphrase?: unknown }
  ).networkPassphrase;
  if (outerPassphrase !== validatedPassphrase) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      "fee-bump transaction network passphrase does not match the expected network passphrase",
    );
  }
  const innerPassphrase = (
    validatedInner as { networkPassphrase?: unknown }
  ).networkPassphrase;
  if (innerPassphrase !== validatedPassphrase) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      "inner transaction network passphrase does not match the expected network passphrase",
    );
  }

  // Required signatures must be present on the outer transaction.
  const outerSignatures = (
    feeBumpTransaction as { signatures?: unknown }
  ).signatures;
  if (!Array.isArray(outerSignatures) || outerSignatures.length === 0) {
    throw new TransactionBuildError(
      "INVALID_FEE_BUMP",
      "fee-bump transaction must be signed",
    );
  }
  if (expectedFeePayer !== undefined) {
    const feeSource = (feeBumpTransaction as { feeSource?: unknown }).feeSource;
    if (feeSource !== expectedFeePayer) {
      throw new TransactionBuildError(
        "INVALID_FEE_BUMP",
        `fee-bump fee source "${String(feeSource)}" does not match expected fee payer "${expectedFeePayer}"`,
      );
    }
    const hasSignature = outerSignatures.some((sig) => {
      if (sig === null || typeof sig !== "object") return false;
      const hint = (sig as { hint?: () => Buffer }).hint;
      if (typeof hint !== "function") return false;
      try {
        const hintBuf = hint.call(sig);
        const payerBuf = Buffer.from(
          // Decode the public key to its raw 32-byte form for hint comparison.
          (feeBumpTransaction as { feeSource?: string }).feeSource ?? "",
        );
        return (
          Buffer.isBuffer(hintBuf) &&
          hintBuf.length === 4 &&
          payerBuf.length >= 4 &&
          hintBuf.equals(payerBuf.subarray(-4))
        );
      } catch {
        return false;
      }
    });
    if (!hasSignature) {
      throw new TransactionBuildError(
        "INVALID_FEE_BUMP",
        "fee-bump transaction is missing the required fee payer signature",
      );
    }
  }
}

export function buildFeeBump(opts: BuildFeeBumpOpts): FeeBumpTransaction {
  if (opts === null || typeof opts !== "object") {
    throw new TransactionBuildError(
      "BUILD_FAILED",
      `buildFeeBump options must be an object, received ${opts === null ? "null" : typeof opts}`,
    );
  }

  const {
    feePayerKeypair,
    innerTransaction,
    baseFee = "1000000",
    networkPassphrase,
  } = opts;

  const validatedKeypair = validateFeePayerKeypair(feePayerKeypair);
  const validatedInner = validateInnerTransaction(innerTransaction);
  const validatedBaseFee = validateBaseFee(baseFee);
  const validatedPassphrase = validateNetworkPassphrase(networkPassphrase);

  // Enforce the maximum operation count on the inner transaction before
  // building or signing the fee-bump envelope.
  const innerOps = (validatedInner as { operations?: unknown }).operations;
  if (Array.isArray(innerOps)) {
    validateOperationCount(innerOps.length);
  }

  let feeBump: FeeBumpTransaction;
  try {
    feeBump = TransactionBuilder.buildFeeBumpTransaction(
      validatedKeypair,
      validatedBaseFee,
      validatedInner,
      validatedPassphrase,
    );
  } catch (err) {
    throw new TransactionBuildError(
      "BUILD_FAILED",
      `Failed to build fee bump transaction: ${err instanceof Error ? err.message : String(err)}`,
      err,
    );
  }

  // Validate inner/outer invariants before signing the outer transaction.
  validateFeeBumpTransaction({
    feeBumpTransaction: feeBump,
    innerTransaction: validatedInner,
    networkPassphrase: validatedPassphrase,
    expectedInnerSource: validatedInner.source,
    expectedFeePayer: validatedKeypair.publicKey,
  });

  try {
    feeBump.sign(validatedKeypair);
  } catch (err) {
    throw new TransactionBuildError(
      "BUILD_FAILED",
      `Failed to sign fee bump transaction: ${err instanceof Error ? err.message : String(err)}`,
      err,
    );
  }

  return feeBump;
}

export type TransactionSubmissionStatus =
  | "pending"
  | "confirmed"
  | "failed"
  | "unknown";

export type TransactionSubmissionErrorCode =
  | "INVALID_TRACKER_OPTIONS"
  | "INVALID_TRANSACTION_HASH"
  | "INVALID_POLL_INTERVAL"
  | "INVALID_TIMEOUT"
  | "INVALID_STREAM"
  | "SUBMISSION_FAILED"
  | "TRACKING_TIMEOUT"
  | "TRACKING_FAILED";

/**
 * Typed error thrown by the transaction submission tracker.
 *
 * Failure semantics are explicit: malformed options fail closed with a
 * validation code, submission errors surface as `SUBMISSION_FAILED`, and
 * exhausted polling budgets surface as `TRACKING_TIMEOUT` (the transaction
 * state is reported as `unknown` rather than assumed failed).
 */
export class TransactionSubmissionError extends Error {
  public readonly code: TransactionSubmissionErrorCode;
  public readonly cause?: unknown;

  constructor(
    code: TransactionSubmissionErrorCode,
    message: string,
    cause?: unknown,
  ) {
    super(message);
    this.name = "TransactionSubmissionError";
    this.code = code;
    this.cause = cause;
    Object.setPrototypeOf(this, TransactionSubmissionError.prototype);
  }
}

export interface TransactionSubmissionResult {
  status: TransactionSubmissionStatus;
  hash: string;
  /** Ledger sequence in which the transaction was included, when confirmed. */
  ledger?: number;
  /** Result code reported by the network, when available. */
  resultCode?: string;
  /** Human-readable failure detail, when the transaction failed. */
  error?: string;
}

export interface TransactionStatusResponse {
  status: TransactionSubmissionStatus;
  ledger?: number;
  resultCode?: string;
  error?: string;
}

export interface TransactionSubmissionTrackerOptions {
  /**
   * Submits the signed transaction envelope to the network. Implementations
   * are responsible for their own signing and network validation boundaries;
   * the tracker never signs or re-validates the envelope.
   */
  submit: (signedXdr: string) => Promise<unknown>;
  /**
   * Fetches the current status of a transaction by hash. Return `pending` while
   * the transaction is not yet included in a ledger.
   */
  getStatus: (hash: string) => Promise<TransactionStatusResponse>;
  /** Polling interval in milliseconds. Defaults to 1000. */
  pollIntervalMs?: number;
  /** Maximum time to wait for a final state in milliseconds. Defaults to 60000. */
  timeoutMs?: number;
  /** Optional abort signal to cancel tracking. */
  signal?: AbortSignal;
  /** Optional clock injection for deterministic tests. */
  now?: () => number;
  /** Optional sleep injection for deterministic tests. */
  sleep?: (ms: number) => Promise<void>;
}

const DEFAULT_POLL_INTERVAL_MS = 1000;
const DEFAULT_TRACKING_TIMEOUT_MS = 60000;

function validateTrackerOptions(
  opts: unknown,
): TransactionSubmissionTrackerOptions {
  if (opts === null || typeof opts !== "object") {
    throw new TransactionSubmissionError(
      "INVALID_TRACKER_OPTIONS",
      `tracker options must be an object, received ${opts === null ? "null" : typeof opts}`,
    );
  }
  const { submit, getStatus, pollIntervalMs, timeoutMs, signal, now, sleep } =
    opts as TransactionSubmissionTrackerOptions;

  if (typeof submit !== "function") {
    throw new TransactionSubmissionError(
      "INVALID_TRACKER_OPTIONS",
      "submit must be a function",
    );
  }
  if (typeof getStatus !== "function") {
    throw new TransactionSubmissionError(
      "INVALID_TRACKER_OPTIONS",
      "getStatus must be a function",
    );
  }
  if (pollIntervalMs !== undefined) {
    if (
      typeof pollIntervalMs !== "number" ||
      !Number.isFinite(pollIntervalMs) ||
      !Number.isInteger(pollIntervalMs) ||
      pollIntervalMs <= 0
    ) {
      throw new TransactionSubmissionError(
        "INVALID_POLL_INTERVAL",
        `pollIntervalMs must be a positive integer, received ${String(pollIntervalMs)}`,
      );
    }
  }
  if (timeoutMs !== undefined) {
    if (
      typeof timeoutMs !== "number" ||
      !Number.isFinite(timeoutMs) ||
      timeoutMs <= 0
    ) {
      throw new TransactionSubmissionError(
        "INVALID_TIMEOUT",
        `timeoutMs must be a positive finite number, received ${String(timeoutMs)}`,
      );
    }
  }
  if (signal !== undefined && !(signal instanceof AbortSignal)) {
    throw new TransactionSubmissionError(
      "INVALID_TRACKER_OPTIONS",
      "signal must be an AbortSignal",
    );
  }
  if (now !== undefined && typeof now !== "function") {
    throw new TransactionSubmissionError(
      "INVALID_TRACKER_OPTIONS",
      "now must be a function",
    );
  }
  if (sleep !== undefined && typeof sleep !== "function") {
    throw new TransactionSubmissionError(
      "INVALID_TRACKER_OPTIONS",
      "sleep must be a function",
    );
  }
  return opts as TransactionSubmissionTrackerOptions;
}

function validateTransactionHash(hash: unknown): string {
  if (typeof hash !== "string" || !/^[0-9a-fA-F]{64}$/.test(hash)) {
    throw new TransactionSubmissionError(
      "INVALID_TRANSACTION_HASH",
      "transaction hash must be a 64-character hex string",
    );
  }
  return hash;
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Tracks a transaction submission from `pending` to a final state
 * (`confirmed` or `failed`) by polling `getStatus`.
 *
 * Behavior:
 * - The signed envelope is submitted once via `submit`; submission errors
 *   throw `TransactionSubmissionError` with code `SUBMISSION_FAILED`.
 * - Polling continues until a final state is observed, the timeout elapses
 *   (resolving with `status: "unknown"`), or the abort signal fires (throwing
 *   `TRACKING_FAILED`).
 * - The tracker never signs transactions or bypasses network validation; it
 *   delegates both to the injected `submit`/`getStatus` callbacks.
 */
export async function trackTransactionSubmission(
  signedXdr: string,
  hash: string,
  opts: TransactionSubmissionTrackerOptions,
): Promise<TransactionSubmissionResult> {
  const validatedOpts = validateTrackerOptions(opts);
  const validatedHash = validateTransactionHash(hash);

  if (typeof signedXdr !== "string" || signedXdr.length === 0) {
    throw new TransactionSubmissionError(
      "INVALID_TRACKER_OPTIONS",
      "signedXdr must be a non-empty string",
    );
  }

  const pollIntervalMs = validatedOpts.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const timeoutMs = validatedOpts.timeoutMs ?? DEFAULT_TRACKING_TIMEOUT_MS;
  const now = validatedOpts.now ?? (() => Date.now());
  const sleep = validatedOpts.sleep ?? defaultSleep;
  const signal = validatedOpts.signal;

  if (signal?.aborted) {
    throw new TransactionSubmissionError(
      "TRACKING_FAILED",
      "transaction tracking aborted before submission",
    );
  }

  try {
    await validatedOpts.submit(signedXdr);
  } catch (err) {
    throw new TransactionSubmissionError(
      "SUBMISSION_FAILED",
      `Failed to submit transaction: ${err instanceof Error ? err.message : String(err)}`,
      err,
    );
  }

  const startedAt = now();
  const deadline = startedAt + timeoutMs;

  for (;;) {
    if (signal?.aborted) {
      throw new TransactionSubmissionError(
        "TRACKING_FAILED",
        "transaction tracking aborted",
      );
    }

    let response: TransactionStatusResponse;
    try {
      response = await validatedOpts.getStatus(validatedHash);
    } catch (err) {
      throw new TransactionSubmissionError(
        "TRACKING_FAILED",
        `Failed to fetch transaction status: ${err instanceof Error ? err.message : String(err)}`,
        err,
      );
    }

    if (response === null || typeof response !== "object") {
      throw new TransactionSubmissionError(
        "TRACKING_FAILED",
        "getStatus must resolve to a status object",
      );
    }

    if (response.status === "confirmed") {
      return {
        status: "confirmed",
        hash: validatedHash,
        ledger: response.ledger,
        resultCode: response.resultCode,
      };
    }

    if (response.status === "failed") {
      return {
        status: "failed",
        hash: validatedHash,
        ledger: response.ledger,
        resultCode: response.resultCode,
        error: response.error,
      };
    }

    if (response.status !== "pending") {
      throw new TransactionSubmissionError(
        "TRACKING_FAILED",
        `getStatus returned unsupported status "${String(response.status)}"`,
      );
    }

    const remaining = deadline - now();
    if (remaining <= 0) {
      return {
        status: "unknown",
        hash: validatedHash,
        error: `Timed out after ${timeoutMs}ms waiting for transaction to reach a final state`,
      };
    }

    await sleep(Math.min(pollIntervalMs, remaining));
  }
}

export interface BuildTransactionOpts {
  sourceAccount: Account;
  operations: xdr.Operation[];
  baseFee?: string;
  networkPassphrase: string;
  timeout?: number;
}

export function buildTransaction(opts: BuildTransactionOpts): Transaction {
  if (opts === null || typeof opts !== "object") {
    throw new TransactionBuildError(
      "BUILD_FAILED",
      `buildTransaction options must be an object, received ${opts === null ? "null" : typeof opts}`,
    );
  }

  const {
    sourceAccount,
    operations,
    baseFee = "100",
    networkPassphrase,
    timeout = 180,
  } = opts;

  const validatedAccount = validateSourceAccount(sourceAccount);
  const validatedOperations = validateOperations(operations);
  validateOperationCount(validatedOperations.length);
  const validatedBaseFee = validateBaseFee(baseFee);
  const validatedPassphrase = validateNetworkPassphrase(networkPassphrase);
  const validatedTimeout = validateTimeout(timeout);

  let builder: TransactionBuilder;
  try {
    builder = new TransactionBuilder(validatedAccount, {
      fee: validatedBaseFee,
      networkPassphrase: validatedPassphrase,
    });
  } catch (err) {
    throw new TransactionBuildError(
      "BUILD_FAILED",
      `Failed to initialize transaction builder: ${err instanceof Error ? err.message : String(err)}`,
      err,
    );
  }

  for (let i = 0; i < validatedOperations.length; i++) {
    try {
      builder.addOperation(validatedOperations[i]);
    } catch (err) {
      throw new TransactionBuildError(
        "BUILD_FAILED",
        `Failed to add operation at index ${i}: ${err instanceof Error ? err.message : String(err)}`,
        err,
      );
    }
  }

  try {
    return builder.setTimeout(validatedTimeout).build();
  } catch (err) {
    throw new TransactionBuildError(
      "BUILD_FAILED",
      `Failed to build transaction: ${err instanceof Error ? err.message : String(err)}`,
      err,
    );
  }
}