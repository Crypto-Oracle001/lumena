/**
 * Issue #293 — Dynamic Fee-Bump Estimator with Horizon Ledger Surge Pricing Analysis
 *
 * Under network congestion, fixed fee-bumps cause transactions to get stuck in
 * Horizon mempools. This module fetches real-time fee statistics from Horizon's
 * GET /fee_stats endpoint and calculates an optimal fee-bump amount based on
 * current network percentile fees.
 *
 * Features:
 *  - Fetch and parse Horizon /fee_stats
 *  - Recommend a surge-aware base fee using a configurable percentile target
 *  - Enforce a configurable max fee cap so wallets never over-spend
 *  - Build a signed FeeBumpTransaction with the recommended fee
 *
 * Reference: https://developers.stellar.org/api/horizon/resources/fee-stats
 */

import {
  Horizon,
  TransactionBuilder,
  Transaction,
  FeeBumpTransaction,
  Keypair,
  Networks,
} from '@stellar/stellar-sdk';

// ---------------------------------------------------------------------------
// Operation-count limits (Issue #638)
// ---------------------------------------------------------------------------

/**
 * Maximum number of operations permitted in a single Stellar transaction.
 * The fee-bump envelope itself counts as one operation, so an inner
 * transaction may contain at most `MAX_OPERATIONS - 1` operations.
 */
export const MAX_OPERATIONS = 100;

/**
 * Maximum number of operations permitted in the inner transaction of a
 * fee-bump transaction (the fee-bump envelope consumes one operation slot).
 */
export const MAX_INNER_OPERATIONS = MAX_OPERATIONS - 1;

/**
 * Error thrown when a submitted transaction violates an operation-count or
 * fee-bump invariant. Extends `Error` with a machine-readable `code` so
 * callers can branch on the failure reason without string matching.
 */
export class TransactionValidationError extends Error {
  /** Machine-readable error code. */
  public readonly code: TransactionValidationErrorCode;
  /** Optional structured details about the violation. */
  public readonly details?: Record<string, unknown>;

  constructor(
    code: TransactionValidationErrorCode,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'TransactionValidationError';
    this.code = code;
    this.details = details;
    // Restore prototype chain for instanceof checks when targeting ES5.
    Object.setPrototypeOf(this, TransactionValidationError.prototype);
  }
}

/** Machine-readable codes for transaction validation failures. */
export type TransactionValidationErrorCode =
  | 'INVALID_OPERATION_COUNT'
  | 'OPERATION_COUNT_EXCEEDED'
  | 'INVALID_INNER_TRANSACTION'
  | 'NETWORK_PASSPHRASE_MISMATCH'
  | 'FEE_OUT_OF_BOUNDS'
  | 'INVALID_FEE_PAYER';

/**
 * Validates that an operation count is a positive integer within the
 * protocol maximum. Throws a `TransactionValidationError` otherwise.
 *
 * @param operationCount - Number of operations to validate.
 * @param max - Inclusive maximum allowed (defaults to `MAX_OPERATIONS`).
 */
export function validateOperationCount(
  operationCount: number,
  max: number = MAX_OPERATIONS,
): void {
  if (!Number.isInteger(operationCount) || operationCount < 1) {
    throw new TransactionValidationError(
      'INVALID_OPERATION_COUNT',
      `Operation count must be a positive integer, received ${String(operationCount)}`,
      { operationCount },
    );
  }
  if (operationCount > max) {
    throw new TransactionValidationError(
      'OPERATION_COUNT_EXCEEDED',
      `Operation count ${operationCount} exceeds maximum of ${max}`,
      { operationCount, max },
    );
  }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/**
 * Raw fee percentile data parsed from Horizon's /fee_stats response for a
 * single operation-type bucket (e.g. "fee_charged" or "max_fee").
 */
export interface FeePercentiles {
  /** Minimum fee observed in the last ledger(s). */
  min: number;
  /** 10th-percentile fee. */
  p10: number;
  /** 20th-percentile fee. */
  p20: number;
  /** 30th-percentile fee. */
  p30: number;
  /** 40th-percentile fee. */
  p40: number;
  /** 50th-percentile (median) fee. */
  p50: number;
  /** 60th-percentile fee. */
  p60: number;
  /** 70th-percentile fee. */
  p70: number;
  /** 80th-percentile fee. */
  p80: number;
  /** 90th-percentile fee. */
  p90: number;
  /** 95th-percentile fee. */
  p95: number;
  /** 99th-percentile fee. */
  p99: number;
  /** Maximum fee observed. */
  max: number;
}

/**
 * Parsed representation of the Horizon /fee_stats response.
 */
export interface HorizonFeeStats {
  /** Last ledger sequence number included in the stats. */
  lastLedger: number;
  /** Base fee of the last ledger (stroops). */
  lastLedgerBaseFee: number;
  /** Ledger capacity utilisation in the last 5 ledgers (0–1). */
  ledgerCapacityUsage: number;
  /** Stats for fees actually charged by successful transactions. */
  feeCharged: FeePercentiles;
  /** Stats for the maximum fees offered by transactions in the pool. */
  maxFee: FeePercentiles;
}

/**
 * Configuration for the fee estimator.
 */
export interface FeeEstimatorOptions {
  /**
   * Horizon server instance or URL string.
   * Defaults to the Stellar testnet when not provided.
   */
  horizon?: Horizon.Server | string;
  /**
   * The percentile of the fee_charged distribution to target.
   * Higher values increase the chance of inclusion during congestion.
   * Must be one of: 10 | 20 | 30 | 40 | 50 | 60 | 70 | 80 | 90 | 95 | 99.
   * Defaults to 75 (resolved to p90 during surge, p50 otherwise).
   */
  targetPercentile?: keyof FeePercentiles;
  /**
   * Hard cap on the base fee per operation in stroops.
   * The estimator will never recommend a fee above this value.
   * Defaults to 1_000_000 stroops (0.1 XLM).
   */
  maxFeeStroops?: number;
  /**
   * Ledger capacity utilisation fraction above which surge pricing is
   * considered active. Defaults to 0.5 (50 %).
   */
  surgeThreshold?: number;
}

/**
 * The result of a fee estimation call.
 */
export interface FeeEstimate {
  /** Recommended base fee per operation in stroops. */
  recommendedFeeStroops: number;
  /** Whether the estimator detected surge pricing conditions. */
  isSurge: boolean;
  /** The raw fee stats snapshot used for this estimate. */
  stats: HorizonFeeStats;
  /** The cap that was applied (if any) to produce the recommendation. */
  appliedCapStroops: number;
}

/**
 * Options for estimating a fee-bump bid from recent ledger fee statistics.
 */
export interface FeeBumpBidOptions {
  /**
   * Percentile of the `fee_charged` distribution to use as the base bid.
   * Must be one of: min | p10 | p20 | p30 | p40 | p50 | p60 | p70 | p80 |
   * p90 | p95 | p99 | max. Defaults to 'p90'.
   */
  percentile?: keyof FeePercentiles;
  /**
   * Multiplier applied to the percentile fee when surge pricing is active
   * (i.e. `ledgerCapacityUsage >= surgeThreshold`). Must be a finite number
   * >= 1. Defaults to 1.5.
   */
  surgeMultiplier?: number;
  /**
   * Ledger capacity utilisation fraction at or above which surge pricing is
   * considered active. Must be a finite number in [0, 1]. Defaults to 0.5.
   */
  surgeThreshold?: number;
  /**
   * Minimum bid in stroops (floor). Must be a finite number >= 0 and <= cap.
   * Defaults to 0.
   */
  floorStroops?: number;
  /**
   * Hard cap on the bid in stroops. Must be a finite number >= 0 and >= floor.
   * Defaults to 1_000_000 stroops (0.1 XLM).
   */
  capStroops?: number;
}

/**
 * Result of a fee-bump bid estimation.
 */
export interface FeeBumpBidEstimate {
  /** Recommended fee-bump bid per operation in stroops (integer). */
  bidStroops: number;
  /** Whether surge pricing was detected for this estimate. */
  isSurge: boolean;
  /** The percentile key used as the base for the bid. */
  percentileUsed: keyof FeePercentiles;
  /** The surge multiplier that was applied (1 when not in surge). */
  multiplierApplied: number;
  /** The floor bound that was applied. */
  floorStroops: number;
  /** The hard cap bound that was applied. */
  capStroops: number;
  /** The raw (unbounded) bid before floor/cap clamping, in stroops. */
  rawBidStroops: number;
}

/**
 * Options for building a fee-bump transaction with the dynamically estimated fee.
 */
export interface DynamicFeeBumpOpts {
  /** The keypair of the fee-paying sponsor account. */
  feePayerKeypair: Keypair;
  /** The inner transaction to wrap. */
  innerTransaction: Transaction;
  /** Network passphrase (e.g. Networks.TESTNET). */
  networkPassphrase: string;
  /** Estimator configuration. */
  estimatorOptions?: FeeEstimatorOptions;
  /**
   * Number of operations in the inner transaction (used to scale the total fee).
   * Defaults to 1 when not provided; provide the correct count for accurate scaling.
   * Must be a positive integer and, together with the fee-bump envelope, must
   * not exceed `MAX_OPERATIONS`.
   */
  innerOperationCount?: number;
  /**
   * Optional hard cap on the total fee (in stroops) of the fee-bump envelope.
   * When provided, the computed total fee must not exceed this value.
   */
  maxTotalFeeStroops?: number;
  /**
   * Optional minimum total fee (in stroops) of the fee-bump envelope.
   * Defaults to the network minimum (100 stroops per operation).
   */
  minTotalFeeStroops?: number;
}

// ---------------------------------------------------------------------------
// FeeEstimator
// ---------------------------------------------------------------------------

/**
 * Fetches real-time Horizon fee statistics and recommends an optimal fee-bump
 * amount that accounts for current network congestion.
 *
 * @example
 * ```ts
 * const estimator = new FeeEstimator({ maxFeeStroops: 500_000 });
 * const estimate  = await estimator.estimate();
 *
 * console.log(estimate.recommendedFeeStroops); // e.g. 12 000
 * console.log(estimate.isSurge);               // true when network is busy
 * ```
 */
export class FeeEstimator {
  private readonly horizon: Horizon.Server;
  private readonly targetPercentile: keyof FeePercentiles;
  private readonly maxFeeStroops: number;
  private readonly surgeThreshold: number;

  constructor(opts: FeeEstimatorOptions = {}) {
    if (opts.horizon instanceof Horizon.Server) {
      this.horizon = opts.horizon;
    } else {
      this.horizon = new Horizon.Server(
        opts.horizon ?? 'https://horizon-testnet.stellar.org',
      );
    }

    this.targetPercentile = opts.targetPercentile ?? 'p90';
    this.maxFeeStroops    = opts.maxFeeStroops    ?? 1_000_000;
    this.surgeThreshold   = opts.surgeThreshold   ?? 0.5;
  }

  // -------------------------------------------------------------------------
  // Public API
  // -------------------------------------------------------------------------

  /**
   * Fetches the latest /fee_stats from Horizon and returns an optimal base-fee
   * recommendation with surge detection.
   */
  async estimate(): Promise<FeeEstimate> {
    const stats = await this.fetchFeeStats();
    return this.computeEstimate(stats);
  }

  /**
   * Fetches and parses Horizon's /fee_stats endpoint into the typed
   * HorizonFeeStats structure.
   */
  async fetchFeeStats(): Promise<HorizonFeeStats> {
    // The Horizon SDK exposes feeStats() on the server instance.
    const raw = (await (this.horizon as any).feeStats()) as any;

    return {
      lastLedger:          Number(raw.last_ledger),
      lastLedgerBaseFee:   Number(raw.last_ledger_base_fee),
      ledgerCapacityUsage: parseFloat(raw.ledger_capacity_usage ?? '0'),
      feeCharged:          parsePercentileBlock(raw.fee_charged),
      maxFee:              parsePercentileBlock(raw.max_fee),
    };
  }

  /**
   * Computes a fee estimate from a pre-fetched HorizonFeeStats snapshot.
   * Useful for testing or when stats are fetched externally.
   */
  computeEstimate(stats: HorizonFeeStats): FeeEstimate {
    const isSurge = stats.ledgerCapacityUsage >= this.surgeThreshold;

    // During surge, use the user's configured target percentile; during
    // normal operation use the lower of p50 or the configured target.
    const percentileKey: keyof FeePercentiles = isSurge
      ? this.targetPercentile
      : lowerPercentile(this.targetPercentile, 'p50');

    const rawFee = stats.feeCharged[percentileKey];

    // Always respect the minimum base fee reported by the last ledger.
    const minFee = Math.max(rawFee, stats.lastLedgerBaseFee);

    // Apply the hard cap.
    const recommendedFeeStroops = Math.min(minFee, this.maxFeeStroops);

    return {
      recommendedFeeStroops,
      isSurge,
      stats,
      appliedCapStroops: this.maxFeeStroops,
    };
  }
}

// ---------------------------------------------------------------------------
// Fee-bump bid estimation from recent ledger fee statistics
// ---------------------------------------------------------------------------

const VALID_PERCENTILE_KEYS: ReadonlyArray<keyof FeePercentiles> = PERCENTILE_ORDER;

/**
 * Estimates a bounded fee-bump bid from a Horizon fee statistics snapshot.
 *
 * Behavior:
 *  - Selects the configured percentile from `stats.feeCharged`.
 *  - Never bids below `stats.lastLedgerBaseFee` (network minimum).
 *  - When `stats.ledgerCapacityUsage >= surgeThreshold`, multiplies the base
 *    bid by `surgeMultiplier` to improve inclusion odds during congestion.
 *  - Clamps the result to `[floorStroops, capStroops]` and rounds up to an
 *    integer number of stroops.
 *
 * Defaults: percentile 'p90', surgeMultiplier 1.5, surgeThreshold 0.5,
 * floorStroops 0, capStroops 1_000_000.
 *
 * Failure semantics: throws a `RangeError` (or `TypeError` for non-numeric
 * values) when inputs are invalid — non-finite or negative fees, an unknown
 * percentile key, a surge multiplier below 1, a surge threshold outside
 * [0, 1], or a cap lower than the floor.
 */
export function estimateFeeBumpBid(
  stats: HorizonFeeStats,
  options: FeeBumpBidOptions = {},
): FeeBumpBidEstimate {
  if (!stats || typeof stats !== 'object') {
    throw new TypeError('stats must be a HorizonFeeStats object');
  }

  const percentile = options.percentile ?? 'p90';
  if (!VALID_PERCENTILE_KEYS.includes(percentile)) {
    throw new RangeError(`Invalid percentile key: ${String(percentile)}`);
  }

  const surgeMultiplier = options.surgeMultiplier ?? 1.5;
  if (!Number.isFinite(surgeMultiplier) || surgeMultiplier < 1) {
    throw new RangeError('surgeMultiplier must be a finite number >= 1');
  }

  const surgeThreshold = options.surgeThreshold ?? 0.5;
  if (!Number.isFinite(surgeThreshold) || surgeThreshold < 0 || surgeThreshold > 1) {
    throw new RangeError('surgeThreshold must be a finite number in [0, 1]');
  }

  const floorStroops = options.floorStroops ?? 0;
  if (!Number.isFinite(floorStroops) || floorStroops < 0) {
    throw new RangeError('floorStroops must be a finite number >= 0');
  }

  const capStroops = options.capStroops ?? 1_000_000;
  if (!Number.isFinite(capStroops) || capStroops < 0) {
    throw new RangeError('capStroops must be a finite number >= 0');
  }
  if (capStroops < floorStroops) {
    throw new RangeError('capStroops must be >= floorStroops');
  }

  const capacityUsage = Number(stats.ledgerCapacityUsage);
  if (!Number.isFinite(capacityUsage) || capacityUsage < 0) {
    throw new RangeError('stats.ledgerCapacityUsage must be a finite number >= 0');
  }

  const lastLedgerBaseFee = Number(stats.lastLedgerBaseFee);
  if (!Number.isFinite(lastLedgerBaseFee) || lastLedgerBaseFee < 0) {
    throw new RangeError('stats.lastLedgerBaseFee must be a finite number >= 0');
  }

  const percentileFee = Number(stats.feeCharged?.[percentile]);
  if (!Number.isFinite(percentileFee) || percentileFee < 0) {
    throw new RangeError(
      `stats.feeCharged.${String(percentile)} must be a finite number >= 0`,
    );
  }

  const isSurge = capacityUsage >= surgeThreshold;
  const multiplierApplied = isSurge ? surgeMultiplier : 1;

  const baseBid = Math.max(percentileFee, lastLedgerBaseFee);
  const rawBidStroops = baseBid * multiplierApplied;

  const clamped = Math.min(Math.max(rawBidStroops, floorStroops), capStroops);
  const bidStroops = Math.ceil(clamped);

  return {
    bidStroops,
    isSurge,
    percentileUsed: percentile,
    multiplierApplied,
    floorStroops,
    capStroops,
    rawBidStroops,
  };
}

// ---------------------------------------------------------------------------
// Convenience: buildDynamicFeeBump
// ---------------------------------------------------------------------------

/**
 * Convenience function that estimates the optimal fee and wraps an inner
 * transaction in a signed FeeBumpTransaction in a single call.
 *
 * @example
 * ```ts
 * const feeBump = await buildDynamicFeeBump({
 *   feePayerKeypair:       sponsorKeypair,
 *   innerTransaction:      signedInnerTx,
 *   networkPassphrase:     Networks.TESTNET,
 *   estimatorOptions:      { maxFeeStroops: 500_000 },
 *   innerOperationCount:   2,
 * });
 * await horizon.submitTransaction(feeBump);
 * ```
 */
export async function buildDynamicFeeBump(
  opts: DynamicFeeBumpOpts,
): Promise<FeeBumpTransaction> {
  // -------------------------------------------------------------------------
  // Validate fee-bump invariants before doing any network work or signing.
  // -------------------------------------------------------------------------
  validateFeeBumpInvariants(opts);

  const estimator = new FeeEstimator(opts.estimatorOptions);
  const estimate  = await estimator.estimate();

  // The fee-bump base fee is per-operation of the INNER transaction plus one
  // operation for the fee-bump envelope itself.
  const innerOpCount = opts.innerOperationCount ?? opts.innerTransaction.operations.length;
  const opCount      = innerOpCount + 1;

  // Re-validate the combined operation count (inner + envelope).
  validateOperationCount(opCount, MAX_OPERATIONS);

  const totalFeeStroops = estimate.recommendedFeeStroops * opCount;

  // Enforce optional fee bounds on the total fee.
  const minTotalFee = opts.minTotalFeeStroops ?? 0;
  if (!Number.isFinite(minTotalFee) || minTotalFee < 0) {
    throw new TransactionValidationError(
      'FEE_OUT_OF_BOUNDS',
      `minTotalFeeStroops must be a finite number >= 0, received ${String(opts.minTotalFeeStroops)}`,
      { minTotalFeeStroops: opts.minTotalFeeStroops },
    );
  }
  if (opts.maxTotalFeeStroops !== undefined) {
    if (!Number.isFinite(opts.maxTotalFeeStroops) || opts.maxTotalFeeStroops < 0) {
      throw new TransactionValidationError(
        'FEE_OUT_OF_BOUNDS',
        `maxTotalFeeStroops must be a finite number >= 0, received ${String(opts.maxTotalFeeStroops)}`,
        { maxTotalFeeStroops: opts.maxTotalFeeStroops },
      );
    }
    if (opts.maxTotalFeeStroops < minTotalFee) {
      throw new TransactionValidationError(
        'FEE_OUT_OF_BOUNDS',
        'maxTotalFeeStroops must be >= minTotalFeeStroops',
        { minTotalFeeStroops: minTotalFee, maxTotalFeeStroops: opts.maxTotalFeeStroops },
      );
    }
    if (totalFeeStroops > opts.maxTotalFeeStroops) {
      throw new TransactionValidationError(
        'FEE_OUT_OF_BOUNDS',
        `Computed total fee ${totalFeeStroops} exceeds maxTotalFeeStroops ${opts.maxTotalFeeStroops}`,
        { totalFeeStroops, maxTotalFeeStroops: opts.maxTotalFeeStroops },
      );
    }
  }
  if (totalFeeStroops < minTotalFee) {
    throw new TransactionValidationError(
      'FEE_OUT_OF_BOUNDS',
      `Computed total fee ${totalFeeStroops} is below minTotalFeeStroops ${minTotalFee}`,
      { totalFeeStroops, minTotalFeeStroops: minTotalFee },
    );
  }

  const totalFee = totalFeeStroops.toString();

  const feeBump = TransactionBuilder.buildFeeBumpTransaction(
    opts.feePayerKeypair,
    totalFee,
    opts.innerTransaction,
    opts.networkPassphrase,
  );

  feeBump.sign(opts.feePayerKeypair);

  return feeBump;
}

/**
 * Validates the inner/outer transaction invariants for a fee-bump build.
 *
 * Checks:
 *  - `feePayerKeypair` is a valid Keypair instance.
 *  - `innerTransaction` is a valid Transaction instance.
 *  - `networkPassphrase` is a non-empty string matching the inner
 *    transaction's network passphrase.
 *  - The inner transaction's operation count is within `MAX_INNER_OPERATIONS`.
 *  - When `innerOperationCount` is provided, it matches the inner
 *    transaction's actual operation count.
 *
 * Throws a `TransactionValidationError` on any violation.
 */
export function validateFeeBumpInvariants(opts: DynamicFeeBumpOpts): void {
  if (!opts || typeof opts !== 'object') {
    throw new TransactionValidationError(
      'INVALID_INNER_TRANSACTION',
      'Fee-bump options must be an object',
    );
  }

  if (!(opts.feePayerKeypair instanceof Keypair)) {
    throw new TransactionValidationError(
      'INVALID_FEE_PAYER',
      'feePayerKeypair must be a valid Keypair instance',
    );
  }

  if (!(opts.innerTransaction instanceof Transaction)) {
    throw new TransactionValidationError(
      'INVALID_INNER_TRANSACTION',
      'innerTransaction must be a valid Transaction instance',
    );
  }

  if (typeof opts.networkPassphrase !== 'string' || opts.networkPassphrase.length === 0) {
    throw new TransactionValidationError(
      'NETWORK_PASSPHRASE_MISMATCH',
      'networkPassphrase must be a non-empty string',
    );
  }

  // Verify the inner transaction was built for the same network.
  const innerNetwork = opts.innerTransaction.networkPassphrase;
  if (innerNetwork && innerNetwork !== opts.networkPassphrase) {
    throw new TransactionValidationError(
      'NETWORK_PASSPHRASE_MISMATCH',
      'innerTransaction network passphrase does not match networkPassphrase',
      { innerNetwork, networkPassphrase: opts.networkPassphrase },
    );
  }

  const innerOps = opts.innerTransaction.operations.length;
  validateOperationCount(innerOps, MAX_INNER_OPERATIONS);

  if (opts.innerOperationCount !== undefined) {
    if (!Number.isInteger(opts.innerOperationCount) || opts.innerOperationCount < 1) {
      throw new TransactionValidationError(
        'INVALID_OPERATION_COUNT',
        `innerOperationCount must be a positive integer, received ${String(opts.innerOperationCount)}`,
        { innerOperationCount: opts.innerOperationCount },
      );
    }
    if (opts.innerOperationCount !== innerOps) {
      throw new TransactionValidationError(
        'INVALID_OPERATION_COUNT',
        `innerOperationCount (${opts.innerOperationCount}) does not match innerTransaction operations (${innerOps})`,
        { innerOperationCount: opts.innerOperationCount, actualOperations: innerOps },
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Parses a Horizon fee_charged / max_fee block into the typed FeePercentiles
 * shape, converting all string fields to numbers.
 */
function parsePercentileBlock(raw: any): FeePercentiles {
  const n = (key: string): number => Number(raw?.[key] ?? 0);
  return {
    min: n('min'),
    p10: n('p10'),
    p20: n('p20'),
    p30: n('p30'),
    p40: n('p40'),
    p50: n('p50'),
    p60: n('p60'),
    p70: n('p70'),
    p80: n('p80'),
    p90: n('p90'),
    p95: n('p95'),
    p99: n('p99'),
    max: n('max'),
  };
}

/**
 * Ordered list of percentile keys from lowest to highest. Used by
 * lowerPercentile() to clamp to the smaller of two keys.
 */
const PERCENTILE_ORDER: ReadonlyArray<keyof FeePercentiles> = [
  'min', 'p10', 'p20', 'p30', 'p40', 'p50',
  'p60', 'p70', 'p80', 'p90', 'p95', 'p99', 'max',
];

/**
 * Returns whichever of two percentile keys is numerically lower.
 */
function lowerPercentile(
  a: keyof FeePercentiles,
  b: keyof FeePercentiles,
): keyof FeePercentiles {
  return PERCENTILE_ORDER.indexOf(a) <= PERCENTILE_ORDER.indexOf(b) ? a : b;
}
