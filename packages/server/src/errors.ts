import type { Request, Response, NextFunction } from "express";
import { parseResultCodes } from "@lumen/core";
import { logger } from "./logger.js";

export class ValidationError extends Error {
  statusCode: number;
  details?: unknown;

  constructor(message: string, details?: unknown, statusCode = 400) {
    super(message);
    this.name = "ValidationError";
    this.statusCode = statusCode;
    this.details = details;
  }
}

export class PolicyError extends Error {
  statusCode: number;
  code?: string;

  constructor(message: string, statusCode = 403, code?: string) {
    super(message);
    this.name = "PolicyError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export class FraudError extends PolicyError {
  constructor(message: string, code = "FRAUD_DETECTED", statusCode = 403) {
    super(message, statusCode, code);
    this.name = "FraudError";
  }
}

export type WalletAuthorizationErrorDetails = {
  walletId?: string;
  requiredScope?: string;
  reason?: string;
};

export class WalletAuthorizationError extends PolicyError {
  details?: WalletAuthorizationErrorDetails;

  constructor(
    message: string,
    code = "WALLET_UNAUTHORIZED",
    details?: WalletAuthorizationErrorDetails,
    statusCode = 403
  ) {
    super(message, statusCode, code);
    this.name = "WalletAuthorizationError";
    this.details = details;
  }
}

export class StellarError extends Error {
  statusCode: number;

  constructor(message: string, statusCode = 500) {
    super(message);
    this.name = "StellarError";
    this.statusCode = statusCode;
  }
}

export class ClockSkewError extends Error {
  statusCode: number;
  code: string;
  details?: unknown;

  constructor(message: string, details?: unknown, statusCode = 400, code = "CLOCK_SKEW") {
    super(message);
    this.name = "ClockSkewError";
    this.statusCode = statusCode;
    this.code = code;
    this.details = details;
  }
}

export type MaxOperationsMetadata = {
  limit: number;
  actual: number;
};

export class MaxOperationsExceededError extends ValidationError {
  limit: number;
  actual: number;

  constructor(limit: number, actual: number, message?: string) {
    super(
      message ?? `Transaction exceeds maximum operation count (limit ${limit}, got ${actual})`,
      { limit, actual },
      400
    );
    this.name = "MaxOperationsExceededError";
    this.limit = limit;
    this.actual = actual;
  }
}

export type FeeBumpInvariantCode =
  | "INNER_NOT_FEE_BUMP"
  | "OUTER_NOT_FEE_BUMP"
  | "INNER_ALREADY_FEE_BUMP"
  | "MISSING_INNER_TRANSACTION"
  | "MISSING_FEE_SOURCE"
  | "FEE_TOO_LOW"
  | "INVALID_SEQUENCE"
  | "INVALID_SIGNATURE"
  | "INNER_OUTER_MISMATCH";

export class FeeBumpInvariantError extends ValidationError {
  invariant: FeeBumpInvariantCode;

  constructor(invariant: FeeBumpInvariantCode, message?: string) {
    super(message ?? `Fee-bump transaction invariant violated: ${invariant}`, { invariant }, 400);
    this.name = "FeeBumpInvariantError";
    this.invariant = invariant;
  }
}

export type CosignBindingCode = "HASH_MISMATCH" | "NETWORK_MISMATCH" | "MISSING_BINDING";

export class CosignBindingError extends PolicyError {
  binding: CosignBindingCode;

  constructor(binding: CosignBindingCode, message?: string) {
    super(message ?? `Cosign approval binding failed: ${binding}`, 403, `COSIGN_${binding}`);
    this.name = "CosignBindingError";
    this.binding = binding;
  }
}

export type TenantQuotaMetadata = {
  limit: number;
  remaining: number;
  reset: number;
  tier?: string;
  tenantId?: string;
};

export class TenantQuotaError extends Error {
  statusCode: number;
  metadata: TenantQuotaMetadata;

  constructor(message: string, metadata: TenantQuotaMetadata, statusCode = 429) {
    super(message);
    this.name = "TenantQuotaError";
    this.statusCode = statusCode;
    this.metadata = metadata;
  }
}

export type ErrorResponse = {
  error: string;
  details?: unknown;
};

export const errorHandler = (
  err: Error,
  _req: Request,
  res: Response,
  _next: NextFunction
): Response => {
  logger.error({ err }, "Lumen error");

  if (err instanceof MaxOperationsExceededError) {
    return res.status(err.statusCode).json({
      error: err.message,
      code: "MAX_OPERATIONS_EXCEEDED",
      details: { limit: err.limit, actual: err.actual },
    });
  }

  if (err instanceof FeeBumpInvariantError) {
    return res.status(err.statusCode).json({
      error: err.message,
      code: "FEE_BUMP_INVARIANT_VIOLATED",
      details: { invariant: err.invariant },
    });
  }

  if (err instanceof ValidationError) {
    return res.status(err.statusCode).json({
      error: err.message,
      details: err.details,
    });
  }

  if (err instanceof CosignBindingError) {
    return res.status(err.statusCode).json({
      error: err.message,
      code: err.code ?? `COSIGN_${err.binding}`,
      details: { binding: err.binding },
    });
  }

  if (err instanceof PolicyError) {
    return res.status(err.statusCode).json({
      error: err.message,
      ...(err.code ? { code: err.code } : {}),
    });
  }

  if (err instanceof ClockSkewError) {
    return res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
      ...(err.details !== undefined ? { details: err.details } : {}),
    });
  }

  if (err instanceof TenantQuotaError) {
    const { limit, remaining, reset, tier, tenantId } = err.metadata;
    res.setHeader("X-RateLimit-Limit", String(limit));
    res.setHeader("X-RateLimit-Remaining", String(remaining));
    res.setHeader("X-RateLimit-Reset", String(reset));
    if (tier) {
      res.setHeader("X-RateLimit-Tier", tier);
    }
    if (tenantId) {
      res.setHeader("X-Tenant-Id", tenantId);
    }
    res.setHeader("Retry-After", String(Math.max(0, reset - Math.floor(Date.now() / 1000))));
    return res.status(err.statusCode).json({
      error: err.message,
      details: { limit, remaining, reset, ...(tier ? { tier } : {}) },
    });
  }

  if (err instanceof SimulationError) {
    return res.status(err.statusCode).json({
      error: err.message,
      reason: err.reason,
      ...(err.code ? { code: err.code } : {}),
      ...(err.details !== undefined ? { details: err.details } : {}),
    });
  }

  if (err instanceof StellarError) {
    return res.status(err.statusCode).json({
      error: err.message,
    });
  }

  const resultCode = parseResultCodes(err);
  if (resultCode) {
    return res.status(400).json({
      error: resultCode.message,
      code: resultCode.code,
      operationIndex: resultCode.operationIndex,
      hint: resultCode.hint,
    });
  }

  // Default unexpected error
  return res.status(500).json({
    error: "Internal server error",
  });
};

export const wrapHandler = (
  handler: (req: Request, res: Response, next: NextFunction) => Promise<void> | void
) => {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      await handler(req, res, next);
    } catch (err: any) {
      next(err);
    }
  };
};