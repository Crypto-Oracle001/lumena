export class LumenApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly requestId?: string;
  readonly details?: unknown;

  constructor(
    message: string,
  options: { status: number; code?: string; requestId?: string; details?: unknown },
  ) {
    super(message);
    this.name = "LumenApiError";
    this.status = options.status;
    this.code = options.code;
    this.requestId = options.requestId;
    this.details = options.details;
  }
}

export class LumenTimeoutError extends Error {
  constructor(message = "Request timed out") {
    super(message);
    this.name = "LumenTimeoutError";
  }
}

/**
 * Thrown when a cosign approval is rejected because it is not bound to the
 * expected transaction hash and/or network.
 *
 * Cosign approvals must always be bound to both the transaction hash and the
 * network they were created for. A mismatch (or missing binding) indicates a
 * potentially replayed or misdirected approval and must fail closed.
 */
export class CosignBindingError extends Error {
  readonly expectedTransactionHash?: string;
  readonly actualTransactionHash?: string;
  readonly expectedNetwork?: string;
  readonly actualNetwork?: string;

  constructor(
    message = "Cosign approval is not bound to the expected transaction hash and network",
    options: {
      expectedTransactionHash?: string;
      actualTransactionHash?: string;
      expectedNetwork?: string;
      actualNetwork?: string;
    } = {},
  ) {
    super(message);
    this.name = "CosignBindingError";
    this.expectedTransactionHash = options.expectedTransactionHash;
    this.actualTransactionHash = options.actualTransactionHash;
    this.expectedNetwork = options.expectedNetwork;
    this.actualNetwork = options.actualNetwork;
  }
}