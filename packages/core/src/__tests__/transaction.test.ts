import {
  Account,
  Asset,
  FeeBumpTransaction,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
} from "@stellar/stellar-sdk";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  buildTransaction,
  DEFAULT_MAX_OPERATIONS,
  validateFeeBumpTransaction,
  validateMaxOperations,
} from "../stellar/transaction.js";
import {
  decodeUrFrames,
  encodeUrFrames,
  type UrFrame,
} from "../stellar/airgap.js";
import { SequenceNumberCache } from "../stellar/sequence-number-cache.js";
import {
  trackTransactionSubmission,
  type SubmissionStatus,
} from "../stellar/transaction-tracker.js";

describe("buildTransaction", () => {
  it("builds a transaction from an account with a sequence number", () => {
    const sourceAccount = new Account(Keypair.random().publicKey(), "7");
    const transaction = buildTransaction({
      sourceAccount,
      operations: [
        Operation.payment({
          destination: Keypair.random().publicKey(),
          asset: Asset.native(),
          amount: "1",
        }),
      ],
      networkPassphrase: Networks.TESTNET,
    });

    expect(transaction.source).toBe(sourceAccount.accountId());
    expect(transaction.operations).toHaveLength(1);
    expect(sourceAccount.sequenceNumber()).toBe("8");
  });
});

describe("validateMaxOperations", () => {
  const buildWithOperations = (count: number) => {
    const sourceAccount = new Account(Keypair.random().publicKey(), "7");
    const operations = Array.from({ length: count }, () =>
      Operation.payment({
        destination: Keypair.random().publicKey(),
        asset: Asset.native(),
        amount: "1",
      }),
    );
    return buildTransaction({
      sourceAccount,
      operations,
      networkPassphrase: Networks.TESTNET,
    });
  };

  it("exposes a backwards-compatible default limit", () => {
    expect(DEFAULT_MAX_OPERATIONS).toBe(100);
  });

  it("accepts a transaction with zero operations", () => {
    const transaction = buildWithOperations(0);
    expect(() => validateMaxOperations(transaction)).not.toThrow();
  });

  it("accepts a transaction with one operation", () => {
    const transaction = buildWithOperations(1);
    expect(() => validateMaxOperations(transaction)).not.toThrow();
  });

  it("accepts a transaction at the limit boundary", () => {
    const transaction = buildWithOperations(5);
    expect(() => validateMaxOperations(transaction, { maxOperations: 5 })).not.toThrow();
  });

  it("rejects a transaction one operation over the limit", () => {
    const transaction = buildWithOperations(6);
    expect(() => validateMaxOperations(transaction, { maxOperations: 5 })).toThrow(
      /operation/i,
    );
  });

  it("rejects a transaction exceeding the default limit", () => {
    const transaction = buildWithOperations(DEFAULT_MAX_OPERATIONS + 1);
    expect(() => validateMaxOperations(transaction)).toThrow(/operation/i);
  });

  it("rejects invalid maxOperations configuration", () => {
    const transaction = buildWithOperations(1);
    expect(() => validateMaxOperations(transaction, { maxOperations: -1 })).toThrow(
      /maxOperations/i,
    );
    expect(() =>
      validateMaxOperations(transaction, { maxOperations: 1.5 }),
    ).toThrow(/maxOperations/i);
    expect(() =>
      validateMaxOperations(transaction, { maxOperations: Number.NaN }),
    ).toThrow(/maxOperations/i);
  });

  it("rejects invalid transaction input", () => {
    expect(() =>
      validateMaxOperations(undefined as unknown as Parameters<typeof validateMaxOperations>[0]),
    ).toThrow(/transaction/i);
  });
});

describe("validateFeeBumpTransaction", () => {
  const buildInner = (fee = "100") => {
    const sourceAccount = new Account(Keypair.random().publicKey(), "7");
    return new TransactionBuilder(sourceAccount, {
      fee,
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.payment({
          destination: Keypair.random().publicKey(),
          asset: Asset.native(),
          amount: "1",
        }),
      )
      .setTimeout(30)
      .build();
  };

  const buildFeeBump = (
    inner: ReturnType<typeof buildInner>,
    fee = "200",
    feeSource = Keypair.random().publicKey(),
  ) =>
    TransactionBuilder.buildFeeBumpTransaction(
      feeSource,
      fee,
      inner,
      Networks.TESTNET,
    );

  it("accepts a valid fee-bump transaction", () => {
    const inner = buildInner();
    const feeBump = buildFeeBump(inner);
    expect(() => validateFeeBumpTransaction(feeBump)).not.toThrow();
  });

  it("rejects a non fee-bump transaction", () => {
    const inner = buildInner();
    expect(() =>
      validateFeeBumpTransaction(
        inner as unknown as Parameters<typeof validateFeeBumpTransaction>[0],
      ),
    ).toThrow(/fee.?bump/i);
  });

  it("rejects a fee-bump whose outer fee is lower than the inner fee", () => {
    const inner = buildInner("1000");
    const feeBump = buildFeeBump(inner, "100");
    expect(() => validateFeeBumpTransaction(feeBump)).toThrow(/fee/i);
  });

  it("rejects a fee-bump whose fee source equals the inner source", () => {
    const inner = buildInner();
    const feeBump = buildFeeBump(inner, "200", inner.source);
    expect(() => validateFeeBumpTransaction(feeBump)).toThrow(/fee source/i);
  });

  it("rejects a fee-bump whose inner transaction has no operations", () => {
    const sourceAccount = new Account(Keypair.random().publicKey(), "7");
    const emptyInner = new TransactionBuilder(sourceAccount, {
      fee: "100",
      networkPassphrase: Networks.TESTNET,
    })
      .setTimeout(30)
      .build();
    const feeBump = buildFeeBump(emptyInner);
    expect(() => validateFeeBumpTransaction(feeBump)).toThrow(/operation/i);
  });

  it("rejects a fee-bump whose inner transaction exceeds the operation limit", () => {
    const sourceAccount = new Account(Keypair.random().publicKey(), "7");
    const builder = new TransactionBuilder(sourceAccount, {
      fee: "100",
      networkPassphrase: Networks.TESTNET,
    });
    for (let i = 0; i < 6; i += 1) {
      builder.addOperation(
        Operation.payment({
          destination: Keypair.random().publicKey(),
          asset: Asset.native(),
          amount: "1",
        }),
      );
    }
    const inner = builder.setTimeout(30).build();
    const feeBump = buildFeeBump(inner);
    expect(() =>
      validateFeeBumpTransaction(feeBump, { maxOperations: 5 }),
    ).toThrow(/operation/i);
  });

  it("rejects invalid fee-bump input", () => {
    expect(() =>
      validateFeeBumpTransaction(
        undefined as unknown as FeeBumpTransaction,
      ),
    ).toThrow(/fee.?bump/i);
  });
});

describe("SequenceNumberCache", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("invalidates a stale entry and refetches after tx_bad_seq", async () => {
    const cache = new SequenceNumberCache();
    const account = Keypair.random().publicKey();
    const fetchSequence = vi
      .fn<[], Promise<string>>()
      .mockResolvedValueOnce("7")
      .mockResolvedValueOnce("8");

    expect(await cache.get(account, fetchSequence)).toBe("7");
    expect(await cache.get(account, fetchSequence)).toBe("7");
    expect(fetchSequence).toHaveBeenCalledTimes(1);

    // Simulate a tx_bad_seq failure: the cached sequence is now stale.
    cache.invalidateOnBadSeq(account);
    expect(cache.invalidateOnBadSeq(account)).toBe(false);

    expect(await cache.get(account, fetchSequence)).toBe("8");
    expect(fetchSequence).toHaveBeenCalledTimes(2);
  });

  it("expires entries after the configured ttlMs", async () => {
    vi.useFakeTimers();
    const cache = new SequenceNumberCache({ ttlMs: 1000 });
    const account = Keypair.random().publicKey();
    const fetchSequence = vi.fn<[], Promise<string>>().mockResolvedValue("7");

    expect(await cache.get(account, fetchSequence)).toBe("7");
    expect(await cache.get(account, fetchSequence)).toBe("7");
    expect(fetchSequence).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(1001);

    expect(cache.get(account, fetchSequence)).toBeNull();
    expect(await cache.get(account, fetchSequence)).toBe("7");
    expect(fetchSequence).toHaveBeenCalledTimes(2);
  });

  it("fires metrics hooks on hit, miss, invalidate and expire", async () => {
    vi.useFakeTimers();
    const onHit = vi.fn();
    const onMiss = vi.fn();
    const onInvalidate = vi.fn();
    const onExpire = vi.fn();
    const cache = new SequenceNumberCache({
      ttlMs: 1000,
      metrics: { onHit, onMiss, onInvalidate, onExpire },
    });
    const account = Keypair.random().publicKey();
    const fetchSequence = vi.fn<[], Promise<string>>().mockResolvedValue("7");

    // Miss then hit.
    expect(await cache.get(account, fetchSequence)).toBe("7");
    expect(onMiss).toHaveBeenCalledTimes(1);
    expect(onHit).not.toHaveBeenCalled();

    expect(await cache.get(account, fetchSequence)).toBe("7");
    expect(onHit).toHaveBeenCalledTimes(1);

    // Explicit invalidation.
    expect(cache.invalidate(account)).toBe(true);
    expect(onInvalidate).toHaveBeenCalledTimes(1);
    expect(onInvalidate).toHaveBeenCalledWith(account);

    // Expiry.
    expect(await cache.get(account, fetchSequence)).toBe("7");
    vi.advanceTimersByTime(1001);
    expect(cache.get(account, fetchSequence)).toBeNull();
    expect(onExpire).toHaveBeenCalledTimes(1);
    expect(onExpire).toHaveBeenCalledWith(account);
  });
});

describe("air-gap UR pipeline", () => {
  // Build a ~2KB XDR envelope by padding with a large memo-like payload.
  const buildLargeXdr = (): string => {
    const sourceAccount = new Account(Keypair.random().publicKey(), "7");
    const transaction = buildTransaction({
      sourceAccount,
      operations: [
        Operation.payment({
          destination: Keypair.random().publicKey(),
          asset: Asset.native(),
          amount: "1",
        }),
      ],
      networkPassphrase: Networks.TESTNET,
    });
    const baseXdr = transaction.toEnvelope().toXDR("base64");
    // Pad to approximately 2KB using a deterministic filler.
    const targetLength = 2048;
    const filler = "A".repeat(Math.max(0, targetLength - baseXdr.length));
    return baseXdr + filler;
  };

  it("splits a ~2KB XDR into 5 sequential UR frames", () => {
    const xdr = buildLargeXdr();
    expect(xdr.length).toBeGreaterThanOrEqual(2000);

    const frames = encodeUrFrames(xdr);
    expect(frames).toHaveLength(5);

    // Frames must be sequential and carry index/total metadata.
    frames.forEach((frame: UrFrame, index: number) => {
      expect(frame.sequenceNum).toBe(index);
      expect(frame.total).toBe(5);
    });
  });

  it("reassembles frames received out of order and round-trips the XDR", () => {
    const xdr = buildLargeXdr();
    const frames = encodeUrFrames(xdr);

    // Simulate an animated QR scan that delivers frames out of order.
    const shuffled = [frames[2], frames[0], frames[4], frames[1], frames[3]];
    const reassembled = decodeUrFrames(shuffled);

    expect(reassembled).toBe(xdr);
  });

  it("throws a checksum error when a frame is corrupted", () => {
    const xdr = buildLargeXdr();
    const frames = encodeUrFrames(xdr);

    const corrupted: UrFrame[] = frames.map((frame, index) =>
      index === 2
        ? { ...frame, payload: frame.payload.slice(0, -1) + "X" }
        : frame,
    );

    expect(() => decodeUrFrames(corrupted)).toThrow(/checksum/i);
  });

  it("throws a completeness error when a frame is missing", () => {
    const xdr = buildLargeXdr();
    const frames = encodeUrFrames(xdr);

    const missing = frames.filter((_, index) => index !== 3);

    expect(() => decodeUrFrames(missing)).toThrow(/incomplete|missing/i);
  });
});

describe("trackTransactionSubmission", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  const hash = "a".repeat(64);

  it("transitions from pending to final success", async () => {
    const statuses: SubmissionStatus[] = [];
    const poll = vi
      .fn<[], Promise<SubmissionStatus>>()
      .mockResolvedValueOnce("pending")
      .mockResolvedValueOnce("pending")
      .mockResolvedValueOnce("success");

    const result = await trackTransactionSubmission({
      hash,
      poll,
      pollIntervalMs: 10,
      timeoutMs: 1000,
      onStatusChange: (status) => statuses.push(status),
    });

    expect(result.status).toBe("success");
    expect(result.attempts).toBe(3);
    expect(statuses).toEqual(["pending", "pending", "success"]);
  });

  it("reports a failed transaction as final", async () => {
    const poll = vi
      .fn<[], Promise<SubmissionStatus>>()
      .mockResolvedValueOnce("pending")
      .mockResolvedValueOnce("failed");

    const result = await trackTransactionSubmission({
      hash,
      poll,
      pollIntervalMs: 10,
      timeoutMs: 1000,
    });

    expect(result.status).toBe("failed");
    expect(result.attempts).toBe(2);
  });

  it("times out when the transaction never reaches a final state", async () => {
    vi.useFakeTimers();
    const poll = vi.fn<[], Promise<SubmissionStatus>>().mockResolvedValue("pending");

    const promise = trackTransactionSubmission({
      hash,
      poll,
      pollIntervalMs: 100,
      timeoutMs: 250,
    });

    await vi.advanceTimersByTimeAsync(1000);

    await expect(promise).rejects.toThrow(/timed out/i);
  });

  it("rejects invalid input", async () => {
    const poll = vi.fn<[], Promise<SubmissionStatus>>().mockResolvedValue("success");

    await expect(
      trackTransactionSubmission({ hash: "", poll }),
    ).rejects.toThrow(/hash/i);

    await expect(
      trackTransactionSubmission({ hash, poll, pollIntervalMs: 0 }),
    ).rejects.toThrow(/pollIntervalMs/i);

    await expect(
      trackTransactionSubmission({ hash, poll, timeoutMs: -1 }),
    ).rejects.toThrow(/timeoutMs/i);
  });

  it("propagates poll failures", async () => {
    const poll = vi
      .fn<[], Promise<SubmissionStatus>>()
      .mockRejectedValue(new Error("network down"));

    await expect(
      trackTransactionSubmission({
        hash,
        poll,
        pollIntervalMs: 10,
        timeoutMs: 1000,
      }),
    ).rejects.toThrow(/network down/);
  });

  it("stops polling when aborted", async () => {
    const controller = new AbortController();
    const poll = vi.fn<[], Promise<SubmissionStatus>>().mockResolvedValue("pending");

    const promise = trackTransactionSubmission({
      hash,
      poll,
      pollIntervalMs: 10,
      timeoutMs: 1000,
      signal: controller.signal,
    });

    controller.abort();

    await expect(promise).rejects.toThrow(/abort/i);
  });
});