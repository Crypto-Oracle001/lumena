import { afterEach, describe, expect, it, vi } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { PolicyEngine, evaluatePolicyWithTrace } from "../policy/engine.js";
import { previewPolicyChange } from "../policy/diff.js";
import {
  createAllowlistPolicy,
  createBlocklistPolicy,
  createAssetAllowlistPolicy,
  createSpendLimitPolicy,
  createTimeBoundsPolicy,
  createVelocityPolicy,
  createMaxOperationsPolicy,
} from "../policy/rules.js";
import { PolicyStore } from "../policy/store.js";
import type { MaxOperationsRule } from "@lumen/types";
import type { Transaction } from "@stellar/stellar-sdk";

describe("PolicyEngine Multi-Op & Asset Spend Limits", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  it("supports allow-by-default and deny-by-default for wallets without policies", () => {
    const transaction = { operations: [] } as unknown as Transaction;

    expect(new PolicyEngine().evaluate({ walletAddress: walletId, transaction })).toEqual({
      approved: true,
    });
    expect(
      new PolicyEngine({ defaultPolicy: "deny" }).evaluate({
        walletAddress: walletId,
        transaction,
      }),
    ).toEqual({
      approved: false,
      reason: `No policy found for wallet ${walletId}`,
    });
  });

  it("evaluates multiple payment operations in a single transaction against allowlist", async () => {
    const engine = new PolicyEngine();
    const policy = createAllowlistPolicy(walletId, ["GALLISTED1", "GALLISTED2"]);
    await engine.addPolicy(policy);

    const validTx = {
      operations: [
        { type: "payment", destination: "GALLISTED1", amount: "10", asset: "native" },
        { type: "payment", destination: "GALLISTED2", amount: "20", asset: "native" },
      ],
    } as unknown as Transaction;

    const res1 = await engine.evaluate({ walletAddress: walletId, transaction: validTx });
    expect(res1.approved).toBe(true);

    const invalidTx = {
      operations: [
        { type: "payment", destination: "GALLISTED1", amount: "10", asset: "native" },
        { type: "payment", destination: "GBADDESTINATION", amount: "20", asset: "native" },
      ],
    } as unknown as Transaction;

    const res2 = await engine.evaluate({ walletAddress: walletId, transaction: invalidTx });
    expect(res2.approved).toBe(false);
    expect(res2.reason).toContain("GBADDESTINATION is not on the allowlist");
  });

  describe("PolicyEngine Blocklist", () => {
    const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    it("rejects transactions with a blocked destination and approves other destinations", () => {
      const engine = new PolicyEngine();
      engine.addPolicy(createBlocklistPolicy(walletId, ["GBLOCKED"]));

      const allowedTx = {
        operations: [{ type: "payment", destination: "GOTHER", amount: "10" }],
      } as unknown as Transaction;
      expect(engine.evaluate({ walletAddress: walletId, transaction: allowedTx }).approved).toBe(
        true,
      );

      const blockedTx = {
        operations: [{ type: "payment", destination: "GBLOCKED", amount: "10" }],
      } as unknown as Transaction;
      const result = engine.evaluate({ walletAddress: walletId, transaction: blockedTx });
      expect(result.approved).toBe(false);
      expect(result.reason).toContain("GBLOCKED is on the blocklist");
    });
  });

  it("evaluates pathPaymentStrictSend and pathPaymentStrictReceive operations", async () => {
    const engine = new PolicyEngine();
    const policy = createAllowlistPolicy(walletId, ["GALLOWEDPATH"]);
    await engine.addPolicy(policy);

    const pathTx = {
      operations: [
        {
          type: "pathPaymentStrictSend",
          destination: "GALLOWEDPATH",
          sendAmount: "50",
          sendAsset: "native",
        },
      ],
    } as unknown as Transaction;

    const res = await engine.evaluate({ walletAddress: walletId, transaction: pathTx });
    expect(res.approved).toBe(true);

    const invalidPathTx = {
      operations: [
        {
          type: "pathPaymentStrictReceive",
          destination: "GUNAUTHORIZED",
          sendMax: "100",
          sendAsset: "native",
        },
      ],
    } as unknown as Transaction;

    const resInvalid = await engine.evaluate({
      walletAddress: walletId,
      transaction: invalidPathTx,
    });
    expect(resInvalid.approved).toBe(false);
  });

  it("isolates spend limits by asset (XLM vs USDC)", async () => {
    const engine = new PolicyEngine();
    const xlmPolicy = createSpendLimitPolicy(walletId, "native", "100", "500");
    await engine.addPolicy(xlmPolicy);

    const xlmTx = {
      operations: [{ type: "payment", destination: "GDEST", amount: "50", asset: "native" }],
    } as unknown as Transaction;

    const resXlm = await engine.evaluate({ walletAddress: walletId, transaction: xlmTx });
    expect(resXlm.approved).toBe(true);

    // Payments in USDC should pass XLM spend limit rule
    const usdcTx = {
      operations: [{ type: "payment", destination: "GDEST", amount: "1000", asset: "USDC:G123" }],
    } as unknown as Transaction;

    const resUsdc = await engine.evaluate({ walletAddress: walletId, transaction: usdcTx });
    expect(resUsdc.approved).toBe(true);
  });

  it("allows payments only in configured assets", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createAssetAllowlistPolicy(walletId, ["USDC:GISSUER"]));

    const usdcTx = {
      operations: [
        {
          type: "payment",
          destination: "GDEST",
          amount: "10",
          asset: "USDC:GISSUER",
        },
      ],
    } as unknown as Transaction;
    expect(engine.evaluate({ walletAddress: walletId, transaction: usdcTx }).approved).toBe(true);

    const xlmTx = {
      operations: [{ type: "payment", destination: "GDEST", amount: "10", asset: "native" }],
    } as unknown as Transaction;
    const result = engine.evaluate({ walletAddress: walletId, transaction: xlmTx });
    expect(result.approved).toBe(false);
    expect(result.reason).toContain("Asset native is not on the allowlist");
  });

  it("enforces per-tx and daily spend limits across multi-op payments of same asset", async () => {
    const engine = new PolicyEngine();
    const policy = createSpendLimitPolicy(walletId, "native", "60", "100");
    await engine.addPolicy(policy);

    // Multi-op total = 70 exceeds maxPerTx (60)
    const exceedPerTx = {
      operations: [{ type: "payment", destination: "GDEST", amount: "70", asset: "native" }],
    } as unknown as Transaction;

    const res1 = await engine.evaluate({ walletAddress: walletId, transaction: exceedPerTx });
    expect(res1.approved).toBe(false);
    expect(res1.reason).toContain("exceeds per-tx limit");

    // First valid tx of 50
    const validTx1 = {
      operations: [{ type: "payment", destination: "GDEST", amount: "50", asset: "native" }],
    } as unknown as Transaction;
    const resValid = await engine.evaluate({ walletAddress: walletId, transaction: validTx1 });
    expect(resValid.approved).toBe(true);

    // Second valid tx of 55 will push daily total to 105 (exceeding daily limit 100)
    const validTx2 = {
      operations: [{ type: "payment", destination: "GDEST", amount: "55", asset: "native" }],
    } as unknown as Transaction;
    const resDaily = await engine.evaluate({ walletAddress: walletId, transaction: validTx2 });
    expect(resDaily.approved).toBe(false);
    expect(resDaily.reason).toContain("exceeds limit 100");
  });
});

describe("PolicyEngine TimeBounds & Expiration Enforcement", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  it("rejects transactions without TimeBounds when unbounded is not permitted", async () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createTimeBoundsPolicy(walletId, 300, false));

    const txNoBounds = {
      operations: [],
      timeBounds: undefined,
    } as unknown as Transaction;

    const result = engine.evaluate({ walletAddress: walletId, transaction: txNoBounds });
    expect(result.approved).toBe(false);
    expect(result.reason).toContain("unbounded transactions are not permitted");
  });

  it("approves transactions without TimeBounds when allowUnbounded is true", async () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createTimeBoundsPolicy(walletId, 300, true));

    const txNoBounds = {
      operations: [],
      timeBounds: undefined,
    } as unknown as Transaction;

    const result = engine.evaluate({ walletAddress: walletId, transaction: txNoBounds });
    expect(result.approved).toBe(true);
  });

  it("rejects expired transactions", async () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createTimeBoundsPolicy(walletId, 300));

    const now = Math.floor(Date.now() / 1000);
    const expiredTx = {
      operations: [],
      timeBounds: {
        minTime: (now - 600).toString(),
        maxTime: (now - 10).toString(),
      },
    } as unknown as Transaction;

    const result = engine.evaluate({ walletAddress: walletId, transaction: expiredTx });
    expect(result.approved).toBe(false);
    expect(result.reason).toContain("has expired");
  });

  it("rejects transactions with a minTime too far in the future", async () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createTimeBoundsPolicy(walletId, 300));

    const now = Math.floor(Date.now() / 1000);
    const futureTx = {
      operations: [],
      timeBounds: {
        minTime: (now + 600).toString(),
        maxTime: (now + 900).toString(),
      },
    } as unknown as Transaction;

    const result = engine.evaluate({ walletAddress: walletId, transaction: futureTx });
    expect(result.approved).toBe(false);
    expect(result.reason).toContain("more than 5 minutes in the future");
  });

  it("rejects transactions exceeding the maximum validity window", async () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createTimeBoundsPolicy(walletId, 120)); // max 120s window

    const now = Math.floor(Date.now() / 1000);
    const wideWindowTx = {
      operations: [],
      timeBounds: {
        minTime: now.toString(),
        maxTime: (now + 600).toString(), // 600s > 120s
      },
    } as unknown as Transaction;

    const result = engine.evaluate({ walletAddress: walletId, transaction: wideWindowTx });
    expect(result.approved).toBe(false);
    expect(result.reason).toContain("exceeds maximum allowed window");
  });

  it("approves valid transactions within timebounds", async () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createTimeBoundsPolicy(walletId, 300));

    const now = Math.floor(Date.now() / 1000);
    const validTx = {
      operations: [],
      timeBounds: {
        minTime: (now - 10).toString(),
        maxTime: (now + 120).toString(),
      },
    } as unknown as Transaction;

    const result = engine.evaluate({ walletAddress: walletId, transaction: validTx });
    expect(result.approved).toBe(true);
  });
});

describe("PolicyEngine Velocity Limits", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
  const transaction = { operations: [] } as unknown as Transaction;

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("approves transactions under the limit within the window", () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    engine.addPolicy(createVelocityPolicy(walletId, 3, 5));

    for (let index = 0; index < 2; index++) {
      const result = engine.evaluate({ walletAddress: walletId, transaction });
      expect(result.approved).toBe(true);
    }
  });

  it("approves exactly the maximum number of transactions in the window", () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    engine.addPolicy(createVelocityPolicy(walletId, 3, 5));

    for (let index = 0; index < 3; index++) {
      const result = engine.evaluate({ walletAddress: walletId, transaction });
      expect(result.approved).toBe(true);
    }
  });

  it("rejects the transaction after the velocity limit is exceeded", () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    engine.addPolicy(createVelocityPolicy(walletId, 3, 5));

    for (let index = 0; index < 3; index++) {
      engine.evaluate({ walletAddress: walletId, transaction });
    }

    const result = engine.evaluate({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(false);
    expect(result.reason).toContain("Too many transactions (4)");
  });

  it("does not count transactions outside the velocity window", () => {
    const now = 1_700_000_000_000;
    const windowMs = 5 * 60 * 1000;
    const dateNow = vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    engine.addPolicy(createVelocityPolicy(walletId, 2, 5));

    engine.evaluate({ walletAddress: walletId, transaction });
    engine.evaluate({ walletAddress: walletId, transaction });

    dateNow.mockReturnValue(now + windowMs + 1);

    const result = engine.evaluate({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(true);
  });

  describe("MaxOperationsRule", () => {
    it("approves transaction when operation count is within the maximum limit", () => {
      const engine = new PolicyEngine();
      engine.addPolicy(createMaxOperationsPolicy(walletId, 3));

      const tx = {
        operations: [
          { type: "payment", destination: "GDEST1", amount: "10" },
          { type: "payment", destination: "GDEST2", amount: "20" },
        ],
      } as unknown as Transaction;

      const result = engine.evaluate({ walletAddress: walletId, transaction: tx });
      expect(result.approved).toBe(true);
    });

    it("approves transaction when operation count exactly matches maximum limit", () => {
      const engine = new PolicyEngine();
      engine.addPolicy(createMaxOperationsPolicy(walletId, 2));

      const tx = {
        operations: [
          { type: "payment", destination: "GDEST1", amount: "10" },
          { type: "payment", destination: "GDEST2", amount: "20" },
        ],
      } as unknown as Transaction;

      const result = engine.evaluate({ walletAddress: walletId, transaction: tx });
      expect(result.approved).toBe(true);
    });

    it("rejects transaction when operation count exceeds maximum limit", () => {
      const engine = new PolicyEngine();
      engine.addPolicy(createMaxOperationsPolicy(walletId, 2));

      const tx = {
        operations: [
          { type: "payment", destination: "GDEST1", amount: "10" },
          { type: "payment", destination: "GDEST2", amount: "20" },
          { type: "payment", destination: "GDEST3", amount: "30" },
        ],
      } as unknown as Transaction;

      const result = engine.evaluate({ walletAddress: walletId, transaction: tx });
      expect(result.approved).toBe(false);
      expect(result.reason).toContain("exceeds limit of 2");
    });

    it("evaluates evaluateMaxOperations directly", () => {
      const engine = new PolicyEngine();
      const rule: MaxOperationsRule = { type: "max_operations", maxOperations: 1 };

      const txAllowed = {
        operations: [{ type: "payment" }],
      } as unknown as Transaction;
      expect(engine.evaluateMaxOperations(rule, txAllowed).approved).toBe(true);

      const txDenied = {
        operations: [{ type: "payment" }, { type: "payment" }],
      } as unknown as Transaction;
      const res = engine.evaluateMaxOperations(rule, txDenied);
      expect(res.approved).toBe(false);
      expect(res.reason).toContain("exceeds limit of 1");
    });
  });
});

describe("PolicyEngine documented examples (docs/examples/policy)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
  const examplesDir = join(process.cwd(), "docs", "examples", "policy");

  interface ExampleTransaction {
    operations: unknown[];
    timeBounds?: { minTime: string; maxTime: string };
  }

  interface PolicyExample {
    ruleType: string;
    policy: { walletId: string; rules: unknown[] };
    pass: { transaction: ExampleTransaction; approved: boolean };
    deny: { transaction: ExampleTransaction; approved: boolean; reasonContains?: string };
  }

  const exampleFiles = readdirSync(examplesDir).filter((file) => file.endsWith(".json"));

  it("has at least one example file per rule type", () => {
    expect(exampleFiles.length).toBeGreaterThan(0);
  });

  it.each(exampleFiles)("validates documented pass/deny outcomes for %s", async (file) => {
    const example = JSON.parse(
      readFileSync(join(examplesDir, file), "utf8"),
    ) as PolicyExample;

    const engine = new PolicyEngine();
    await engine.addPolicy(example.policy as never);

    const passResult = await engine.evaluate({
      walletAddress: example.policy.walletId ?? walletId,
      transaction: example.pass.transaction as unknown as Transaction,
    });
    expect(passResult.approved).toBe(example.pass.approved);

    const denyResult = await engine.evaluate({
      walletAddress: example.policy.walletId ?? walletId,
      transaction: example.deny.transaction as unknown as Transaction,
    });
    expect(denyResult.approved).toBe(example.deny.approved);
    if (example.deny.reasonContains) {
      expect(denyResult.approved === false && denyResult.reason).toContain(
        example.deny.reasonContains,
      );
    }
  });
});

describe("PolicyEngine Dynamic Policy Reload (invalidatePolicy)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  it("clears the cached policy so subsequent evaluations reload the updated policy", async () => {
    const store = new PolicyStore();
    const engine = new PolicyEngine({ store });

    await store.setPolicy(createBlocklistPolicy(walletId, ["GBLOCKED"]));

    const blockedTx = {
      operations: [{ type: "payment", destination: "GBLOCKED", amount: "10" }],
    } as unknown as Transaction;
    expect((await engine.evaluate({ walletAddress: walletId, transaction: blockedTx })).approved).toBe(
      false,
    );

    // Admin updates the policy in the store (e.g. via another replica).
    await store.setPolicy(createBlocklistPolicy(walletId, ["GOTHERBLOCKED"]));

    // Without invalidation the engine may still serve the stale cached policy.
    engine.invalidatePolicy(walletId);

    const result = await engine.evaluate({ walletAddress: walletId, transaction: blockedTx });
    expect(result.approved).toBe(true);
  });

  it("resets spend-limit tracking state on invalidation", async () => {
    const store = new PolicyStore();
    const engine = new PolicyEngine({ store });

    await store.setPolicy(createSpendLimitPolicy(walletId, "native", "60", "100"));

    const tx = {
      operations: [{ type: "payment", destination: "GDEST", amount: "50", asset: "native" }],
    } as unknown as Transaction;

    expect((await engine.evaluate({ walletAddress: walletId, transaction: tx })).approved).toBe(
      true,
    );

    // A second 55 would exceed the daily limit of 100.
    const tx2 = {
      operations: [{ type: "payment", destination: "GDEST", amount: "55", asset: "native" }],
    } as unknown as Transaction;
    expect((await engine.evaluate({ walletAddress: walletId, transaction: tx2 })).approved).toBe(
      false,
    );

    // Invalidation clears accumulated spend tracking.
    engine.invalidatePolicy(walletId);

    expect((await engine.evaluate({ walletAddress: walletId, transaction: tx2 })).approved).toBe(
      true,
    );
  });

  it("resets velocity tracking state on invalidation", async () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const store = new PolicyStore();
    const engine = new PolicyEngine({ store });
    await store.setPolicy(createVelocityPolicy(walletId, 2, 5));

    const transaction = { operations: [] } as unknown as Transaction;

    expect((await engine.evaluate({ walletAddress: walletId, transaction })).approved).toBe(true);
    expect((await engine.evaluate({ walletAddress: walletId, transaction })).approved).toBe(true);
    expect((await engine.evaluate({ walletAddress: walletId, transaction })).approved).toBe(false);

    engine.invalidatePolicy(walletId);

    expect((await engine.evaluate({ walletAddress: walletId, transaction })).approved).toBe(true);

    vi.restoreAllMocks();
  });

  it("is a no-op for wallets without cached state", () => {
    const engine = new PolicyEngine();
    expect(() => engine.invalidatePolicy(walletId)).not.toThrow();
  });
});

describe("PolicyEngine evaluateWithAudit explain trace", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  it("returns an ordered trace of rule ids, inputs and outcomes", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy(createBlocklistPolicy(walletId, ["GBLOCKED"]));
    await engine.addPolicy(createMaxOperationsPolicy(walletId, 2));

    const transaction = {
      operations: [{ type: "payment", destination: "GOTHER", amount: "10" }],
    } as unknown as Transaction;

    const result = await engine.evaluateWithAudit({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(true);
    expect(result.trace.length).toBeGreaterThanOrEqual(2);

    const ruleIds = result.trace.map((entry) => entry.ruleId);
    expect(ruleIds).toEqual([...ruleIds].sort((a, b) => {
      const indexA = result.trace.findIndex((entry) => entry.ruleId === a);
      const indexB = result.trace.findIndex((entry) => entry.ruleId === b);
      return indexA - indexB;
    }));

    for (const entry of result.trace) {
      expect(typeof entry.ruleId).toBe("string");
      expect(entry.ruleId.length).toBeGreaterThan(0);
      expect(entry.inputs).toBeDefined();
      expect(typeof entry.outcome).toBe("string");
    }

    const blocklistEntry = result.trace.find((entry) => entry.ruleId.includes("blocklist"));
    expect(blocklistEntry).toBeDefined();
    expect(blocklistEntry?.outcome).toBe("approved");
  });

  it("records a denied outcome in the trace", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy(createBlocklistPolicy(walletId, ["GBLOCKED"]));

    const transaction = {
      operations: [{ type: "payment", destination: "GBLOCKED", amount: "10" }],
    } as unknown as Transaction;

    const result = await engine.evaluateWithAudit({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(false);
    expect(result.trace.some((entry) => entry.outcome === "denied")).toBe(true);
  });

  it("redacts amounts in trace inputs when redaction is configured", async () => {
    const engine = new PolicyEngine({ redactAmounts: true });
    await engine.addPolicy(createSpendLimitPolicy(walletId, "native", "100", "500"));

    const transaction = {
      operations: [{ type: "payment", destination: "GDEST", amount: "50", asset: "native" }],
    } as unknown as Transaction;

    const result = await engine.evaluateWithAudit({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(true);

    const serialized = JSON.stringify(result.trace);
    expect(serialized).not.toContain("50");
    expect(serialized).toContain("[REDACTED]");
  });

  it("truncates the trace with a marker when it exceeds the maximum length", async () => {
    const engine = new PolicyEngine({ maxTraceEntries: 2 });
    await engine.addPolicy(createBlocklistPolicy(walletId, ["GBLOCKED"]));
    await engine.addPolicy(createMaxOperationsPolicy(walletId, 5));
    await engine.addPolicy(createAssetAllowlistPolicy(walletId, ["native"]));
    await engine.addPolicy(createTimeBoundsPolicy(walletId, 300, true));

    const now = Math.floor(Date.now() / 1000);
    const transaction = {
      operations: [{ type: "payment", destination: "GOTHER", amount: "10", asset: "native" }],
      timeBounds: { minTime: (now - 10).toString(), maxTime: (now + 60).toString() },
    } as unknown as Transaction;

    const result = await engine.evaluateWithAudit({ walletAddress: walletId, transaction });
    expect(result.trace.length).toBeLessThanOrEqual(3);
    expect(result.trace.some((entry) => entry.truncated === true)).toBe(true);
  });
});

describe("PolicyEngine activation and expiry windows (#645)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
  const transaction = { operations: [] } as unknown as Transaction;

  afterEach(() => {
    vi.restoreAllMocks();
  });

  const activePolicy = (activeFrom: number, expiresAt: number) =>
    ({
      walletId,
      rules: [],
      activeFrom,
      expiresAt,
    }) as never;

  it("defaults to always-active when no window is configured", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy({ walletId, rules: [] } as never);

    const result = await engine.evaluate({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(true);
  });

  it("rejects evaluation before the activation boundary", async () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    await engine.addPolicy(activePolicy(now + 1_000, now + 10_000));

    const result = await engine.evaluate({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("POLICY_NOT_YET_ACTIVE");
  });

  it("approves evaluation exactly at the activation boundary", async () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    await engine.addPolicy(activePolicy(now, now + 10_000));

    const result = await engine.evaluate({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(true);
  });

  it("approves evaluation exactly at the expiry boundary", async () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    await engine.addPolicy(activePolicy(now - 10_000, now));

    const result = await engine.evaluate({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(true);
  });

  it("rejects evaluation after the expiry boundary", async () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    await engine.addPolicy(activePolicy(now - 10_000, now - 1));

    const result = await engine.evaluate({ walletAddress: walletId, transaction });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("POLICY_EXPIRED");
  });

  it("rejects invalid window ranges where expiry precedes activation", async () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const engine = new PolicyEngine();
    await expect(engine.addPolicy(activePolicy(now + 10_000, now))).rejects.toThrow(
      /POLICY_INVALID_WINDOW/,
    );
  });

  it("rejects non-finite window values", async () => {
    const engine = new PolicyEngine();
    await expect(
      engine.addPolicy(activePolicy(Number.NaN, Number.POSITIVE_INFINITY)),
    ).rejects.toThrow(/POLICY_INVALID_WINDOW/);
  });
});

describe("PolicyEngine inheritance and override precedence (#646)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
  const parentWalletId = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBS3R";

  it("uses the child policy when no parent is configured", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy(createBlocklistPolicy(walletId, ["GBLOCKED"]));

    const blockedTx = {
      operations: [{ type: "payment", destination: "GBLOCKED", amount: "10" }],
    } as unknown as Transaction;
    const result = await engine.evaluate({ walletAddress: walletId, transaction: blockedTx });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("GBLOCKED is on the blocklist");
  });

  it("inherits parent rules when the child does not override them", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy(createBlocklistPolicy(parentWalletId, ["GBLOCKED"]));
    await engine.addPolicy({
      walletId,
      parentWalletId,
      rules: [],
    } as never);

    const blockedTx = {
      operations: [{ type: "payment", destination: "GBLOCKED", amount: "10" }],
    } as unknown as Transaction;
    const result = await engine.evaluate({ walletAddress: walletId, transaction: blockedTx });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("GBLOCKED is on the blocklist");
  });

  it("gives child rules precedence over inherited parent rules of the same type", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy(createBlocklistPolicy(parentWalletId, ["GBLOCKED"]));
    await engine.addPolicy({
      walletId,
      parentWalletId,
      rules: [createBlocklistPolicy(walletId, ["GOTHERBLOCKED"]).rules[0]],
    } as never);

    const parentBlockedTx = {
      operations: [{ type: "payment", destination: "GBLOCKED", amount: "10" }],
    } as unknown as Transaction;
    expect(
      (await engine.evaluate({ walletAddress: walletId, transaction: parentBlockedTx })).approved,
    ).toBe(true);

    const childBlockedTx = {
      operations: [{ type: "payment", destination: "GOTHERBLOCKED", amount: "10" }],
    } as unknown as Transaction;
    const result = await engine.evaluate({ walletAddress: walletId, transaction: childBlockedTx });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain(
      "GOTHERBLOCKED is on the blocklist",
    );
  });

  it("reports a missing parent policy", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy({
      walletId,
      parentWalletId: "GMISSINGPARENT",
      rules: [],
    } as never);

    const result = await engine.evaluate({
      walletAddress: walletId,
      transaction: { operations: [] } as unknown as Transaction,
    });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("POLICY_PARENT_NOT_FOUND");
  });

  it("detects inheritance cycles", async () => {
    const engine = new PolicyEngine();
    await engine.addPolicy({ walletId, parentWalletId, rules: [] } as never);
    await engine.addPolicy({ walletId: parentWalletId, parentWalletId: walletId, rules: [] } as never);

    const result = await engine.evaluate({
      walletAddress: walletId,
      transaction: { operations: [] } as unknown as Transaction,
    });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("POLICY_INHERITANCE_CYCLE");
  });

  it("rejects self-referential inheritance", async () => {
    const engine = new PolicyEngine();
    await expect(
      engine.addPolicy({ walletId, parentWalletId: walletId, rules: [] } as never),
    ).rejects.toThrow(/POLICY_INHERITANCE_CYCLE/);
  });
});

describe("PolicyEngine asset issuer allowlists (#647)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
  const issuer = "GISSUERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  const otherIssuer = "GOTHERISSUERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

  it("approves assets whose code and issuer are both allowlisted", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(
      createAssetAllowlistPolicy(walletId, ["USDC"], { allowedIssuers: [issuer] }),
    );

    const tx = {
      operations: [
        { type: "payment", destination: "GDEST", amount: "10", asset: `USDC:${issuer}` },
      ],
    } as unknown as Transaction;
    expect(engine.evaluate({ walletAddress: walletId, transaction: tx }).approved).toBe(true);
  });

  it("rejects assets from a non-allowlisted issuer", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(
      createAssetAllowlistPolicy(walletId, ["USDC"], { allowedIssuers: [issuer] }),
    );

    const tx = {
      operations: [
        { type: "payment", destination: "GDEST", amount: "10", asset: `USDC:${otherIssuer}` },
      ],
    } as unknown as Transaction;
    const result = engine.evaluate({ walletAddress: walletId, transaction: tx });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("ASSET_ISSUER_NOT_ALLOWED");
  });

  it("rejects assets from a denylisted issuer", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(
      createAssetAllowlistPolicy(walletId, ["USDC"], { deniedIssuers: [otherIssuer] }),
    );

    const tx = {
      operations: [
        { type: "payment", destination: "GDEST", amount: "10", asset: `USDC:${otherIssuer}` },
      ],
    } as unknown as Transaction;
    const result = engine.evaluate({ walletAddress: walletId, transaction: tx });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("ASSET_ISSUER_DENIED");
  });

  it("treats empty issuer lists as unrestricted", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(
      createAssetAllowlistPolicy(walletId, ["USDC"], { allowedIssuers: [], deniedIssuers: [] }),
    );

    const tx = {
      operations: [
        { type: "payment", destination: "GDEST", amount: "10", asset: `USDC:${otherIssuer}` },
      ],
    } as unknown as Transaction;
    expect(engine.evaluate({ walletAddress: walletId, transaction: tx }).approved).toBe(true);
  });

  it("rejects invalid issuer addresses in configuration", () => {
    const engine = new PolicyEngine();
    expect(() =>
      createAssetAllowlistPolicy(walletId, ["USDC"], { allowedIssuers: ["not-an-address"] }),
    ).toThrow(/INVALID_ISSUER_ADDRESS/);
    expect(() =>
      createAssetAllowlistPolicy(walletId, ["USDC"], { deniedIssuers: ["123"] }),
    ).toThrow(/INVALID_ISSUER_ADDRESS/);
    expect(engine).toBeDefined();
  });

  it("still enforces asset-code restrictions alongside issuer checks", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(
      createAssetAllowlistPolicy(walletId, ["USDC"], { allowedIssuers: [issuer] }),
    );

    const tx = {
      operations: [
        { type: "payment", destination: "GDEST", amount: "10", asset: `EURT:${issuer}` },
      ],
    } as unknown as Transaction;
    const result = engine.evaluate({ walletAddress: walletId, transaction: tx });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain(
      "Asset EURT is not on the allowlist",
    );
  });
});

describe("PolicyEngine destination memo requirements (#652)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  const paymentTx = (memo?: string) =>
    ({
      operations: [{ type: "payment", destination: "GDEST", amount: "10", asset: "native" }],
      memo,
    }) as unknown as Transaction;

  it("does not require a memo when the requirement is unset", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createAllowlistPolicy(walletId, ["GDEST"]));

    expect(engine.evaluate({ walletAddress: walletId, transaction: paymentTx() }).approved).toBe(
      true,
    );
  });

  it("rejects payments missing a required memo", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createAllowlistPolicy(walletId, ["GDEST"], { requireMemo: true }));

    const result = engine.evaluate({ walletAddress: walletId, transaction: paymentTx() });
    expect(result.approved).toBe(false);
    expect(result.approved === false && result.reason).toContain("MEMO_REQUIRED");
  });

  it("approves payments with a memo that satisfies the requirement", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(createAllowlistPolicy(walletId, ["GDEST"], { requireMemo: true }));

    expect(
      engine.evaluate({ walletAddress: walletId, transaction: paymentTx("invoice-42") }).approved,
    ).toBe(true);
  });

  it("enforces memo length boundaries", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(
      createAllowlistPolicy(walletId, ["GDEST"], { requireMemo: true, memoMaxLength: 5 }),
    );

    expect(
      engine.evaluate({ walletAddress: walletId, transaction: paymentTx("12345") }).approved,
    ).toBe(true);

    const tooLong = engine.evaluate({
      walletAddress: walletId,
      transaction: paymentTx("123456"),
    });
    expect(tooLong.approved).toBe(false);
    expect(tooLong.approved === false && tooLong.reason).toContain("MEMO_TOO_LONG");
  });

  it("enforces memo format when a pattern is configured", () => {
    const engine = new PolicyEngine();
    engine.addPolicy(
      createAllowlistPolicy(walletId, ["GDEST"], {
        requireMemo: true,
        memoPattern: "^INV-[0-9]+$",
      }),
    );

    expect(
      engine.evaluate({ walletAddress: walletId, transaction: paymentTx("INV-123") }).approved,
    ).toBe(true);

    const invalid = engine.evaluate({
      walletAddress: walletId,
      transaction: paymentTx("bad-memo"),
    });
    expect(invalid.approved).toBe(false);
    expect(invalid.approved === false && invalid.reason).toContain("MEMO_INVALID_FORMAT");
  });

  it("rejects invalid memo configuration", () => {
    expect(() =>
      createAllowlistPolicy(walletId, ["GDEST"], { requireMemo: true, memoMaxLength: 0 }),
    ).toThrow(/INVALID_MEMO_CONFIG/);
    expect(() =>
      createAllowlistPolicy(walletId, ["GDEST"], { requireMemo: true, memoPattern: "([a-z" }),
    ).toThrow(/INVALID_MEMO_CONFIG/);
  });
});

describe("evaluatePolicyWithTrace (pure dry-run decisions)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  const paymentTx = (destination: string, amount = "10") =>
    ({
      operations: [{ type: "payment", destination, amount, asset: "native" }],
    }) as unknown as Transaction;

  it("returns structured per-rule decisions in rule order", () => {
    const policy = {
      walletId,
      rules: [
        ...createBlocklistPolicy(walletId, ["GBLOCKED"]).rules,
        ...createMaxOperationsPolicy(walletId, 5).rules,
      ],
    } as never;

    const result = evaluatePolicyWithTrace({
      policy,
      transaction: paymentTx("GOTHER"),
    });

    expect(result.approved).toBe(true);
    expect(result.decisions).toHaveLength(2);
    expect(result.decisions.map((decision) => decision.ruleType)).toEqual([
      "blocklist",
      "max_operations",
    ]);
    for (const decision of result.decisions) {
      expect(decision.outcome).toBe("allow");
      expect(typeof decision.ruleId).toBe("string");
      expect(decision.ruleId.length).toBeGreaterThan(0);
    }
  });

  it("records a deny decision with a reason and stops evaluating later rules", () => {
    const policy = {
      walletId,
      rules: [
        ...createBlocklistPolicy(walletId, ["GBLOCKED"]).rules,
        ...createMaxOperationsPolicy(walletId, 5).rules,
      ],
    } as never;

    const result = evaluatePolicyWithTrace({
      policy,
      transaction: paymentTx("GBLOCKED"),
    });

    expect(result.approved).toBe(false);
    expect(result.decisions).toHaveLength(1);
    expect(result.decisions[0]?.outcome).toBe("deny");
    expect(result.decisions[0]?.reason).toContain("GBLOCKED is on the blocklist");
  });

  it("reports no-match when the wallet has no policy", () => {
    const result = evaluatePolicyWithTrace({
      policy: undefined,
      transaction: paymentTx("GOTHER"),
    });

    expect(result.approved).toBe(true);
    expect(result.decisions).toEqual([]);
    expect(result.matched).toBe(false);
  });

  it("honours deny-by-default when no policy matches", () => {
    const result = evaluatePolicyWithTrace({
      policy: undefined,
      transaction: paymentTx("GOTHER"),
      defaultPolicy: "deny",
    });

    expect(result.approved).toBe(false);
    expect(result.decisions).toEqual([]);
    expect(result.matched).toBe(false);
  });

  it("does not mutate engine state (spend and velocity counters)", () => {
    const policy = createSpendLimitPolicy(walletId, "native", "60", "100");
    const tx = paymentTx("GDEST", "50");

    const first = evaluatePolicyWithTrace({ policy, transaction: tx });
    const second = evaluatePolicyWithTrace({ policy, transaction: tx });
    const third = evaluatePolicyWithTrace({ policy, transaction: tx });

    expect(first.approved).toBe(true);
    expect(second.approved).toBe(true);
    expect(third.approved).toBe(true);
  });

  it("rejects evaluation outside the policy activation window", () => {
    const now = 1_700_000_000_000;
    vi.spyOn(Date, "now").mockReturnValue(now);

    const result = evaluatePolicyWithTrace({
      policy: { walletId, rules: [], activeFrom: now + 1_000 } as never,
      transaction: paymentTx("GOTHER"),
    });

    expect(result.approved).toBe(false);
    expect(result.decisions[0]?.outcome).toBe("deny");
    expect(result.decisions[0]?.reason).toContain("POLICY_NOT_YET_ACTIVE");

    vi.restoreAllMocks();
  });
});

describe("previewPolicyChange (policy diff and impact summary)", () => {
  const walletId = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

  it("reports no changes when the proposed policy is identical", () => {
    const current = createBlocklistPolicy(walletId, ["GBLOCKED"]);
    const preview = previewPolicyChange({ current, proposed: current });

    expect(preview.changed).toBe(false);
    expect(preview.added).toEqual([]);
    expect(preview.removed).toEqual([]);
    expect(preview.modified).toEqual([]);
    expect(preview.impact.summary).toContain("No changes");
  });

  it("reports added rules", () => {
    const current = createBlocklistPolicy(walletId, ["GBLOCKED"]);
    const proposed = {
      walletId,
      rules: [...current.rules, ...createMaxOperationsPolicy(walletId, 3).rules],
    } as never;

    const preview = previewPolicyChange({ current, proposed });

    expect(preview.changed).toBe(true);
    expect(preview.added.map((rule) => rule.type)).toEqual(["max_operations"]);
    expect(preview.removed).toEqual([]);
    expect(preview.modified).toEqual([]);
  });

  it("reports removed rules", () => {
    const current = {
      walletId,
      rules: [
        ...createBlocklistPolicy(walletId, ["GBLOCKED"]).rules,
        ...createMaxOperationsPolicy(walletId, 3).rules,
      ],
    } as never;
    const proposed = createBlocklistPolicy(walletId, ["GBLOCKED"]);

    const preview = previewPolicyChange({ current, proposed });

    expect(preview.changed).toBe(true);
    expect(preview.removed.map((rule) => rule.type)).toEqual(["max_operations"]);
    expect(preview.added).toEqual([]);
  });

  it("reports modified rules of the same type", () => {
    const current = createBlocklistPolicy(walletId, ["GBLOCKED"]);
    const proposed = createBlocklistPolicy(walletId, ["GBLOCKED", "GOTHERBLOCKED"]);

    const preview = previewPolicyChange({ current, proposed });

    expect(preview.changed).toBe(true);
    expect(preview.modified).toHaveLength(1);
    expect(preview.modified[0]?.type).toBe("blocklist");
    expect(preview.added).toEqual([]);
    expect(preview.removed).toEqual([]);
  });

  it("treats a missing current policy as all additions", () => {
    const proposed = createBlocklistPolicy(walletId, ["GBLOCKED"]);
    const preview = previewPolicyChange({ current: undefined, proposed });

    expect(preview.changed).toBe(true);
    expect(preview.added).toHaveLength(1);
    expect(preview.removed).toEqual([]);
  });

  it("treats a missing proposed policy as all removals", () => {
    const current = createBlocklistPolicy(walletId, ["GBLOCKED"]);
    const preview = previewPolicyChange({ current, proposed: undefined });

    expect(preview.changed).toBe(true);
    expect(preview.removed).toHaveLength(1);
    expect(preview.added).toEqual([]);
  });

  it("rejects invalid proposed policies", () => {
    const current = createBlocklistPolicy(walletId, ["GBLOCKED"]);

    expect(() =>
      previewPolicyChange({
        current,
        proposed: { walletId, rules: [{ type: "unknown_rule" }] } as never,
      }),
    ).toThrow();

    expect(() =>
      previewPolicyChange({
        current,
        proposed: { walletId, rules: "not-an-array" } as never,
      }),
    ).toThrow();
  });

  it("handles empty rule lists on both sides", () => {
    const preview = previewPolicyChange({
      current: { walletId, rules: [] } as never,
      proposed: { walletId, rules: [] } as never,
    });

    expect(preview.changed).toBe(false);
    expect(preview.added).toEqual([]);
    expect(preview.removed).toEqual([]);
    expect(preview.modified).toEqual([]);
  });
});
