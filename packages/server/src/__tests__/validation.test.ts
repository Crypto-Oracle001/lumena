import { describe, it, expect } from "vitest";
import {
  CosignRequestSchema,
  FeeBumpRequestSchema,
  MAX_TRANSACTION_OPERATIONS,
  PolicyRequestSchema,
  WalletPatchSchema,
} from "../validation.js";

describe("validation schemas", () => {
  const VALID_TX_HASH = "a".repeat(64);
  const VALID_NETWORK_PASSPHRASE = "Test SDF Network ; September 2015";

  it("validates valid cosign requests", () => {
    const valid = {
      xdr: "AAAA...",
      walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      transactionHash: VALID_TX_HASH,
      networkPassphrase: VALID_NETWORK_PASSPHRASE,
    };
    const result = CosignRequestSchema.safeParse(valid);
    expect(result.success).toBe(true);
  });

  it("rejects invalid cosign requests", () => {
    const invalid = { xdr: "" };
    const result = CosignRequestSchema.safeParse(invalid);
    expect(result.success).toBe(false);
  });

  it("rejects cosign requests missing transactionHash", () => {
    const result = CosignRequestSchema.safeParse({
      xdr: "AAAA...",
      walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      networkPassphrase: VALID_NETWORK_PASSPHRASE,
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.flatten().fieldErrors.transactionHash).toBeDefined();
    }
  });

  it("rejects cosign requests missing networkPassphrase", () => {
    const result = CosignRequestSchema.safeParse({
      xdr: "AAAA...",
      walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      transactionHash: VALID_TX_HASH,
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.flatten().fieldErrors.networkPassphrase).toBeDefined();
    }
  });

  it("rejects cosign requests with a malformed transactionHash", () => {
    const result = CosignRequestSchema.safeParse({
      xdr: "AAAA...",
      walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      transactionHash: "not-a-hash",
      networkPassphrase: VALID_NETWORK_PASSPHRASE,
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.flatten().fieldErrors.transactionHash).toBeDefined();
    }
  });

  it("rejects cosign requests with an empty networkPassphrase", () => {
    const result = CosignRequestSchema.safeParse({
      xdr: "AAAA...",
      walletAddress: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      transactionHash: VALID_TX_HASH,
      networkPassphrase: "",
    });
    expect(result.success).toBe(false);
  });

  it("rejects cosign requests with invalid Stellar public key", () => {
    const invalidAddress = {
      xdr: "AAAA...",
      walletAddress: "not-a-valid-stellar-address",
      transactionHash: VALID_TX_HASH,
      networkPassphrase: VALID_NETWORK_PASSPHRASE,
    };
    const result = CosignRequestSchema.safeParse(invalidAddress);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.flatten().fieldErrors.walletAddress).toContain(
        "walletAddress must be a valid Stellar public key",
      );
    }
  });

  it("rejects cosign requests with malformed public key starting with G", () => {
    const invalidAddress = {
      xdr: "AAAA...",
      walletAddress: "GBADCHECKSUMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      transactionHash: VALID_TX_HASH,
      networkPassphrase: VALID_NETWORK_PASSPHRASE,
    };
    const result = CosignRequestSchema.safeParse(invalidAddress);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.flatten().fieldErrors.walletAddress).toContain(
        "walletAddress must be a valid Stellar public key",
      );
    }
  });

  it("validates valid fee bump requests", () => {
    const valid = { xdr: "AAAA..." };
    const result = FeeBumpRequestSchema.safeParse(valid);
    expect(result.success).toBe(true);
  });

  it("accepts fee bump requests at the maximum operation count boundary", () => {
    const result = FeeBumpRequestSchema.safeParse({
      xdr: "AAAA...",
      operationCount: MAX_TRANSACTION_OPERATIONS,
    });
    expect(result.success).toBe(true);
  });

  it("rejects fee bump requests exceeding the maximum operation count", () => {
    const result = FeeBumpRequestSchema.safeParse({
      xdr: "AAAA...",
      operationCount: MAX_TRANSACTION_OPERATIONS + 1,
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.flatten().fieldErrors.operationCount).toBeDefined();
    }
  });

  it("rejects fee bump requests with a non-positive operation count", () => {
    const result = FeeBumpRequestSchema.safeParse({
      xdr: "AAAA...",
      operationCount: 0,
    });
    expect(result.success).toBe(false);
  });

  it("rejects fee bump requests with a non-integer operation count", () => {
    const result = FeeBumpRequestSchema.safeParse({
      xdr: "AAAA...",
      operationCount: 1.5,
    });
    expect(result.success).toBe(false);
  });

  it("validates policy requests", () => {
    const valid = {
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "spend_limit",
          asset: "native",
          maxPerTx: "100",
          maxDaily: "500",
        },
      ],
    };
    const result = PolicyRequestSchema.safeParse(valid);
    expect(result.success).toBe(true);
  });

  it("validates blocklist policy rules", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "blocklist",
          destinations: ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"],
        },
      ],
    });
    expect(result.success).toBe(true);
  });

  it("validates asset allowlist policy rules", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [{ type: "asset_allowlist", assets: ["native", "USDC:GISSUER"] }],
    });
    expect(result.success).toBe(true);
  });

  it("validates policy activation and expiry windows", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [],
      activationAt: "2025-01-01T00:00:00.000Z",
      expiresAt: "2025-12-31T23:59:59.000Z",
    });
    expect(result.success).toBe(true);
  });

  it("rejects invalid activation timestamps", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [],
      activationAt: "not-a-timestamp",
    });
    expect(result.success).toBe(false);
  });

  it("rejects invalid expiry timestamps", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [],
      expiresAt: "not-a-timestamp",
    });
    expect(result.success).toBe(false);
  });

  it("rejects expiry timestamps that precede activation timestamps", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [],
      activationAt: "2025-06-01T00:00:00.000Z",
      expiresAt: "2025-01-01T00:00:00.000Z",
    });
    expect(result.success).toBe(false);
  });

  it("accepts equal activation and expiry timestamps at the boundary", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [],
      activationAt: "2025-06-01T00:00:00.000Z",
      expiresAt: "2025-06-01T00:00:00.000Z",
    });
    expect(result.success).toBe(true);
  });

  it("validates policy inheritance with parentId and overrides", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      parentId: "policy-parent-1",
      overrides: { spend_limit: { maxPerTx: "50" } },
      rules: [],
    });
    expect(result.success).toBe(true);
  });

  it("rejects an empty parentId", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      parentId: "",
      rules: [],
    });
    expect(result.success).toBe(false);
  });

  it("rejects non-object overrides", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      overrides: "invalid",
      rules: [],
    });
    expect(result.success).toBe(false);
  });

  it("validates asset issuer allowlist and denylist addresses", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "asset_allowlist",
          assets: ["native"],
          issuerAllowlist: ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"],
          issuerDenylist: ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"],
        },
      ],
    });
    expect(result.success).toBe(true);
  });

  it("rejects invalid issuer allowlist addresses", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "asset_allowlist",
          assets: ["native"],
          issuerAllowlist: ["not-a-valid-stellar-address"],
        },
      ],
    });
    expect(result.success).toBe(false);
  });

  it("rejects invalid issuer denylist addresses", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "asset_allowlist",
          assets: ["native"],
          issuerDenylist: ["not-a-valid-stellar-address"],
        },
      ],
    });
    expect(result.success).toBe(false);
  });

  it("validates destination memo requirements on payment policies", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "payment",
          memoRequirement: { required: true, maxLength: 28 },
        },
      ],
    });
    expect(result.success).toBe(true);
  });

  it("accepts memo requirement at the maximum length boundary", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "payment",
          memoRequirement: { required: true, maxLength: 28 },
        },
      ],
    });
    expect(result.success).toBe(true);
  });

  it("rejects memo requirement exceeding the maximum length", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "payment",
          memoRequirement: { required: true, maxLength: 29 },
        },
      ],
    });
    expect(result.success).toBe(false);
  });

  it("rejects memo requirement with a non-positive maxLength", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "payment",
          memoRequirement: { required: true, maxLength: 0 },
        },
      ],
    });
    expect(result.success).toBe(false);
  });

  it("rejects memo requirement with a non-boolean required flag", () => {
    const result = PolicyRequestSchema.safeParse({
      walletId: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      rules: [
        {
          type: "payment",
          memoRequirement: { required: "yes", maxLength: 28 },
        },
      ],
    });
    expect(result.success).toBe(false);
  });
});

describe("WalletPatchSchema", () => {
  it("accepts a valid patch payload", () => {
    const result = WalletPatchSchema.safeParse({
      label: "Treasury",
      tags: ["ops", "hot"],
      metadata: { ownerContact: "ops@example.com" },
    });
    expect(result.success).toBe(true);
  });

  it("accepts label at the maximum length", () => {
    const result = WalletPatchSchema.safeParse({ label: "a".repeat(64) });
    expect(result.success).toBe(true);
  });

  it("rejects label exceeding the maximum length", () => {
    const result = WalletPatchSchema.safeParse({ label: "a".repeat(65) });
    expect(result.success).toBe(false);
  });

  it("accepts the maximum number of tags", () => {
    const tags = Array.from({ length: 20 }, (_, i) => `tag-${i}`);
    const result = WalletPatchSchema.safeParse({ tags });
    expect(result.success).toBe(true);
  });

  it("rejects too many tags", () => {
    const tags = Array.from({ length: 21 }, (_, i) => `tag-${i}`);
    const result = WalletPatchSchema.safeParse({ tags });
    expect(result.success).toBe(false);
  });

  it("rejects tags exceeding the maximum length", () => {
    const result = WalletPatchSchema.safeParse({ tags: ["a".repeat(33)] });
    expect(result.success).toBe(false);
  });

  it("rejects metadata exceeding the byte-size limit", () => {
    const result = WalletPatchSchema.safeParse({
      metadata: { blob: "x".repeat(4097) },
    });
    expect(result.success).toBe(false);
  });

  it("rejects an empty patch payload", () => {
    const result = WalletPatchSchema.safeParse({});
    expect(result.success).toBe(false);
  });
});
