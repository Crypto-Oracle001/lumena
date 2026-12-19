import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Keypair } from "@stellar/stellar-sdk";
import { createServer, type ServerResult } from "../server.js";
import { EnvSigner } from "../signers/EnvSigner.js";
import { signRoleToken, type Role } from "../middleware/rbac.js";

describe("Policy API", () => {
  let serverResult: ServerResult;
  let baseUrl: string;
  let jwtSecret: string;

  const tokenFor = (role: Role, actorId = `${role}-actor`): string =>
    signRoleToken({ sub: actorId, role }, jwtSecret);

  const authHeaders = (role: Role, actorId?: string): Record<string, string> => ({
    "Content-Type": "application/json",
    Authorization: `Bearer ${tokenFor(role, actorId)}`,
  });

  beforeAll(async () => {
    const cosignerKeypair = Keypair.random();
    const feePayerKeypair = Keypair.random();
    jwtSecret = "policy-api-test-secret";
    serverResult = createServer({
      port: 0,
      network: "local",
      cosignerSigner: new EnvSigner(cosignerKeypair.secret()),
      feePayerSigner: new EnvSigner(feePayerKeypair.secret()),
      jwtSecret,
    });
    await new Promise<void>((resolve) => serverResult.server.once("listening", resolve));
    const address = serverResult.server.address();
    if (!address || typeof address === "string") {
      throw new Error("Policy API test server did not bind to a TCP port");
    }
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    serverResult.sponsorMonitorService.stop();
    await new Promise<void>((resolve) => serverResult.server.close(() => resolve()));
  });

  it("updates an existing policy with PUT without changing its identity", async () => {
    const walletId = Keypair.random().publicKey();
    const initialRules = [{ type: "max_operations", maxOperations: 2 }];
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId, rules: initialRules }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();

    expect(createdPolicy.version).toBe(1);

    const updatedRules = [{ type: "max_operations", maxOperations: 5 }];
    const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({ walletId, rules: updatedRules }),
    });

    expect(updateResponse.status).toBe(200);
    expect(updateResponse.headers.get("etag")).toBe("2");
    const updatedPolicy = await updateResponse.json();
    expect(updatedPolicy).toMatchObject({
      id: createdPolicy.id,
      walletId,
      rules: updatedRules,
      createdAt: createdPolicy.createdAt,
      version: 2,
    });

    const duplicateResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId, rules: initialRules }),
    });
    expect(duplicateResponse.status).toBe(409);
  });

  it("requires an existing policy and matching URL walletId for PUT", async () => {
    const walletId = Keypair.random().publicKey();
    const missingResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(missingResponse.status).toBe(404);

    const existingWalletId = Keypair.random().publicKey();
    await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: existingWalletId,
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });

    const mismatchResponse = await fetch(`${baseUrl}/policy/${existingWalletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 3 }],
      }),
    });
    expect(mismatchResponse.status).toBe(400);
  });

  it("detects concurrent update conflicts via If-Match versioning", async () => {
    const walletId = Keypair.random().publicKey();
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();
    expect(createdPolicy.version).toBe(1);

    const firstUpdate = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 5 }],
      }),
    });
    expect(firstUpdate.status).toBe(200);
    expect(firstUpdate.headers.get("etag")).toBe("2");
    const firstUpdatedPolicy = await firstUpdate.json();
    expect(firstUpdatedPolicy.version).toBe(2);

    const staleUpdate = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 10 }],
      }),
    });
    expect(staleUpdate.status).toBe(412);
    const staleError = await staleUpdate.json();
    expect(staleError.error).toMatch(/version/i);

    const missingIfMatch = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 10 }],
      }),
    });
    expect(missingIfMatch.status).toBe(412);
    const missingError = await missingIfMatch.json();
    expect(missingError.error).toMatch(/If-Match/i);
  });

  it("rejects unauthenticated policy creation with 401", async () => {
    const response = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(response.status).toBe(401);
  });

  it("forbids auditor from creating a policy and records the attempt", async () => {
    const actorId = "auditor-1";
    const response = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("auditor", actorId),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(response.status).toBe(403);

    const auditLog = serverResult.auditLogger.getEntries();
    const entry = auditLog.find(
      (record) =>
        record.actorId === actorId &&
        record.action === "policy:create" &&
        record.outcome === "denied",
    );
    expect(entry).toBeDefined();
    expect(entry?.role).toBe("auditor");
    expect(typeof entry?.timestamp).toBe("string");
    expect(Number.isNaN(Date.parse(entry!.timestamp))).toBe(false);
  });

  it("allows auditor to read policies", async () => {
    const response = await fetch(`${baseUrl}/policy`, {
      method: "GET",
      headers: authHeaders("auditor"),
    });
    expect(response.status).toBe(200);
  });

  it("allows operator to update a policy but not create one", async () => {
    const walletId = Keypair.random().publicKey();
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(createResponse.status).toBe(201);

    const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("operator"), "If-Match": "1" },
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 4 }],
      }),
    });
    expect(updateResponse.status).toBe(200);

    const forbiddenCreate = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("operator"),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(forbiddenCreate.status).toBe(403);
  });

  it("forbids operator from admin-only routes", async () => {
    const response = await fetch(`${baseUrl}/wallets`, {
      method: "GET",
      headers: authHeaders("operator"),
    });
    expect(response.status).toBe(403);
  });

  it("grants admin full access and logs allowed actions with actor and timestamp", async () => {
    const actorId = "admin-1";
    const response = await fetch(`${baseUrl}/wallets`, {
      method: "GET",
      headers: authHeaders("admin", actorId),
    });
    expect(response.status).toBe(200);

    const entry = serverResult.auditLogger
      .getEntries()
      .find(
        (record) =>
          record.actorId === actorId &&
          record.action === "wallets:list" &&
          record.outcome === "allowed",
      );
    expect(entry).toBeDefined();
    expect(entry?.role).toBe("admin");
    expect(typeof entry?.timestamp).toBe("string");
    expect(Number.isNaN(Date.parse(entry!.timestamp))).toBe(false);
  });

  it("evaluates a transaction against the policy without mutating state", async () => {
    const walletId = Keypair.random().publicKey();
    const rules = [
      { type: "max_operations", maxOperations: 2 },
      { type: "velocity_limit", maxAmount: "100", windowSeconds: 3600 },
    ];
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId, rules }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();

    const xdr = "AAAAAgAAAAB-evaluate-dry-run-xdr";
    const evaluate = async () => {
      const response = await fetch(`${baseUrl}/policy/${walletId}/evaluate`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({ xdr }),
      });
      expect(response.status).toBe(200);
      return response.json();
    };

    const first = await evaluate();
    expect(first).toHaveProperty("decision");
    expect(Array.isArray(first.matchedRules)).toBe(true);

    const second = await evaluate();
    expect(second.decision).toBe(first.decision);
    expect(second.matchedRules).toEqual(first.matchedRules);
    expect(second.velocity).toEqual(first.velocity);

    const velocityRecords = await fetch(
      `${baseUrl}/policy/${walletId}/velocity`,
      { headers: authHeaders("admin") },
    );
    if (velocityRecords.status === 200) {
      const body = await velocityRecords.json();
      const records = Array.isArray(body) ? body : body.records ?? [];
      expect(records).toHaveLength(0);
    }

    const policyAfter = await fetch(`${baseUrl}/policy/${walletId}`, {
      headers: authHeaders("admin"),
    });
    expect(policyAfter.status).toBe(200);
    const policyAfterBody = await policyAfter.json();
    expect(policyAfterBody.version).toBe(createdPolicy.version);
    expect(policyAfterBody.rules).toEqual(rules);
  });

  it("returns a version per policy change and supports rollback", async () => {
    const walletId = Keypair.random().publicKey();
    const v1Rules = [{ type: "max_operations", maxOperations: 2 }];
    const v2Rules = [{ type: "max_operations", maxOperations: 5 }];

    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId, rules: v1Rules }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();

    const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({ walletId, rules: v2Rules }),
    });
    expect(updateResponse.status).toBe(200);

    const versionsResponse = await fetch(
      `${baseUrl}/policy/${createdPolicy.id}/versions`,
      { headers: authHeaders("admin") },
    );
    expect(versionsResponse.status).toBe(200);
    const versionsBody = await versionsResponse.json();
    const versions = Array.isArray(versionsBody)
      ? versionsBody
      : versionsBody.versions ?? [];
    expect(versions).toHaveLength(2);
    expect(versions.map((v: { version: number }) => v.version)).toEqual([1, 2]);
    expect(versions[0].rules).toEqual(v1Rules);
    expect(versions[1].rules).toEqual(v2Rules);

    const rollbackResponse = await fetch(
      `${baseUrl}/policy/${createdPolicy.id}/rollback`,
      {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ version: 1 }),
      },
    );
    expect(rollbackResponse.status).toBe(200);
    const rolledBack = await rollbackResponse.json();
    expect(rolledBack.rules).toEqual(v1Rules);
    expect(rolledBack.version).toBe(3);

    const versionsAfter = await fetch(
      `${baseUrl}/policy/${createdPolicy.id}/versions`,
      { headers: authHeaders("admin") },
    );
    expect(versionsAfter.status).toBe(200);
    const versionsAfterBody = await versionsAfter.json();
    const versionsAfterList = Array.isArray(versionsAfterBody)
      ? versionsAfterBody
      : versionsAfterBody.versions ?? [];
    expect(versionsAfterList).toHaveLength(3);
    expect(versionsAfterList[2].rules).toEqual(v1Rules);
  });

  it("lists templates, applies a valid template, and rejects invalid rules", async () => {
    const listResponse = await fetch(`${baseUrl}/policy/templates`, {
      headers: authHeaders("admin"),
    });
    expect(listResponse.status).toBe(200);
    const listBody = await listResponse.json();
    const templates = Array.isArray(listBody) ? listBody : listBody.templates ?? [];
    const names = templates.map((t: { name: string }) => t.name);
    expect(names).toEqual(
      expect.arrayContaining(["conservative", "payroll", "dapp-session"]),
    );

    const walletId = Keypair.random().publicKey();
    const applyResponse = await fetch(`${baseUrl}/policy/templates/conservative/apply`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId }),
    });
    expect(applyResponse.status).toBe(201);
    const applied = await applyResponse.json();
    expect(Array.isArray(applied.rules)).toBe(true);
    expect(applied.rules.length).toBeGreaterThan(0);

    const invalidResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [{ type: "not_a_real_rule" }],
      }),
    });
    expect(invalidResponse.status).toBe(400);
  });

  it("round-trips a policy through export and import", async () => {
    const walletId = Keypair.random().publicKey();
    const rules = [
      { type: "max_operations", maxOperations: 3 },
      { type: "velocity_limit", maxAmount: "250", windowSeconds: 86400 },
    ];
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId, rules }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();

    const exportResponse = await fetch(
      `${baseUrl}/policy/${createdPolicy.id}/export`,
      { headers: authHeaders("admin") },
    );
    expect(exportResponse.status).toBe(200);
    const exported = await exportResponse.json();
    expect(exported.rules).toEqual(rules);

    const importWalletId = Keypair.random().publicKey();
    const importResponse = await fetch(`${baseUrl}/policy/import`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ ...exported, walletId: importWalletId }),
    });
    expect(importResponse.status).toBe(201);
    const imported = await importResponse.json();
    expect(imported.walletId).toBe(importWalletId);
    expect(imported.rules).toEqual(rules);
  });

  it("round-trips activation and expiry windows and rejects invalid windows", async () => {
    const walletId = Keypair.random().publicKey();
    const activationTime = "2030-01-01T00:00:00.000Z";
    const expiryTime = "2030-12-31T23:59:59.000Z";
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 2 }],
        activationTime,
        expiryTime,
      }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();
    expect(createdPolicy.activationTime).toBe(activationTime);
    expect(createdPolicy.expiryTime).toBe(expiryTime);

    const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({
        walletId,
        rules: [{ type: "max_operations", maxOperations: 3 }],
        activationTime,
        expiryTime: "2031-01-01T00:00:00.000Z",
      }),
    });
    expect(updateResponse.status).toBe(200);
    const updatedPolicy = await updateResponse.json();
    expect(updatedPolicy.activationTime).toBe(activationTime);
    expect(updatedPolicy.expiryTime).toBe("2031-01-01T00:00:00.000Z");

    const badTimestampResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [{ type: "max_operations", maxOperations: 2 }],
        activationTime: "not-a-timestamp",
      }),
    });
    expect(badTimestampResponse.status).toBe(400);

    const invertedWindowResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [{ type: "max_operations", maxOperations: 2 }],
        activationTime: expiryTime,
        expiryTime: activationTime,
      }),
    });
    expect(invertedWindowResponse.status).toBe(400);
  });

  it("round-trips parent inheritance with explicit overrides and rejects invalid parents", async () => {
    const parentWalletId = Keypair.random().publicKey();
    const parentResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: parentWalletId,
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(parentResponse.status).toBe(201);
    const parentPolicy = await parentResponse.json();

    const childWalletId = Keypair.random().publicKey();
    const childResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: childWalletId,
        parentId: parentPolicy.id,
        rules: [{ type: "max_operations", maxOperations: 5 }],
        overrides: { max_operations: 5 },
      }),
    });
    expect(childResponse.status).toBe(201);
    const childPolicy = await childResponse.json();
    expect(childPolicy.parentId).toBe(parentPolicy.id);
    expect(childPolicy.overrides).toEqual({ max_operations: 5 });

    const updateResponse = await fetch(`${baseUrl}/policy/${childWalletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({
        walletId: childWalletId,
        parentId: parentPolicy.id,
        rules: [{ type: "max_operations", maxOperations: 7 }],
        overrides: { max_operations: 7 },
      }),
    });
    expect(updateResponse.status).toBe(200);
    const updatedChild = await updateResponse.json();
    expect(updatedChild.parentId).toBe(parentPolicy.id);
    expect(updatedChild.overrides).toEqual({ max_operations: 7 });

    const invalidParentResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        parentId: "does-not-exist",
        rules: [{ type: "max_operations", maxOperations: 2 }],
      }),
    });
    expect(invalidParentResponse.status).toBe(400);
  });

  it("round-trips asset issuer allowlists and rejects invalid issuer addresses", async () => {
    const walletId = Keypair.random().publicKey();
    const issuer = Keypair.random().publicKey();
    const rules = [
      {
        type: "asset_allowlist",
        allowedCodes: ["USDC"],
        allowedIssuers: [issuer],
      },
    ];
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId, rules }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();
    expect(createdPolicy.rules).toEqual(rules);

    const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({
        walletId,
        rules: [
          {
            type: "asset_allowlist",
            allowedCodes: ["USDC", "EURC"],
            allowedIssuers: [issuer],
          },
        ],
      }),
    });
    expect(updateResponse.status).toBe(200);
    const updatedPolicy = await updateResponse.json();
    expect(updatedPolicy.rules[0].allowedIssuers).toEqual([issuer]);

    const invalidIssuerResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [
          {
            type: "asset_allowlist",
            allowedCodes: ["USDC"],
            allowedIssuers: ["not-a-valid-issuer"],
          },
        ],
      }),
    });
    expect(invalidIssuerResponse.status).toBe(400);
  });

  it("round-trips destination memo requirements and rejects malformed memo config", async () => {
    const walletId = Keypair.random().publicKey();
    const rules = [
      {
        type: "destination_memo",
        required: true,
        allowedValues: ["invoice-123"],
        maxLength: 64,
      },
    ];
    const createResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({ walletId, rules }),
    });
    expect(createResponse.status).toBe(201);
    const createdPolicy = await createResponse.json();
    expect(createdPolicy.rules).toEqual(rules);

    const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
      method: "PUT",
      headers: { ...authHeaders("admin"), "If-Match": "1" },
      body: JSON.stringify({
        walletId,
        rules: [
          {
            type: "destination_memo",
            required: true,
            allowedValues: ["invoice-456"],
            maxLength: 32,
          },
        ],
      }),
    });
    expect(updateResponse.status).toBe(200);
    const updatedPolicy = await updateResponse.json();
    expect(updatedPolicy.rules[0].allowedValues).toEqual(["invoice-456"]);
    expect(updatedPolicy.rules[0].maxLength).toBe(32);

    const malformedMemoResponse = await fetch(`${baseUrl}/policy`, {
      method: "POST",
      headers: authHeaders("admin"),
      body: JSON.stringify({
        walletId: Keypair.random().publicKey(),
        rules: [
          {
            type: "destination_memo",
            required: "yes",
            maxLength: -1,
          },
        ],
      }),
    });
    expect(malformedMemoResponse.status).toBe(400);
  });

  describe("policy dry-run endpoint", () => {
    const createPolicy = async (rules: unknown[]) => {
      const walletId = Keypair.random().publicKey();
      const response = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ walletId, rules }),
      });
      expect(response.status).toBe(201);
      const policy = await response.json();
      return { walletId, policy };
    };

    it("returns structured rule decisions for an allowed dry-run", async () => {
      const { walletId, policy } = await createPolicy([
        { type: "max_operations", maxOperations: 5 },
      ]);

      const response = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({ xdr: "AAAAAgAAAAB-dry-run-allow-xdr" }),
      });
      expect(response.status).toBe(200);
      const body = await response.json();

      expect(body.decision).toBe("allow");
      expect(Array.isArray(body.ruleDecisions)).toBe(true);
      expect(body.ruleDecisions.length).toBeGreaterThan(0);
      for (const ruleDecision of body.ruleDecisions) {
        expect(ruleDecision).toHaveProperty("ruleType");
        expect(ruleDecision).toHaveProperty("outcome");
        expect(["allow", "deny", "no_match"]).toContain(ruleDecision.outcome);
      }
      expect(body.policyVersion).toBe(policy.version);
      expect(body.dryRun).toBe(true);
    });

    it("returns structured rule decisions for a denied dry-run", async () => {
      const { walletId } = await createPolicy([
        { type: "max_operations", maxOperations: 0 },
      ]);

      const response = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({ xdr: "AAAAAgAAAAB-dry-run-deny-xdr" }),
      });
      expect(response.status).toBe(200);
      const body = await response.json();

      expect(body.decision).toBe("deny");
      expect(Array.isArray(body.ruleDecisions)).toBe(true);
      const denied = body.ruleDecisions.filter(
        (d: { outcome: string }) => d.outcome === "deny",
      );
      expect(denied.length).toBeGreaterThan(0);
    });

    it("reports no-match rule decisions when no rule applies", async () => {
      const { walletId } = await createPolicy([
        { type: "destination_memo", required: true, allowedValues: ["only-this"] },
      ]);

      const response = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({ xdr: "AAAAAgAAAAB-dry-run-nomatch-xdr" }),
      });
      expect(response.status).toBe(200);
      const body = await response.json();

      expect(Array.isArray(body.ruleDecisions)).toBe(true);
      expect(
        body.ruleDecisions.some(
          (d: { outcome: string }) => d.outcome === "no_match",
        ),
      ).toBe(true);
    });

    it("preserves rule ordering in dry-run decisions", async () => {
      const { walletId } = await createPolicy([
        { type: "max_operations", maxOperations: 5 },
        { type: "velocity_limit", maxAmount: "100", windowSeconds: 3600 },
        { type: "destination_memo", required: false, maxLength: 64 },
      ]);

      const response = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({ xdr: "AAAAAgAAAAB-dry-run-order-xdr" }),
      });
      expect(response.status).toBe(200);
      const body = await response.json();

      expect(body.ruleDecisions.map((d: { ruleType: string }) => d.ruleType)).toEqual([
        "max_operations",
        "velocity_limit",
        "destination_memo",
      ]);
    });

    it("does not mutate policy state or velocity records during dry-run", async () => {
      const { walletId, policy } = await createPolicy([
        { type: "velocity_limit", maxAmount: "100", windowSeconds: 3600 },
      ]);

      const response = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({ xdr: "AAAAAgAAAAB-dry-run-nomutate-xdr" }),
      });
      expect(response.status).toBe(200);

      const policyAfter = await fetch(`${baseUrl}/policy/${walletId}`, {
        headers: authHeaders("admin"),
      });
      expect(policyAfter.status).toBe(200);
      const policyAfterBody = await policyAfter.json();
      expect(policyAfterBody.version).toBe(policy.version);
      expect(policyAfterBody.rules).toEqual(policy.rules);

      const velocityRecords = await fetch(
        `${baseUrl}/policy/${walletId}/velocity`,
        { headers: authHeaders("admin") },
      );
      if (velocityRecords.status === 200) {
        const body = await velocityRecords.json();
        const records = Array.isArray(body) ? body : body.records ?? [];
        expect(records).toHaveLength(0);
      }
    });

    it("rejects invalid dry-run input and missing policies", async () => {
      const { walletId } = await createPolicy([
        { type: "max_operations", maxOperations: 2 },
      ]);

      const missingXdr = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({}),
      });
      expect(missingXdr.status).toBe(400);

      const emptyXdr = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: authHeaders("operator"),
        body: JSON.stringify({ xdr: "" }),
      });
      expect(emptyXdr.status).toBe(400);

      const missingPolicy = await fetch(
        `${baseUrl}/policy/${Keypair.random().publicKey()}/dry-run`,
        {
          method: "POST",
          headers: authHeaders("operator"),
          body: JSON.stringify({ xdr: "AAAAAgAAAAB-dry-run-missing-xdr" }),
        },
      );
      expect(missingPolicy.status).toBe(404);
    });

    it("requires authentication for dry-run", async () => {
      const { walletId } = await createPolicy([
        { type: "max_operations", maxOperations: 2 },
      ]);

      const response = await fetch(`${baseUrl}/policy/${walletId}/dry-run`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ xdr: "AAAAAgAAAAB-dry-run-unauth-xdr" }),
      });
      expect(response.status).toBe(401);
    });
  });

  describe("policy versioning and immutable snapshots", () => {
    it("lists versions and fetches a specific version snapshot", async () => {
      const walletId = Keypair.random().publicKey();
      const v1Rules = [{ type: "max_operations", maxOperations: 2 }];
      const v2Rules = [{ type: "max_operations", maxOperations: 5 }];

      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ walletId, rules: v1Rules }),
      });
      expect(createResponse.status).toBe(201);
      const createdPolicy = await createResponse.json();

      const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
        method: "PUT",
        headers: { ...authHeaders("admin"), "If-Match": "1" },
        body: JSON.stringify({ walletId, rules: v2Rules }),
      });
      expect(updateResponse.status).toBe(200);

      const versionsResponse = await fetch(
        `${baseUrl}/policy/${createdPolicy.id}/versions`,
        { headers: authHeaders("admin") },
      );
      expect(versionsResponse.status).toBe(200);
      const versionsBody = await versionsResponse.json();
      const versions = Array.isArray(versionsBody)
        ? versionsBody
        : versionsBody.versions ?? [];
      expect(versions.map((v: { version: number }) => v.version)).toEqual([1, 2]);

      const v1Response = await fetch(
        `${baseUrl}/policy/${createdPolicy.id}/versions/1`,
        { headers: authHeaders("admin") },
      );
      expect(v1Response.status).toBe(200);
      const v1Snapshot = await v1Response.json();
      expect(v1Snapshot.version).toBe(1);
      expect(v1Snapshot.rules).toEqual(v1Rules);

      const v2Response = await fetch(
        `${baseUrl}/policy/${createdPolicy.id}/versions/2`,
        { headers: authHeaders("admin") },
      );
      expect(v2Response.status).toBe(200);
      const v2Snapshot = await v2Response.json();
      expect(v2Snapshot.version).toBe(2);
      expect(v2Snapshot.rules).toEqual(v2Rules);
    });

    it("keeps historical snapshots immutable after subsequent updates", async () => {
      const walletId = Keypair.random().publicKey();
      const v1Rules = [{ type: "max_operations", maxOperations: 2 }];
      const v2Rules = [{ type: "max_operations", maxOperations: 5 }];
      const v3Rules = [{ type: "max_operations", maxOperations: 9 }];

      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ walletId, rules: v1Rules }),
      });
      expect(createResponse.status).toBe(201);
      const createdPolicy = await createResponse.json();

      const update2 = await fetch(`${baseUrl}/policy/${walletId}`, {
        method: "PUT",
        headers: { ...authHeaders("admin"), "If-Match": "1" },
        body: JSON.stringify({ walletId, rules: v2Rules }),
      });
      expect(update2.status).toBe(200);

      const update3 = await fetch(`${baseUrl}/policy/${walletId}`, {
        method: "PUT",
        headers: { ...authHeaders("admin"), "If-Match": "2" },
        body: JSON.stringify({ walletId, rules: v3Rules }),
      });
      expect(update3.status).toBe(200);

      const v1Response = await fetch(
        `${baseUrl}/policy/${createdPolicy.id}/versions/1`,
        { headers: authHeaders("admin") },
      );
      expect(v1Response.status).toBe(200);
      const v1Snapshot = await v1Response.json();
      expect(v1Snapshot.rules).toEqual(v1Rules);

      const v2Response = await fetch(
        `${baseUrl}/policy/${createdPolicy.id}/versions/2`,
        { headers: authHeaders("admin") },
      );
      expect(v2Response.status).toBe(200);
      const v2Snapshot = await v2Response.json();
      expect(v2Snapshot.rules).toEqual(v2Rules);
    });

    it("returns 404 for unknown policy or version snapshots", async () => {
      const walletId = Keypair.random().publicKey();
      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({
          walletId,
          rules: [{ type: "max_operations", maxOperations: 2 }],
        }),
      });
      expect(createResponse.status).toBe(201);
      const createdPolicy = await createResponse.json();

      const missingVersion = await fetch(
        `${baseUrl}/policy/${createdPolicy.id}/versions/99`,
        { headers: authHeaders("admin") },
      );
      expect(missingVersion.status).toBe(404);

      const missingPolicy = await fetch(
        `${baseUrl}/policy/does-not-exist/versions/1`,
        { headers: authHeaders("admin") },
      );
      expect(missingPolicy.status).toBe(404);
    });

    it("evaluates against a specific historical version", async () => {
      const walletId = Keypair.random().publicKey();
      const v1Rules = [{ type: "max_operations", maxOperations: 0 }];
      const v2Rules = [{ type: "max_operations", maxOperations: 5 }];

      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ walletId, rules: v1Rules }),
      });
      expect(createResponse.status).toBe(201);
      const createdPolicy = await createResponse.json();

      const updateResponse = await fetch(`${baseUrl}/policy/${walletId}`, {
        method: "PUT",
        headers: { ...authHeaders("admin"), "If-Match": "1" },
        body: JSON.stringify({ walletId, rules: v2Rules }),
      });
      expect(updateResponse.status).toBe(200);

      const xdr = "AAAAAgAAAAB-historical-eval-xdr";
      const v1Eval = await fetch(
        `${baseUrl}/policy/${walletId}/evaluate?version=1`,
        {
          method: "POST",
          headers: authHeaders("operator"),
          body: JSON.stringify({ xdr }),
        },
      );
      expect(v1Eval.status).toBe(200);
      const v1Body = await v1Eval.json();
      expect(v1Body.decision).toBe("deny");

      const v2Eval = await fetch(
        `${baseUrl}/policy/${walletId}/evaluate?version=2`,
        {
          method: "POST",
          headers: authHeaders("operator"),
          body: JSON.stringify({ xdr }),
        },
      );
      expect(v2Eval.status).toBe(200);
      const v2Body = await v2Eval.json();
      expect(v2Body.decision).toBe("allow");

      const missingVersionEval = await fetch(
        `${baseUrl}/policy/${walletId}/evaluate?version=99`,
        {
          method: "POST",
          headers: authHeaders("operator"),
          body: JSON.stringify({ xdr }),
        },
      );
      expect(missingVersionEval.status).toBe(404);
    });

    it("increments versions on each change and rejects concurrent updates", async () => {
      const walletId = Keypair.random().publicKey();
      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({
          walletId,
          rules: [{ type: "max_operations", maxOperations: 2 }],
        }),
      });
      expect(createResponse.status).toBe(201);
      const createdPolicy = await createResponse.json();
      expect(createdPolicy.version).toBe(1);

      const update2 = await fetch(`${baseUrl}/policy/${walletId}`, {
        method: "PUT",
        headers: { ...authHeaders("admin"), "If-Match": "1" },
        body: JSON.stringify({
          walletId,
          rules: [{ type: "max_operations", maxOperations: 3 }],
        }),
      });
      expect(update2.status).toBe(200);
      expect(update2.headers.get("etag")).toBe("2");

      const update3 = await fetch(`${baseUrl}/policy/${walletId}`, {
        method: "PUT",
        headers: { ...authHeaders("admin"), "If-Match": "2" },
        body: JSON.stringify({
          walletId,
          rules: [{ type: "max_operations", maxOperations: 4 }],
        }),
      });
      expect(update3.status).toBe(200);
      expect(update3.headers.get("etag")).toBe("3");

      const staleUpdate = await fetch(`${baseUrl}/policy/${walletId}`, {
        method: "PUT",
        headers: { ...authHeaders("admin"), "If-Match": "2" },
        body: JSON.stringify({
          walletId,
          rules: [{ type: "max_operations", maxOperations: 5 }],
        }),
      });
      expect(staleUpdate.status).toBe(412);
    });
  });

  describe("policy change preview and impact summary", () => {
    it("previews a change and reports an impact summary", async () => {
      const walletId = Keypair.random().publicKey();
      const currentRules = [{ type: "max_operations", maxOperations: 2 }];
      const proposedRules = [{ type: "max_operations", maxOperations: 5 }];

      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ walletId, rules: currentRules }),
      });
      expect(createResponse.status).toBe(201);
      const createdPolicy = await createResponse.json();

      const previewResponse = await fetch(
        `${baseUrl}/policy/${walletId}/preview`,
        {
          method: "POST",
          headers: authHeaders("admin"),
          body: JSON.stringify({ rules: proposedRules }),
        },
      );
      expect(previewResponse.status).toBe(200);
      const preview = await previewResponse.json();

      expect(preview).toHaveProperty("impact");
      expect(preview.impact).toHaveProperty("summary");
      expect(preview.impact).toHaveProperty("addedRules");
      expect(preview.impact).toHaveProperty("removedRules");
      expect(preview.impact).toHaveProperty("changedRules");
      expect(Array.isArray(preview.impact.changedRules)).toBe(true);
      expect(preview.impact.changedRules.length).toBeGreaterThan(0);

      const policyAfter = await fetch(`${baseUrl}/policy/${walletId}`, {
        headers: authHeaders("admin"),
      });
      expect(policyAfter.status).toBe(200);
      const policyAfterBody = await policyAfter.json();
      expect(policyAfterBody.version).toBe(createdPolicy.version);
      expect(policyAfterBody.rules).toEqual(currentRules);
    });

    it("reports added and removed rules in the impact summary", async () => {
      const walletId = Keypair.random().publicKey();
      const currentRules = [
        { type: "max_operations", maxOperations: 2 },
        { type: "velocity_limit", maxAmount: "100", windowSeconds: 3600 },
      ];
      const proposedRules = [
        { type: "max_operations", maxOperations: 2 },
        { type: "destination_memo", required: true, maxLength: 64 },
      ];

      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ walletId, rules: currentRules }),
      });
      expect(createResponse.status).toBe(201);

      const previewResponse = await fetch(
        `${baseUrl}/policy/${walletId}/preview`,
        {
          method: "POST",
          headers: authHeaders("admin"),
          body: JSON.stringify({ rules: proposedRules }),
        },
      );
      expect(previewResponse.status).toBe(200);
      const preview = await previewResponse.json();

      expect(preview.impact.addedRules).toEqual(
        expect.arrayContaining(["destination_memo"]),
      );
      expect(preview.impact.removedRules).toEqual(
        expect.arrayContaining(["velocity_limit"]),
      );
    });

    it("rejects invalid preview input and missing policies", async () => {
      const walletId = Keypair.random().publicKey();
      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({
          walletId,
          rules: [{ type: "max_operations", maxOperations: 2 }],
        }),
      });
      expect(createResponse.status).toBe(201);

      const invalidRules = await fetch(`${baseUrl}/policy/${walletId}/preview`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({ rules: [{ type: "not_a_real_rule" }] }),
      });
      expect(invalidRules.status).toBe(400);

      const missingRules = await fetch(`${baseUrl}/policy/${walletId}/preview`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({}),
      });
      expect(missingRules.status).toBe(400);

      const missingPolicy = await fetch(
        `${baseUrl}/policy/${Keypair.random().publicKey()}/preview`,
        {
          method: "POST",
          headers: authHeaders("admin"),
          body: JSON.stringify({
            rules: [{ type: "max_operations", maxOperations: 2 }],
          }),
        },
      );
      expect(missingPolicy.status).toBe(404);
    });

    it("requires admin or operator role for preview", async () => {
      const walletId = Keypair.random().publicKey();
      const createResponse = await fetch(`${baseUrl}/policy`, {
        method: "POST",
        headers: authHeaders("admin"),
        body: JSON.stringify({
          walletId,
          rules: [{ type: "max_operations", maxOperations: 2 }],
        }),
      });
      expect(createResponse.status).toBe(201);

      const auditorPreview = await fetch(`${baseUrl}/policy/${walletId}/preview`, {
        method: "POST",
        headers: authHeaders("auditor"),
        body: JSON.stringify({
          rules: [{ type: "max_operations", maxOperations: 3 }],
        }),
      });
      expect(auditorPreview.status).toBe(403);
    });
  });
});
