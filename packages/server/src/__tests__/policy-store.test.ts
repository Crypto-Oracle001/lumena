import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, vi } from "vitest";
import { InMemoryPolicyStore, RedisPolicyStore, FilePolicyStore } from "../policy/store.js";
import type { Policy } from "@lumen/types";

describe("InMemoryPolicyStore", () => {
  it("saves, retrieves, and deletes policies", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [],
      createdAt: new Date(),
    };

    await store.savePolicy(policy);
    const retrieved = await store.getPolicy("w1");
    expect(retrieved).toEqual(policy);

    await store.deletePolicy("w1");
    const afterDelete = await store.getPolicy("w1");
    expect(afterDelete).toBeNull();
  });

  it("tracks daily spend per wallet and asset", async () => {
    const store = new InMemoryPolicyStore();
    const res1 = await store.recordSpend("w1", "2026-09-11", 50, "native");
    expect(res1).toEqual({ dailyTotal: 50, txCount: 1 });

    const res2 = await store.recordSpend("w1", "2026-09-11", 30, "native");
    expect(res2).toEqual({ dailyTotal: 80, txCount: 2 });

    const resUsdc = await store.recordSpend("w1", "2026-09-11", 100, "USDC:G123");
    expect(resUsdc).toEqual({ dailyTotal: 100, txCount: 1 });
  });

  it("tracks velocity within sliding time window", async () => {
    const store = new InMemoryPolicyStore();
    const now = Date.now();
    const count1 = await store.recordVelocity("w1", now, 60000);
    expect(count1).toBe(1);

    const count2 = await store.recordVelocity("w1", now + 1000, 60000);
    expect(count2).toBe(2);

    const count3 = await store.recordVelocity("w1", now + 70000, 60000);
    expect(count3).toBe(1);
  });

  it("creates a version per change with author and timestamp", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "alice" });
    await store.savePolicy(
      { ...policy, rules: [{ type: "max_operations", maxOperations: 5 }] },
      { author: "bob" },
    );

    const versions = await store.listPolicyVersions("p1");
    expect(versions).toHaveLength(2);
    expect(versions[0].author).toBe("alice");
    expect(versions[1].author).toBe("bob");
    expect(versions[0].rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);
    expect(versions[1].rules).toEqual([{ type: "max_operations", maxOperations: 5 }]);
    expect(versions[0].createdAt).toBeInstanceOf(Date);
    expect(versions[1].createdAt.getTime()).toBeGreaterThanOrEqual(
      versions[0].createdAt.getTime(),
    );
  });

  it("lists versions in chronological order", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "a" });
    await store.savePolicy({ ...policy, rules: [{ type: "max_operations", maxOperations: 1 }] }, { author: "b" });
    await store.savePolicy({ ...policy, rules: [{ type: "max_operations", maxOperations: 2 }] }, { author: "c" });

    const versions = await store.listPolicyVersions("p1");
    expect(versions.map((v) => v.author)).toEqual(["a", "b", "c"]);
    expect(versions.map((v) => v.version)).toEqual([1, 2, 3]);
  });

  it("rolls back to a target version and appends a new version", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "alice" });
    await store.savePolicy(
      { ...policy, rules: [{ type: "max_operations", maxOperations: 99 }] },
      { author: "mallory" },
    );

    const versions = await store.listPolicyVersions("p1");
    const target = versions[0];

    const rolledBack = await store.rollbackPolicy("p1", target.version, { author: "admin" });
    expect(rolledBack.rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);

    const current = await store.getPolicy("w1");
    expect(current?.rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);

    const after = await store.listPolicyVersions("p1");
    expect(after).toHaveLength(3);
    expect(after[2].author).toBe("admin");
    expect(after[2].rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);
  });

  it("round-trips a policy through export and import", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 7 }],
      createdAt: new Date(),
    };
    await store.savePolicy(policy, { author: "alice" });

    const exported = await store.exportPolicy("p1");
    expect(exported.rules).toEqual(policy.rules);

    const imported = await store.importPolicy(exported, { author: "importer" });
    expect(imported.rules).toEqual(policy.rules);
    expect(imported.walletId).toBe("w1");
  });

  it("persists activation and expiry windows through save/get, versions, export/import, and rollback", async () => {
    const store = new InMemoryPolicyStore();
    const createdAt = new Date("2026-01-01T00:00:00.000Z");
    const activeFrom = new Date("2026-02-01T00:00:00.000Z");
    const expiresAt = new Date("2026-03-01T00:00:00.000Z");
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [],
      createdAt,
      activeFrom,
      expiresAt,
    };

    await store.savePolicy(policy, { author: "alice" });
    const retrieved = await store.getPolicy("w1");
    expect(retrieved?.activeFrom?.getTime()).toBe(activeFrom.getTime());
    expect(retrieved?.expiresAt?.getTime()).toBe(expiresAt.getTime());

    const versions = await store.listPolicyVersions("p1");
    expect(versions[0].activeFrom?.getTime()).toBe(activeFrom.getTime());
    expect(versions[0].expiresAt?.getTime()).toBe(expiresAt.getTime());

    const exported = await store.exportPolicy("p1");
    expect(exported.activeFrom?.getTime()).toBe(activeFrom.getTime());
    expect(exported.expiresAt?.getTime()).toBe(expiresAt.getTime());

    const imported = await store.importPolicy(exported, { author: "importer" });
    expect(imported.activeFrom?.getTime()).toBe(activeFrom.getTime());
    expect(imported.expiresAt?.getTime()).toBe(expiresAt.getTime());

    await store.savePolicy({ ...policy, expiresAt: undefined }, { author: "bob" });
    const rolledBack = await store.rollbackPolicy("p1", versions[0].version, { author: "admin" });
    expect(rolledBack.expiresAt?.getTime()).toBe(expiresAt.getTime());
  });

  it("persists parentId and explicit overrides through save/get, versions, export/import, and rollback", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
      parentId: "parent-policy",
      overrides: ["max_operations"],
    };

    await store.savePolicy(policy, { author: "alice" });
    const retrieved = await store.getPolicy("w1");
    expect(retrieved?.parentId).toBe("parent-policy");
    expect(retrieved?.overrides).toEqual(["max_operations"]);

    const versions = await store.listPolicyVersions("p1");
    expect(versions[0].parentId).toBe("parent-policy");
    expect(versions[0].overrides).toEqual(["max_operations"]);

    const exported = await store.exportPolicy("p1");
    expect(exported.parentId).toBe("parent-policy");
    expect(exported.overrides).toEqual(["max_operations"]);

    const imported = await store.importPolicy(exported, { author: "importer" });
    expect(imported.parentId).toBe("parent-policy");
    expect(imported.overrides).toEqual(["max_operations"]);

    await store.savePolicy({ ...policy, parentId: undefined, overrides: [] }, { author: "bob" });
    const rolledBack = await store.rollbackPolicy("p1", versions[0].version, { author: "admin" });
    expect(rolledBack.parentId).toBe("parent-policy");
    expect(rolledBack.overrides).toEqual(["max_operations"]);
  });

  it("persists issuer allowlist and memo requirement fields through save/get, versions, export/import, and rollback", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [
        {
          type: "asset_allowlist",
          allowedCodes: ["USDC"],
          allowedIssuers: ["GABC123"],
        },
        {
          type: "require_memo",
          required: true,
          minLength: 4,
        },
      ],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "alice" });
    const retrieved = await store.getPolicy("w1");
    expect(retrieved?.rules).toEqual(policy.rules);

    const versions = await store.listPolicyVersions("p1");
    expect(versions[0].rules).toEqual(policy.rules);

    const exported = await store.exportPolicy("p1");
    expect(exported.rules).toEqual(policy.rules);

    const imported = await store.importPolicy(exported, { author: "importer" });
    expect(imported.rules).toEqual(policy.rules);

    await store.savePolicy({ ...policy, rules: [] }, { author: "bob" });
    const rolledBack = await store.rollbackPolicy("p1", versions[0].version, { author: "admin" });
    expect(rolledBack.rules).toEqual(policy.rules);
  });

  it("rejects invalid imported policy documents", async () => {
    const store = new InMemoryPolicyStore();
    const base = {
      id: "p1",
      walletId: "w1",
      rules: [],
      createdAt: new Date(),
    };

    await expect(
      store.importPolicy({ ...base, activeFrom: new Date("2026-03-01"), expiresAt: new Date("2026-02-01") }),
    ).rejects.toThrow();

    await expect(
      store.importPolicy({ ...base, activeFrom: "not-a-date" as unknown as Date }),
    ).rejects.toThrow();

    await expect(
      store.importPolicy({ ...base, overrides: "max_operations" as unknown as string[] }),
    ).rejects.toThrow();

    await expect(
      store.importPolicy({
        ...base,
        rules: [{ type: "asset_allowlist", allowedIssuers: "GABC123" as unknown as string[] }],
      }),
    ).rejects.toThrow();

    await expect(
      store.importPolicy({
        ...base,
        rules: [{ type: "require_memo", minLength: -1 }],
      }),
    ).rejects.toThrow();
  });

  it("appends immutable versioned records with monotonic numbers and content hashes", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "alice" });
    await store.savePolicy(
      { ...policy, rules: [{ type: "max_operations", maxOperations: 4 }] },
      { author: "bob" },
    );
    await store.savePolicy(
      { ...policy, rules: [{ type: "max_operations", maxOperations: 5 }] },
      { author: "carol" },
    );

    const versions = await store.listPolicyVersions("p1");
    expect(versions.map((v) => v.version)).toEqual([1, 2, 3]);
    expect(versions.map((v) => v.author)).toEqual(["alice", "bob", "carol"]);

    for (const version of versions) {
      expect(typeof version.contentHash).toBe("string");
      expect(version.contentHash.length).toBeGreaterThan(0);
    }

    // Identical content produces identical hashes; distinct content produces distinct hashes.
    expect(versions[0].contentHash).not.toBe(versions[1].contentHash);
    expect(versions[1].contentHash).not.toBe(versions[2].contentHash);

    const duplicate = await store.savePolicy(
      { ...policy, rules: [{ type: "max_operations", maxOperations: 5 }] },
      { author: "dave" },
    );
    const afterDuplicate = await store.listPolicyVersions("p1");
    expect(afterDuplicate).toHaveLength(4);
    expect(afterDuplicate[3].contentHash).toBe(versions[2].contentHash);
    expect(duplicate.rules).toEqual([{ type: "max_operations", maxOperations: 5 }]);
  });

  it("returns immutable snapshots that cannot mutate stored versions", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "alice" });

    const versions = await store.listPolicyVersions("p1");
    const snapshot = versions[0];
    expect(Object.isFrozen(snapshot)).toBe(true);
    expect(Object.isFrozen(snapshot.rules)).toBe(true);

    // Attempting to mutate the snapshot must throw in strict mode.
    expect(() => {
      (snapshot as { author: string }).author = "mallory";
    }).toThrow();
    expect(() => {
      (snapshot.rules as Array<{ type: string }>).push({ type: "max_operations" });
    }).toThrow();

    // Mutating the input policy after save must not affect stored state.
    (policy.rules as Array<{ type: string }>).push({ type: "max_operations" });
    const reread = await store.listPolicyVersions("p1");
    expect(reread[0].rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);
    expect(reread[0].author).toBe("alice");
  });

  it("rejects attempts to mutate or overwrite an existing version", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "alice" });
    const versions = await store.listPolicyVersions("p1");
    const original = versions[0];

    const storeWithMutation = store as unknown as {
      updatePolicyVersion?: (policyId: string, version: number, next: unknown) => Promise<unknown>;
    };
    if (typeof storeWithMutation.updatePolicyVersion === "function") {
      await expect(
        storeWithMutation.updatePolicyVersion("p1", original.version, {
          ...original,
          author: "mallory",
        }),
      ).rejects.toThrow();
    }

    const after = await store.listPolicyVersions("p1");
    expect(after).toHaveLength(1);
    expect(after[0].author).toBe("alice");
    expect(after[0].contentHash).toBe(original.contentHash);
  });

  it("handles concurrent updates without losing versions or duplicating numbers", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 1 }],
      createdAt: new Date(),
    };

    await Promise.all(
      Array.from({ length: 10 }, (_, i) =>
        store.savePolicy(
          { ...policy, rules: [{ type: "max_operations", maxOperations: i + 1 }] },
          { author: `author-${i}` },
        ),
      ),
    );

    const versions = await store.listPolicyVersions("p1");
    expect(versions).toHaveLength(10);
    expect(versions.map((v) => v.version)).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const uniqueHashes = new Set(versions.map((v) => v.contentHash));
    expect(uniqueHashes.size).toBe(10);
  });

  it("evaluates against historical versions using immutable snapshots", async () => {
    const store = new InMemoryPolicyStore();
    const policy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
    };

    await store.savePolicy(policy, { author: "alice" });
    await store.savePolicy(
      { ...policy, rules: [{ type: "max_operations", maxOperations: 10 }] },
      { author: "bob" },
    );

    const versions = await store.listPolicyVersions("p1");
    const historical = versions[0];
    const current = await store.getPolicy("w1");

    expect(historical.rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);
    expect(current?.rules).toEqual([{ type: "max_operations", maxOperations: 10 }]);

    // Historical snapshot remains unchanged after later updates.
    await store.savePolicy(
      { ...policy, rules: [{ type: "max_operations", maxOperations: 99 }] },
      { author: "carol" },
    );
    const versionsAfter = await store.listPolicyVersions("p1");
    expect(versionsAfter[0].rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);
    expect(versionsAfter[0].contentHash).toBe(historical.contentHash);
  });

  it("treats legacy policies without version metadata as version 1", async () => {
    const store = new InMemoryPolicyStore();
    const legacyPolicy: Policy = {
      id: "legacy-1",
      walletId: "w-legacy",
      rules: [{ type: "max_operations", maxOperations: 2 }],
      createdAt: new Date("2025-01-01T00:00:00.000Z"),
    };

    await store.savePolicy(legacyPolicy);

    const versions = await store.listPolicyVersions("legacy-1");
    expect(versions).toHaveLength(1);
    expect(versions[0].version).toBe(1);
    expect(versions[0].rules).toEqual(legacyPolicy.rules);
    expect(typeof versions[0].contentHash).toBe("string");

    const current = await store.getPolicy("w-legacy");
    expect(current?.rules).toEqual(legacyPolicy.rules);
  });
});

describe("RedisPolicyStore", () => {
  it("interacts with Redis client correctly", async () => {
    const mockRedis = {
      get: vi.fn().mockResolvedValue(JSON.stringify({ id: "p1", walletId: "w1", rules: [] })),
      set: vi.fn().mockResolvedValue("OK"),
      del: vi.fn().mockResolvedValue(1),
      incrbyfloat: vi.fn().mockResolvedValue("150.5"),
      incr: vi.fn().mockResolvedValue(2),
      expire: vi.fn().mockResolvedValue(1),
      zadd: vi.fn().mockResolvedValue(1),
      zremrangebyscore: vi.fn().mockResolvedValue(0),
      zcard: vi.fn().mockResolvedValue(3),
    };

    const store = new RedisPolicyStore(mockRedis as any);

    const policy = await store.getPolicy("w1");
    expect(policy?.walletId).toBe("w1");
    expect(mockRedis.get).toHaveBeenCalledWith("lumen:policy:w1");

    const spendRes = await store.recordSpend("w1", "2026-09-11", 50, "native");
    expect(spendRes).toEqual({ dailyTotal: 150.5, txCount: 2 });

    const velRes = await store.recordVelocity("w1", Date.now(), 60000);
    expect(velRes).toBe(3);
  });
});

describe("RedisPolicyStore pub/sub invalidation", () => {
  function createMockRedis() {
    const subscribers = new Map<string, Array<(channel: string, message: string) => void>>();
    const mockRedis = {
      get: vi.fn().mockResolvedValue(null),
      set: vi.fn().mockResolvedValue("OK"),
      del: vi.fn().mockResolvedValue(1),
      incrbyfloat: vi.fn().mockResolvedValue("0"),
      incr: vi.fn().mockResolvedValue(1),
      expire: vi.fn().mockResolvedValue(1),
      zadd: vi.fn().mockResolvedValue(1),
      zremrangebyscore: vi.fn().mockResolvedValue(0),
      zcard: vi.fn().mockResolvedValue(0),
      subscribe: vi.fn(async (channel: string, handler: (channel: string, message: string) => void) => {
        const handlers = subscribers.get(channel) ?? [];
        handlers.push(handler);
        subscribers.set(channel, handlers);
        return 1;
      }),
      unsubscribe: vi.fn(async (channel: string) => {
        subscribers.delete(channel);
        return 1;
      }),
      publish: vi.fn(async (channel: string, message: string) => {
        const handlers = subscribers.get(channel) ?? [];
        for (const handler of handlers) {
          handler(channel, message);
        }
        return handlers.length;
      }),
    };
    return mockRedis;
  }

  it("invalidates cached policy on a second replica when an update event is published", async () => {
    const mockRedis = createMockRedis();
    const replicaA = new RedisPolicyStore(mockRedis as any);
    const replicaB = new RedisPolicyStore(mockRedis as any);

    await replicaA.subscribeToPolicyUpdates();
    await replicaB.subscribeToPolicyUpdates();
    expect(mockRedis.subscribe).toHaveBeenCalledWith(
      "lumen:policies:updated",
      expect.any(Function),
    );

    // Prime replica B's cache with a stale policy.
    const stalePolicy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 3 }],
      createdAt: new Date(),
    };
    mockRedis.get.mockResolvedValueOnce(JSON.stringify(stalePolicy));
    const cached = await replicaB.getPolicy("w1");
    expect(cached?.rules).toEqual(stalePolicy.rules);

    // Admin updates the policy on replica A and publishes the event.
    const updatedPolicy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 10 }],
      createdAt: stalePolicy.createdAt,
    };
    mockRedis.get.mockResolvedValue(JSON.stringify(updatedPolicy));
    await replicaA.savePolicy(updatedPolicy);
    await replicaA.publishPolicyUpdate("w1");

    // Replica B should now read the fresh policy from Redis.
    const refreshed = await replicaB.getPolicy("w1");
    expect(refreshed?.rules).toEqual(updatedPolicy.rules);
  });

  it("propagates invalidation to all replicas within 100ms", async () => {
    const mockRedis = createMockRedis();
    const replicas = [
      new RedisPolicyStore(mockRedis as any),
      new RedisPolicyStore(mockRedis as any),
      new RedisPolicyStore(mockRedis as any),
    ];

    for (const replica of replicas) {
      await replica.subscribeToPolicyUpdates();
    }

    const stalePolicy: Policy = {
      id: "p1",
      walletId: "w1",
      rules: [{ type: "max_operations", maxOperations: 1 }],
      createdAt: new Date(),
    };
    mockRedis.get.mockResolvedValue(JSON.stringify(stalePolicy));
    for (const replica of replicas) {
      await replica.getPolicy("w1");
    }

    const updatedPolicy: Policy = {
      ...stalePolicy,
      rules: [{ type: "max_operations", maxOperations: 5 }],
    };
    mockRedis.get.mockResolvedValue(JSON.stringify(updatedPolicy));

    const start = Date.now();
    await replicas[0].publishPolicyUpdate("w1");
    const elapsed = Date.now() - start;
    expect(elapsed).toBeLessThan(100);

    for (const replica of replicas) {
      const policy = await replica.getPolicy("w1");
      expect(policy?.rules).toEqual(updatedPolicy.rules);
    }
  });

  it("stops invalidating after unsubscribe", async () => {
    const mockRedis = createMockRedis();
    const store = new RedisPolicyStore(mockRedis as any);
    await store.subscribeToPolicyUpdates();
    await store.unsubscribeFromPolicyUpdates();
    expect(mockRedis.unsubscribe).toHaveBeenCalledWith("lumen:policies:updated");
  });
});

describe("FilePolicyStore", () => {
  it("persists policies across store instances using a local JSON file", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store1 = new FilePolicyStore(filePath);
      const policy: Policy = {
        id: "p1",
        walletId: "w1",
        rules: [{ type: "max_operations", maxOperations: 3 }],
        createdAt: new Date(),
      };

      await store1.savePolicy(policy);
      const retrieved1 = await store1.getPolicy("w1");
      expect(retrieved1).toEqual(policy);

      // Verify file was written and is valid JSON
      expect(fs.existsSync(filePath)).toBe(true);

      // Create a second store instance pointing to same file
      const store2 = new FilePolicyStore(filePath);
      const retrieved2 = await store2.getPolicy("w1");
      expect(retrieved2).toBeDefined();
      expect(retrieved2?.id).toBe("p1");
      expect(retrieved2?.walletId).toBe("w1");
      expect(retrieved2?.rules).toEqual(policy.rules);
      expect(retrieved2?.createdAt.getTime()).toBe(policy.createdAt.getTime());

      // Test deletePolicy persists deletion
      await store2.deletePolicy("w1");
      expect(await store2.getPolicy("w1")).toBeNull();

      // Third store instance confirms deletion was persisted
      const store3 = new FilePolicyStore(filePath);
      expect(await store3.getPolicy("w1")).toBeNull();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("handles recordSpend and recordVelocity in-memory tracking", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store = new FilePolicyStore(filePath);
      const res = await store.recordSpend("w1", "2026-09-25", 25, "native");
      expect(res).toEqual({ dailyTotal: 25, txCount: 1 });

      const vel = await store.recordVelocity("w1", Date.now(), 60000);
      expect(vel).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("persists version history and supports rollback across instances", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store1 = new FilePolicyStore(filePath);
      const policy: Policy = {
        id: "p1",
        walletId: "w1",
        rules: [{ type: "max_operations", maxOperations: 3 }],
        createdAt: new Date(),
      };

      await store1.savePolicy(policy, { author: "alice" });
      await store1.savePolicy(
        { ...policy, rules: [{ type: "max_operations", maxOperations: 99 }] },
        { author: "mallory" },
      );

      const store2 = new FilePolicyStore(filePath);
      const versions = await store2.listPolicyVersions("p1");
      expect(versions).toHaveLength(2);
      expect(versions.map((v) => v.author)).toEqual(["alice", "mallory"]);

      const rolledBack = await store2.rollbackPolicy("p1", versions[0].version, {
        author: "admin",
      });
      expect(rolledBack.rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);

      const store3 = new FilePolicyStore(filePath);
      const current = await store3.getPolicy("w1");
      expect(current?.rules).toEqual([{ type: "max_operations", maxOperations: 3 }]);

      const after = await store3.listPolicyVersions("p1");
      expect(after).toHaveLength(3);
      expect(after[2].author).toBe("admin");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("round-trips a policy through export and import", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store = new FilePolicyStore(filePath);
      const policy: Policy = {
        id: "p1",
        walletId: "w1",
        rules: [{ type: "max_operations", maxOperations: 7 }],
        createdAt: new Date(),
      };
      await store.savePolicy(policy, { author: "alice" });

      const exported = await store.exportPolicy("p1");
      expect(exported.rules).toEqual(policy.rules);

      const imported = await store.importPolicy(exported, { author: "importer" });
      expect(imported.rules).toEqual(policy.rules);
      expect(imported.walletId).toBe("w1");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("persists activation/expiry windows, inheritance, issuer allowlists, and memo requirements across instances", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store1 = new FilePolicyStore(filePath);
      const activeFrom = new Date("2026-02-01T00:00:00.000Z");
      const expiresAt = new Date("2026-03-01T00:00:00.000Z");
      const policy: Policy = {
        id: "p1",
        walletId: "w1",
        rules: [
          { type: "asset_allowlist", allowedCodes: ["USDC"], allowedIssuers: ["GABC123"] },
          { type: "require_memo", required: true, minLength: 4 },
        ],
        createdAt: new Date("2026-01-01T00:00:00.000Z"),
        activeFrom,
        expiresAt,
        parentId: "parent-policy",
        overrides: ["require_memo"],
      };

      await store1.savePolicy(policy, { author: "alice" });

      const store2 = new FilePolicyStore(filePath);
      const retrieved = await store2.getPolicy("w1");
      expect(retrieved?.activeFrom?.getTime()).toBe(activeFrom.getTime());
      expect(retrieved?.expiresAt?.getTime()).toBe(expiresAt.getTime());
      expect(retrieved?.parentId).toBe("parent-policy");
      expect(retrieved?.overrides).toEqual(["require_memo"]);
      expect(retrieved?.rules).toEqual(policy.rules);

      const versions = await store2.listPolicyVersions("p1");
      expect(versions).toHaveLength(1);
      expect(versions[0].activeFrom?.getTime()).toBe(activeFrom.getTime());
      expect(versions[0].expiresAt?.getTime()).toBe(expiresAt.getTime());
      expect(versions[0].parentId).toBe("parent-policy");
      expect(versions[0].overrides).toEqual(["require_memo"]);
      expect(versions[0].rules).toEqual(policy.rules);

      const exported = await store2.exportPolicy("p1");
      const store3 = new FilePolicyStore(filePath);
      const imported = await store3.importPolicy(exported, { author: "importer" });
      expect(imported.activeFrom?.getTime()).toBe(activeFrom.getTime());
      expect(imported.expiresAt?.getTime()).toBe(expiresAt.getTime());
      expect(imported.parentId).toBe("parent-policy");
      expect(imported.overrides).toEqual(["require_memo"]);
      expect(imported.rules).toEqual(policy.rules);

      const rolledBack = await store3.rollbackPolicy("p1", versions[0].version, { author: "admin" });
      expect(rolledBack.activeFrom?.getTime()).toBe(activeFrom.getTime());
      expect(rolledBack.expiresAt?.getTime()).toBe(expiresAt.getTime());
      expect(rolledBack.parentId).toBe("parent-policy");
      expect(rolledBack.overrides).toEqual(["require_memo"]);
      expect(rolledBack.rules).toEqual(policy.rules);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects invalid imported policy documents", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store = new FilePolicyStore(filePath);
      const base = {
        id: "p1",
        walletId: "w1",
        rules: [],
        createdAt: new Date(),
      };

      await expect(
        store.importPolicy({ ...base, activeFrom: new Date("2026-03-01"), expiresAt: new Date("2026-02-01") }),
      ).rejects.toThrow();

      await expect(
        store.importPolicy({ ...base, overrides: "require_memo" as unknown as string[] }),
      ).rejects.toThrow();

      await expect(
        store.importPolicy({
          ...base,
          rules: [{ type: "asset_allowlist", allowedIssuers: "GABC123" as unknown as string[] }],
        }),
      ).rejects.toThrow();

      await expect(
        store.importPolicy({
          ...base,
          rules: [{ type: "require_memo", minLength: -1 }],
        }),
      ).rejects.toThrow();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("persists immutable versioned records with monotonic numbers and content hashes across instances", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store1 = new FilePolicyStore(filePath);
      const policy: Policy = {
        id: "p1",
        walletId: "w1",
        rules: [{ type: "max_operations", maxOperations: 3 }],
        createdAt: new Date(),
      };

      await store1.savePolicy(policy, { author: "alice" });
      await store1.savePolicy(
        { ...policy, rules: [{ type: "max_operations", maxOperations: 4 }] },
        { author: "bob" },
      );

      const store2 = new FilePolicyStore(filePath);
      const versions = await store2.listPolicyVersions("p1");
      expect(versions.map((v) => v.version)).toEqual([1, 2]);
      expect(versions.map((v) => v.author)).toEqual(["alice", "bob"]);
      for (const version of versions) {
        expect(typeof version.contentHash).toBe("string");
        expect(version.contentHash.length).toBeGreaterThan(0);
      }
      expect(versions[0].contentHash).not.toBe(versions[1].contentHash);

      // Snapshots returned from disk are frozen and immutable.
      expect(Object.isFrozen(versions[0])).toBe(true);
      expect(Object.isFrozen(versions[0].rules)).toBe(true);
      expect(() => {
        (versions[0] as { author: string }).author = "mallory";
      }).toThrow();

      // A later instance sees the same hashes (append-only, no rewriting).
      const store3 = new FilePolicyStore(filePath);
      const reread = await store3.listPolicyVersions("p1");
      expect(reread.map((v) => v.contentHash)).toEqual(versions.map((v) => v.contentHash));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("handles concurrent updates across store instances without losing versions", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const store = new FilePolicyStore(filePath);
      const policy: Policy = {
        id: "p1",
        walletId: "w1",
        rules: [{ type: "max_operations", maxOperations: 1 }],
        createdAt: new Date(),
      };

      await Promise.all(
        Array.from({ length: 5 }, (_, i) =>
          store.savePolicy(
            { ...policy, rules: [{ type: "max_operations", maxOperations: i + 1 }] },
            { author: `author-${i}` },
          ),
        ),
      );

      const store2 = new FilePolicyStore(filePath);
      const versions = await store2.listPolicyVersions("p1");
      expect(versions).toHaveLength(5);
      expect(versions.map((v) => v.version)).toEqual([1, 2, 3, 4, 5]);
      expect(new Set(versions.map((v) => v.contentHash)).size).toBe(5);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("treats legacy policies without version metadata as version 1", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "lumen-policy-test-"));
    const filePath = path.join(tmpDir, "policies.json");

    try {
      const legacyPolicy: Policy = {
        id: "legacy-1",
        walletId: "w-legacy",
        rules: [{ type: "max_operations", maxOperations: 2 }],
        createdAt: new Date("2025-01-01T00:00:00.000Z"),
      };

      // Simulate a pre-versioning file containing only the policy record.
      fs.writeFileSync(
        filePath,
        JSON.stringify({ "w-legacy": legacyPolicy }, null, 2),
        "utf8",
      );

      const store = new FilePolicyStore(filePath);
      const current = await store.getPolicy("w-legacy");
      expect(current?.rules).toEqual(legacyPolicy.rules);

      const versions = await store.listPolicyVersions("legacy-1");
      expect(versions).toHaveLength(1);
      expect(versions[0].version).toBe(1);
      expect(versions[0].rules).toEqual(legacyPolicy.rules);
      expect(typeof versions[0].contentHash).toBe("string");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
