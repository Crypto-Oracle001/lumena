import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { Keypair } from "@stellar/stellar-sdk";
import type { AddressInfo } from "node:net";
import { createServer, type ServerResult } from "../server.js";
import { EnvSigner } from "../signers/EnvSigner.js";
import { TenantStore } from "../middleware/auth.js";
import {
  InMemorySep10ChallengeStore,
  RedisSep10ChallengeStore,
  type Sep10ChallengeStore,
  type RedisLikeClient,
} from "../middleware/sep10-challenge-store.js";

describe("API Key Authentication & Rate Limiting Middleware", () => {
  const cosignerKeypair = Keypair.random();
  const feePayerKeypair = Keypair.random();
  const apiKey = "test-secret-key-12345";
  const quotaApiKey = "test-quota-key-67890";
  const domainApiKey = "test-domain-key-abcde";
  let serverResult: ServerResult;
  let baseUrl: string;

  beforeAll(async () => {
    const tenantStore = new TenantStore();
    tenantStore.add({
      id: "tenant-default",
      name: "Default Tenant",
      apiKey,
      tier: "standard",
      monthlyGasQuotaXlm: 1000,
      allowedDomains: [],
    });
    tenantStore.add({
      id: "tenant-quota",
      name: "Quota Tenant",
      apiKey: quotaApiKey,
      tier: "free",
      monthlyGasQuotaXlm: 0,
      allowedDomains: [],
    });
    tenantStore.add({
      id: "tenant-domain",
      name: "Domain Tenant",
      apiKey: domainApiKey,
      tier: "standard",
      monthlyGasQuotaXlm: 1000,
      allowedDomains: ["trusted.example"],
    });

    serverResult = createServer({
      port: 0,
      network: "local",
      cosignerSigner: new EnvSigner(cosignerKeypair.secret()),
      feePayerSigner: new EnvSigner(feePayerKeypair.secret()),
      tenantStore,
      // Token bucket: capacity 2 (burst), refill 1 token per 60s (steady-state).
      windowMs: 60000,
      max: 2,
    });

    await new Promise((r) => setTimeout(r, 100));
    const addr = serverResult.server.address() as AddressInfo;
    baseUrl = `http://localhost:${addr.port}`;
  });

  afterAll(async () => {
    serverResult.sponsorMonitorService?.stop();
    await new Promise<void>((resolve) => serverResult.server.close(() => resolve()));
  });

  it("allows /health without an API key and reports correct version", async () => {
    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; version: string };
    expect(body.status).toBe("ok");
    expect(typeof body.version).toBe("string");
    expect(body.version).toBe("0.1.0");
  });

  it("does not allow cross-origin requests by default", async () => {
    const res = await fetch(`${baseUrl}/cosign`, {
      method: "OPTIONS",
      headers: {
        Origin: "https://untrusted.example",
        "Access-Control-Request-Method": "POST",
      },
    });

    expect(res.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("allows /metrics without an API key", async () => {
    const res = await fetch(`${baseUrl}/metrics`);
    expect(res.status).toBe(200);
  });

  it("rejects protected endpoint with 401 when Authorization header is missing", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`);
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.error).toBe("Unauthorized");
  });

  it("rejects protected endpoint with 401 when Bearer token is invalid", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`, {
      headers: { Authorization: "Bearer wrong-key" },
    });
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.error).toBe("Unauthorized");
  });

  it("rejects protected endpoint with 401 when tenant API key is unknown", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`, {
      headers: { Authorization: "Bearer not-a-registered-tenant-key" },
    });
    expect(res.status).toBe(401);
    const body = await res.json();
    expect(body.error).toBe("Unauthorized");
  });

  it("rejects requests from a disallowed origin for a domain-restricted tenant", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`, {
      headers: {
        Authorization: `Bearer ${domainApiKey}`,
        Origin: "https://untrusted.example",
      },
    });
    expect([401, 403]).toContain(res.status);
  });

  it("allows requests from an allowed origin for a domain-restricted tenant", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`, {
      headers: {
        Authorization: `Bearer ${domainApiKey}`,
        Origin: "https://trusted.example",
      },
    });
    expect(res.status).toBe(200);
  });

  it("rejects with 429 and descriptive quota headers when tenant exceeds monthly gas quota", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`, {
      headers: { Authorization: `Bearer ${quotaApiKey}` },
    });
    expect(res.status).toBe(429);
    const body = await res.json();
    expect(body.error).toBe("Too Many Requests");

    expect(res.headers.get("x-ratelimit-limit")).not.toBeNull();
    expect(res.headers.get("x-ratelimit-remaining")).not.toBeNull();
    expect(res.headers.get("x-ratelimit-reset")).not.toBeNull();
    expect(res.headers.get("retry-after")).not.toBeNull();
    expect(Number(res.headers.get("x-ratelimit-remaining"))).toBe(0);
  });

  it("rejects protected endpoint with 401 when scheme is not Bearer", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`, {
      headers: { Authorization: `Basic ${apiKey}` },
    });
    expect(res.status).toBe(401);
  });

  it("allows protected endpoint when valid Authorization Bearer header is provided", async () => {
    const res = await fetch(`${baseUrl}/sponsor/status`, {
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    expect(res.status).toBe(200);
  });

  it("enforces rate limiting on /fee-bump endpoint and returns 429", async () => {
    const headers = {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    };

    // First request
    const r1 = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers,
      body: JSON.stringify({}),
    });
    expect(r1.status).toBe(400); // validation error, but passed rate limit

    // Second request
    const r2 = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers,
      body: JSON.stringify({}),
    });
    expect(r2.status).toBe(400);

    // Third request exceeds limit of 2
    const r3 = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers,
      body: JSON.stringify({}),
    });
    expect(r3.status).toBe(429);
    const body = await r3.json();
    expect(body.error).toBe("Too Many Requests");
  });

  it("allows a burst up to bucket capacity before throttling", async () => {
    const headers = {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
    };

    // Fresh client IP so this bucket is independent of other tests.
    const burstHeaders = { ...headers, "X-Forwarded-For": "203.0.113.10" };

    const results = await Promise.all(
      Array.from({ length: 2 }, () =>
        fetch(`${baseUrl}/fee-bump`, {
          method: "POST",
          headers: burstHeaders,
          body: JSON.stringify({}),
        }),
      ),
    );

    // Both burst requests fit within capacity and pass the limiter.
    for (const res of results) {
      expect(res.status).not.toBe(429);
    }
  });

  it("throttles sustained requests beyond refill rate with 429 and Retry-After", async () => {
    const headers = {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      "X-Forwarded-For": "203.0.113.20",
    };

    // Drain the bucket (capacity 2).
    for (let i = 0; i < 2; i++) {
      const res = await fetch(`${baseUrl}/fee-bump`, {
        method: "POST",
        headers,
        body: JSON.stringify({}),
      });
      expect(res.status).not.toBe(429);
    }

    // Sustained request beyond refill rate is throttled.
    const throttled = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers,
      body: JSON.stringify({}),
    });
    expect(throttled.status).toBe(429);
    const body = await throttled.json();
    expect(body.error).toBe("Too Many Requests");

    const retryAfter = throttled.headers.get("retry-after");
    expect(retryAfter).not.toBeNull();
    expect(Number(retryAfter)).toBeGreaterThan(0);
  });

  it("isolates buckets per client IP", async () => {
    const makeHeaders = (ip: string) => ({
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      "X-Forwarded-For": ip,
    });

    // Drain IP A.
    for (let i = 0; i < 2; i++) {
      await fetch(`${baseUrl}/fee-bump`, {
        method: "POST",
        headers: makeHeaders("203.0.113.30"),
        body: JSON.stringify({}),
      });
    }
    const drainedA = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers: makeHeaders("203.0.113.30"),
      body: JSON.stringify({}),
    });
    expect(drainedA.status).toBe(429);

    // IP B has its own untouched bucket.
    const freshB = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers: makeHeaders("203.0.113.31"),
      body: JSON.stringify({}),
    });
    expect(freshB.status).not.toBe(429);
  });

  it("isolates buckets per wallet address", async () => {
    const walletA = Keypair.random().publicKey();
    const walletB = Keypair.random().publicKey();
    const ip = "203.0.113.40";

    const makeHeaders = (wallet: string) => ({
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      "X-Forwarded-For": ip,
      "X-Wallet-Address": wallet,
    });

    // Drain wallet A's bucket.
    for (let i = 0; i < 2; i++) {
      await fetch(`${baseUrl}/fee-bump`, {
        method: "POST",
        headers: makeHeaders(walletA),
        body: JSON.stringify({}),
      });
    }
    const drainedA = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers: makeHeaders(walletA),
      body: JSON.stringify({}),
    });
    expect(drainedA.status).toBe(429);

    // Wallet B on the same IP has its own bucket.
    const freshB = await fetch(`${baseUrl}/fee-bump`, {
      method: "POST",
      headers: makeHeaders(walletB),
      body: JSON.stringify({}),
    });
    expect(freshB.status).not.toBe(429);
  });
});

/**
 * Minimal in-memory stand-in for a Redis client used to exercise the
 * Redis-backed SEP-10 consumed-challenge store without a live Redis server.
 */
class FakeRedisClient implements RedisLikeClient {
  private readonly store = new Map<string, { value: string; expiresAt: number }>();
  public failNextSet = false;
  public failNextGet = false;
  public failNextDel = false;

  private prune(key: string): void {
    const entry = this.store.get(key);
    if (entry && entry.expiresAt <= Date.now()) {
      this.store.delete(key);
    }
  }

  async set(
    key: string,
    value: string,
    options?: { NX?: boolean; PX?: number },
  ): Promise<"OK" | null> {
    if (this.failNextSet) {
      this.failNextSet = false;
      throw new Error("redis set failed");
    }
    this.prune(key);
    if (options?.NX && this.store.has(key)) {
      return null;
    }
    const ttlMs = options?.PX ?? 60_000;
    this.store.set(key, { value, expiresAt: Date.now() + ttlMs });
    return "OK";
  }

  async get(key: string): Promise<string | null> {
    if (this.failNextGet) {
      this.failNextGet = false;
      throw new Error("redis get failed");
    }
    this.prune(key);
    return this.store.get(key)?.value ?? null;
  }

  async del(key: string): Promise<number> {
    if (this.failNextDel) {
      this.failNextDel = false;
      throw new Error("redis del failed");
    }
    this.prune(key);
    return this.store.delete(key) ? 1 : 0;
  }
}

describe("SEP-10 consumed-challenge state sharing", () => {
  const challengeId = "challenge-abc-123";
  const ttlMs = 60_000;

  it("rejects a challenge replayed against a second server instance sharing the store", async () => {
    const shared = new InMemorySep10ChallengeStore();

    // Instance A consumes the challenge.
    const first = await shared.consume(challengeId, ttlMs);
    expect(first).toBe(true);

    // Instance B, backed by the same shared store, must reject the replay.
    const second = await shared.consume(challengeId, ttlMs);
    expect(second).toBe(false);
  });

  it("allows consumption again once the challenge TTL has expired", async () => {
    const store = new InMemorySep10ChallengeStore();
    const shortTtl = 25;

    expect(await store.consume(challengeId, shortTtl)).toBe(true);
    expect(await store.consume(challengeId, shortTtl)).toBe(false);

    await new Promise((r) => setTimeout(r, shortTtl + 25));

    // After expiry the challenge id is no longer marked consumed.
    expect(await store.consume(challengeId, shortTtl)).toBe(true);
  });

  it("permits exactly one winner under concurrent consumption attempts", async () => {
    const store = new InMemorySep10ChallengeStore();

    const results = await Promise.all(
      Array.from({ length: 10 }, () => store.consume(challengeId, ttlMs)),
    );

    expect(results.filter((r) => r).length).toBe(1);
    expect(results.filter((r) => !r).length).toBe(9);
  });

  it("treats empty or malformed challenge ids as invalid input", async () => {
    const store = new InMemorySep10ChallengeStore();

    await expect(store.consume("", ttlMs)).rejects.toThrow();
    await expect(store.consume("   ", ttlMs)).rejects.toThrow();
    await expect(store.consume(challengeId, 0)).rejects.toThrow();
    await expect(store.consume(challengeId, -100)).rejects.toThrow();
  });

  it("rejects an expired challenge presented for verification", async () => {
    const store = new InMemorySep10ChallengeStore();
    const expiredAt = Date.now() - 1_000;

    // A challenge whose validity window already elapsed must be rejected
    // before any consumption state is recorded.
    expect(store.isExpired(expiredAt)).toBe(true);
    expect(store.isExpired(Date.now() + 60_000)).toBe(false);
  });

  it("shares consumed state across instances via the Redis-backed store", async () => {
    const redis = new FakeRedisClient();
    const instanceA = new RedisSep10ChallengeStore(redis);
    const instanceB = new RedisSep10ChallengeStore(redis);

    expect(await instanceA.consume(challengeId, ttlMs)).toBe(true);
    expect(await instanceB.consume(challengeId, ttlMs)).toBe(false);
  });

  it("fails closed when the backing store errors during consumption", async () => {
    const redis = new FakeRedisClient();
    const store = new RedisSep10ChallengeStore(redis);

    redis.failNextSet = true;
    await expect(store.consume(challengeId, ttlMs)).rejects.toThrow();

    // A subsequent healthy call still works and does not treat the failed
    // attempt as a successful consumption.
    expect(await store.consume(challengeId, ttlMs)).toBe(true);
  });

  it("fails closed when the backing store errors during a lookup", async () => {
    const redis = new FakeRedisClient();
    const store = new RedisSep10ChallengeStore(redis);

    redis.failNextGet = true;
    await expect(store.isConsumed(challengeId)).rejects.toThrow();
  });

  it("exposes a store interface compatible with both implementations", () => {
    const stores: Sep10ChallengeStore[] = [
      new InMemorySep10ChallengeStore(),
      new RedisSep10ChallengeStore(new FakeRedisClient()),
    ];

    for (const store of stores) {
      expect(typeof store.consume).toBe("function");
      expect(typeof store.isConsumed).toBe("function");
    }
  });
});
