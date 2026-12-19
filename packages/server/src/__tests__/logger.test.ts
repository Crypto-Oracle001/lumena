import { describe, it, expect } from "vitest";
import { Writable } from "node:stream";
import pino from "pino";
import { logger, httpLogger, REDACT_PATHS, REDACTED } from "../logger.js";

function captureStream(): { stream: Writable; lines: () => string[] } {
  const chunks: string[] = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      chunks.push(chunk.toString());
      cb();
    },
  });
  return {
    stream,
    lines: () =>
      chunks
        .join("")
        .split("\n")
        .filter((l) => l.trim().length > 0),
  };
}

function createTestLogger(redactPaths: string[] = REDACT_PATHS) {
  const { stream, lines } = captureStream();
  const instance = pino(
    {
      redact: {
        paths: redactPaths,
        censor: REDACTED,
      },
    },
    stream,
  );
  return { instance, lines };
}

describe("logger", () => {
  it("initializes pino logger instance", () => {
    expect(logger).toBeDefined();
    expect(typeof logger.info).toBe("function");
    expect(typeof logger.error).toBe("function");
  });

  it("initializes httpLogger middleware", () => {
    expect(httpLogger).toBeDefined();
    expect(typeof httpLogger).toBe("function");
  });

  it("exports redaction constants", () => {
    expect(Array.isArray(REDACT_PATHS)).toBe(true);
    expect(REDACT_PATHS.length).toBeGreaterThan(0);
    expect(typeof REDACTED).toBe("string");
    expect(REDACTED.length).toBeGreaterThan(0);
  });

  describe("redaction", () => {
    it("redacts Authorization headers case-insensitively", () => {
      const { instance, lines } = createTestLogger();
      instance.info(
        {
          headers: {
            authorization: "Bearer secret-token",
            Authorization: "Bearer secret-token-2",
            AUTHORIZATION: "Bearer secret-token-3",
          },
        },
        "request",
      );
      const output = lines().join("\n");
      expect(output).not.toContain("secret-token");
      expect(output).toContain(REDACTED);
    });

    it("redacts x-api-key headers case-insensitively", () => {
      const { instance, lines } = createTestLogger();
      instance.info(
        {
          headers: {
            "x-api-key": "super-secret-key",
            "X-API-KEY": "super-secret-key-2",
          },
        },
        "request",
      );
      const output = lines().join("\n");
      expect(output).not.toContain("super-secret-key");
      expect(output).toContain(REDACTED);
    });

    it("redacts cookie and set-cookie headers", () => {
      const { instance, lines } = createTestLogger();
      instance.info(
        {
          headers: {
            cookie: "session=abc123",
            "set-cookie": "session=def456; HttpOnly",
          },
        },
        "request",
      );
      const output = lines().join("\n");
      expect(output).not.toContain("abc123");
      expect(output).not.toContain("def456");
      expect(output).toContain(REDACTED);
    });

    it("redacts nested signing payload fields (xdr, signature, secret)", () => {
      const { instance, lines } = createTestLogger();
      instance.info(
        {
          signing: {
            payload: {
              xdr: "AAAAAgAAAABsecretxdr",
              signature: "sig-secret-value",
              secret: "top-secret-seed",
            },
          },
        },
        "signing",
      );
      const output = lines().join("\n");
      expect(output).not.toContain("secretxdr");
      expect(output).not.toContain("sig-secret-value");
      expect(output).not.toContain("top-secret-seed");
      expect(output).toContain(REDACTED);
    });

    it("supports configurable extra redaction patterns", () => {
      const extra = [...REDACT_PATHS, "custom.token", "*.password"];
      const { instance, lines } = createTestLogger(extra);
      instance.info(
        {
          custom: { token: "custom-secret-token" },
          nested: { password: "hunter2" },
        },
        "custom",
      );
      const output = lines().join("\n");
      expect(output).not.toContain("custom-secret-token");
      expect(output).not.toContain("hunter2");
      expect(output).toContain(REDACTED);
    });

    it("preserves non-sensitive fields", () => {
      const { instance, lines } = createTestLogger();
      instance.info(
        {
          headers: {
            authorization: "Bearer secret-token",
            "content-type": "application/json",
          },
          method: "POST",
          path: "/api/v1/transactions",
        },
        "request",
      );
      const output = lines().join("\n");
      expect(output).not.toContain("secret-token");
      expect(output).toContain("application/json");
      expect(output).toContain("/api/v1/transactions");
    });

    it("fails closed when redaction throws", () => {
      const { stream, lines } = captureStream();
      const throwingLogger = pino(
        {
          redact: {
            paths: REDACT_PATHS,
            censor: () => {
              throw new Error("redaction failure");
            },
          },
        },
        stream,
      );

      expect(() =>
        throwingLogger.info(
          { headers: { authorization: "Bearer secret-token" } },
          "request",
        ),
      ).toThrow();

      const output = lines().join("\n");
      expect(output).not.toContain("secret-token");
    });
  });
});