# Security Policy

## Supported Versions

We actively maintain the following versions of Lumen and its packages:

| Package | Supported |
| --- | --- |
| `@lumen/core` (latest) | ✅ |
| `@lumen/server` (latest) | ✅ |
| `@lumen/web-sdk` (latest) | ✅ |
| `@lumen/react` (latest) | ✅ |
| `@lumen/types` (latest) | ✅ |
| Older / pinned releases | ❌ |

---

## Reporting a Vulnerability

**Do not open a public GitHub Issue for security vulnerabilities.**

If you discover a security vulnerability in Lumen, please report it using [GitHub's private security advisory feature](https://github.com/utilityjnr1/lumena/security/advisories/new).

Include as much detail as possible:

- A clear description of the vulnerability and its potential impact.
- Steps to reproduce the issue (proof-of-concept code is helpful).
- The affected package(s) and version(s).
- Any suggested remediation or patch.

You will receive acknowledgement within **48 hours**. We aim to triage, validate, and produce a fix within **14 days** for critical or high severity issues.

---

## Automated Security Scanning

This repository uses the following automated tools to detect and prevent vulnerabilities:

### CodeQL Static Analysis

Every push to `main` and every pull request triggers a [CodeQL](https://codeql.github.com/) scan of all JavaScript and TypeScript source code using the `security-extended` query suite. Results are uploaded to the [GitHub Security tab](https://github.com/utilityjnr1/lumena/security/code-scanning).

The workflow is defined in [`.github/workflows/security.yml`](../.github/workflows/security.yml).

**How to reproduce locally:**

```bash
# Install the CodeQL CLI: https://github.com/github/codeql-action
codeql database create lumena-db --language=javascript-typescript
codeql database analyze lumena-db --format=sarif-latest --output=results.sarif \
  javascript-security-extended.qls
```

### Dependency Audit (`pnpm audit`)

Every push and pull request also runs `pnpm audit --audit-level=high`. This fails the CI pipeline if any **high** or **critical** severity vulnerability is found in the dependency tree.

The scan runs weekly (Mondays at 08:00 UTC) via a scheduled workflow to catch newly-published advisories for existing dependencies.

**How to run manually:**

```bash
# From the repository root (scans all workspace packages)
pnpm audit

# Fail only on high+ severity
pnpm audit --audit-level=high

# Output as JSON for tooling integration
pnpm audit --json
```

---

## Security Best Practices for Integrators

Because Lumen manages cryptographic keys and co-signs financial transactions, we recommend the following practices for production deployments. The full, current checklists live in
[guides/security-best-practices.md](./guides/security-best-practices.md)
(passkey RP ID and origin binding, CSP, network constants, session state
storage, and co-signer, fee-payer, and API key handling); the list below is a
summary.

### 1. Protect the Co-Signer and Fee-Payer Keys

- Store `COSIGNER_SECRET` and `FEE_PAYER_SECRET` in a secrets manager (AWS Secrets Manager, HashiCorp Vault, GCP Secret Manager) — **never** in `.env` files committed to source control.
- Use the hardware-backed signer implementations (`AwsKmsSigner`, `GcpKmsSigner`, `VaultSigner`) instead of `EnvSigner` in any environment with real funds.

### 2. Enable the API Key Middleware

Configure `API_KEY` in your environment or pass `apiKey` in `ServerOpts` to protect all server endpoints from unauthorized access. See the [Server Security section in README.md](../README.md#server-security--configuration) for details.

### 3. Configure Rate Limiting

Set `RATE_LIMIT_WINDOW_MS` and `RATE_LIMIT_MAX` appropriately for your expected traffic. Low limits on `/cosign` and `/fee-bump` protect the sponsor account from being drained by abuse.

### 4. Configure Spend Limits and Velocity Rules

Use the `PolicyEngine` to configure per-transaction and daily spend caps, destination allowlists, and velocity rules. These rules are the primary on-chain defence against malicious transactions slipping through co-signing.

### 5. Monitor the Sponsor Account Balance

Enable `SponsorMonitorService` and configure webhook alerts (`balance.low` events) so you are notified before the sponsor account drops below the reserve threshold.

### 6. Keep Dependencies Up to Date

Run `pnpm audit` regularly and update dependencies promptly when security advisories are published. The scheduled weekly workflow will open alerts in GitHub Security if new vulnerabilities are discovered.

### 7. Dispose of Key Material Promptly

`KeyManager` holds secret key material in `Uint8Array`s and performs **best-effort zeroisation**: buffers are overwritten after signing and `dispose()` wipes any remaining secret material. Call `dispose()` as soon as a `KeyManager` is no longer needed (for example in a `finally` block) and avoid keeping long-lived secret strings around.

**Caveat:** JavaScript runtimes cannot guarantee memory zeroisation. The garbage collector may copy buffers, strings are immutable and cannot be overwritten, and the engine may retain copies in registers, caches, or heap snapshots. Best-effort zeroisation narrows the exposure window but does not eliminate it — treat process memory as potentially recoverable and prefer hardware-backed signers (`AwsKmsSigner`, `GcpKmsSigner`, `VaultSigner`) for keys protecting real funds.

### 8. Rotate JWT Signing Keys with `kid`

Lumen supports signing-key rotation for JWTs using the standard `kid` (key ID) header so that keys can be rolled without invalidating active sessions.

**Configuration**

- Provide a key set of one or more signing keys, each with a unique `kid` and its secret/private key material. The first key (or the key explicitly marked as active) is used to sign new tokens.
- Tokens are always signed with a `kid` header identifying the key that produced them.
- Verification resolves the key by the token's `kid` header. Tokens without a `kid` are rejected once rotation is enabled (unless a single legacy key is explicitly configured for backwards compatibility).

**Rotation procedure**

1. Add the new key to the key set (with a new `kid`) while keeping the previous key(s) available for verification.
2. Switch the active signing key to the new `kid`.
3. Wait at least the maximum token lifetime (see below) so all previously issued tokens have expired.
4. Remove the retired key from the key set.

**Failure semantics**

- Unknown or missing `kid` → token is rejected as invalid (verification failure), never silently verified against an arbitrary key.
- Duplicate `kid` values in the key set → configuration error at startup.
- Key material is never logged; only `kid` identifiers may appear in logs.

### 9. Enforce Maximum JWT Lifetime and Bounded Clock Skew

To limit the blast radius of a leaked token, Lumen enforces an upper bound on token lifetime and a bounded tolerance for clock skew.

**Configuration**

- **Maximum lifetime**: tokens whose `exp - iat` (or `exp - nbf`) exceeds the configured maximum are rejected, even if the signature is valid. Configure a conservative maximum (for example, 15 minutes for access tokens) and issue short-lived tokens with refresh.
- **Clock skew**: verification allows a small, bounded skew (default: a few seconds, e.g. 30–60s) when checking `nbf` and `exp`. The skew is capped at a hard upper bound; configuring a larger value is rejected as a configuration error.

**Failure semantics**

- Token with `exp` in the past (beyond the allowed skew) → rejected as expired.
- Token with `nbf` in the future (beyond the allowed skew) → rejected as not yet valid.
- Token whose lifetime exceeds the configured maximum → rejected as invalid, regardless of signature validity.
- Missing `exp` → rejected (tokens must be time-bounded).
- Invalid/negative skew configuration → configuration error at startup.

### 10. CSRF and Origin Checks for Cookie-Authenticated Sessions

When sessions are carried in cookies, Lumen requires both CSRF protection and Origin validation to prevent cross-site request forgery.

**Configuration**

- **Origin check**: configure an explicit allowlist of trusted origins. Requests to state-changing endpoints (non-`GET`/`HEAD`/`OPTIONS`) must carry an `Origin` (or `Referer`) header matching the allowlist. Requests with a missing or mismatched origin are rejected.
- **CSRF token**: issue a per-session CSRF token (double-submit cookie or synchronizer token) and require it on state-changing requests via a dedicated header (e.g. `X-CSRF-Token`). The token must match the session-bound value using a constant-time comparison.
- **Cookie attributes**: session cookies must be set with `HttpOnly`, `Secure` (in production), and an appropriate `SameSite` policy (`Lax` or `Strict`).

**Failure semantics**

- Missing or mismatched `Origin`/`Referer` on a state-changing request → `403 Forbidden`.
- Missing or invalid CSRF token → `403 Forbidden`; the session is not mutated.
- Safe methods (`GET`, `HEAD`, `OPTIONS`) are exempt from CSRF token checks but still subject to origin checks where applicable.
- Origin allowlist entries must be exact scheme + host (+ port); wildcard or malformed entries are rejected as a configuration error at startup.

---

## Built-in Security Controls

The following controls are enforced by the Lumen packages themselves. Each section documents the expected behavior, configuration, and failure semantics.

### Log Redaction

Lumen redacts sensitive material before anything is written to logs.

**Behavior**

- `Authorization` headers (any casing, e.g. `authorization`, `Authorization`) are replaced with a fixed placeholder (`[REDACTED]`). The scheme and credential are never emitted.
- Signing payloads (XDR envelopes, transaction hashes, and raw signing input passed to signers) are redacted from log output.
- Redaction is applied recursively to nested objects and arrays, and is applied to both structured logger fields and formatted messages.
- Redaction is best-effort and never throws: if a value cannot be inspected (e.g. a circular reference or a getter that throws), the value is replaced with the placeholder rather than logged verbatim.

**Configuration**

- Redaction is **enabled by default** and requires no configuration.
- Additional sensitive keys can be added via the logger's `redactKeys` option (an array of key names or patterns). The default set always includes authorization headers and signing payloads and cannot be disabled.
- Redaction applies to the built-in logger used by `@lumen/server`; custom loggers passed by integrators are responsible for their own redaction.

**Failure semantics**

- Redaction failures are swallowed and degrade to redacting the entire offending value. A redaction failure must never cause a request to fail or leak the original value.
- Logging never blocks or alters request handling.

### Maximum Operation Count on Submitted Transactions

Submitted transactions are bounded to prevent resource-exhaustion and fee-drain attacks.

**Behavior**

- Every transaction submitted to `/cosign` and `/fee-bump` is checked for its operation count before any signing or policy evaluation occurs.
- Transactions with zero operations or with more operations than the configured maximum are rejected.

**Configuration**

- `MAX_OPERATIONS` (or `maxOperations` in `ServerOpts`) sets the maximum number of operations per transaction.
- The default is **100**, matching the Stellar network protocol limit. Values must be positive integers; invalid configuration fails fast at server startup.

**Failure semantics**

- Exceeding the limit returns HTTP `400` with a structured error (`code: "MAX_OPERATIONS_EXCEEDED"`) and the observed and maximum counts. No signing, fee-bumping, or policy side effects occur.
- Malformed transactions that cannot be parsed are rejected with `400` (`code: "INVALID_TRANSACTION"`).

### Fee-Bump Inner and Outer Transaction Invariants

Fee-bump requests are validated against the invariants required by the Stellar protocol before the fee payer signs.

**Behavior**

- The outer fee-bump transaction must contain exactly one operation, and that operation must be a fee-bump operation.
- The inner transaction must be present, must not itself be a fee-bump transaction (no nested fee bumps), and must have a valid sequence number and source account.
- The fee-bump fee must be greater than or equal to the inner transaction's fee, and the fee-bump source account must be a valid, funded account.
- The inner transaction's signatures are preserved; the fee payer only adds its signature to the outer envelope.

**Configuration**

- No configuration is required; these invariants are always enforced.

**Failure semantics**

- Any violated invariant returns HTTP `400` with a structured error (`code: "INVALID_FEE_BUMP"`) describing which invariant failed. The fee payer never signs an envelope that fails validation.
- Validation happens before policy evaluation and before any network submission.

### Co-Sign Approval Binding

Co-sign approvals are cryptographically bound to the exact transaction and network they were issued for, preventing replay and cross-network reuse.

**Behavior**

- Each approval is bound to the transaction hash (the hash of the transaction envelope being co-signed) and to the Stellar network passphrase / network identifier.
- An approval issued for one transaction hash or network cannot be used to authorize a different transaction or the same transaction on another network.
- The binding is verified at co-sign time, before the co-signer key is used.

**Configuration**

- The network is taken from the server's configured `NETWORK_PASSPHRASE` (or `networkPassphrase` in `ServerOpts`). There is no per-request override.
- Approvals carry their binding in the signed approval payload; no additional configuration is required.

**Failure semantics**

- A mismatched transaction hash or network returns HTTP `400` with a structured error (`code: "APPROVAL_BINDING_MISMATCH"`). The co-signer does not sign.
- Approvals that are missing a binding, malformed, or expired are rejected with the same error code. Failures are logged (with redaction applied) and never fall back to unbound signing.

---

## Disclosure Policy

We follow [responsible disclosure](https://en.wikipedia.org/wiki/Responsible_disclosure). We ask that:

1. You give us reasonable time to investigate and remediate before public disclosure.
2. You do not exploit the vulnerability or access user data beyond what is necessary to demonstrate the issue.
3. You do not disclose the vulnerability to third parties until a fix has been released.

We will publicly acknowledge reporters in the release notes unless you prefer to remain anonymous.
