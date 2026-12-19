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

## Disclosure Policy

We follow [responsible disclosure](https://en.wikipedia.org/wiki/Responsible_disclosure). We ask that:

1. You give us reasonable time to investigate and remediate before public disclosure.
2. You do not exploit the vulnerability or access user data beyond what is necessary to demonstrate the issue.
3. You do not disclose the vulnerability to third parties until a fix has been released.

We will publicly acknowledge reporters in the release notes unless you prefer to remain anonymous.
