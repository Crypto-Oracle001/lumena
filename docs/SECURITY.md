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

### 8. Share SEP-10 Consumed-Challenge State Across Instances

SEP-10 challenges are single-use: once a challenge has been verified, its identifier must be rejected if replayed. By default the consumed-challenge set is held in process memory, which is only safe when a single server instance handles all authentication traffic. When running multiple instances behind a load balancer, a challenge consumed by one instance would still be accepted by another, allowing replay.

Configure a shared store so all instances observe the same consumed-challenge state:

- Set `SEP10_CHALLENGE_STORE=redis` (or pass `sep10ChallengeStore: 'redis'` in `ServerOpts`) to use the Redis-backed store.
- Set `REDIS_URL` (or pass `redisUrl` in `ServerOpts`) to point at the shared Redis instance. All instances must use the same Redis database.
- The default `memory` store remains the backwards-compatible default for single-instance deployments.

**TTL behaviour:** Each consumed challenge is written with a TTL equal to the challenge's remaining validity window plus a clock-skew margin, so entries expire automatically and the store does not grow without bound. A challenge whose TTL has elapsed is no longer valid anyway, so expiry never re-enables a replay.

**Clock-skew margin:** Instances may have slightly different clocks. The TTL is extended by a configurable skew margin (`SEP10_CHALLENGE_TTL_SKEW_MS`, default 60 seconds) so that an entry is never evicted before every instance considers the challenge expired. Do not set this to zero in multi-instance deployments.

**Failure semantics (fail-closed):** If the shared store is unreachable or returns an error while checking or recording a consumed challenge, verification **fails closed** — the challenge is rejected and the request returns an error rather than being treated as unused. This prevents an outage of the shared store from silently disabling replay protection. Ensure Redis is monitored and highly available, and size its eviction policy so consumed-challenge keys are not evicted early (use `noeviction` or a policy that does not evict volatile keys under memory pressure).

---

## Disclosure Policy

We follow [responsible disclosure](https://en.wikipedia.org/wiki/Responsible_disclosure). We ask that:

1. You give us reasonable time to investigate and remediate before public disclosure.
2. You do not exploit the vulnerability or access user data beyond what is necessary to demonstrate the issue.
3. You do not disclose the vulnerability to third parties until a fix has been released.

We will publicly acknowledge reporters in the release notes unless you prefer to remain anonymous.
