# Policy Engine Configuration Spec

The Lumen `PolicyEngine` allows integrators to enforce rules on wallets before the co-signer service signs any transaction. This document describes the typescript interfaces, JSON schemas, and API payloads for configuring spend limits, transaction velocity, and destination allowlists.

---

## Table of Contents
1. [TypeScript Interfaces](#1-typescript-interfaces)
2. [JSON Schema](#2-json-schema)
3. [API Reference](#3-api-reference)
   - [POST /policy](#post-policy)
   - [GET /policy/:walletId](#get-policywalletid)
   - [GET /policy/:walletId/export](#get-policywalletidexport)
   - [POST /policy/import](#post-policyimport)
   - [POST /policy/:walletId/rollback](#post-policywalletidrollback)
   - [POST /policy/:walletId/dry-run](#post-policywalletiddry-run)
   - [GET /policy/:walletId/versions](#get-policywalletidversions)
   - [GET /policy/:walletId/versions/:version](#get-policywalletidversionsversion)
   - [POST /policy/:walletId/preview](#post-policywalletidpreview)
4. [Example Configurations](#4-example-configurations)
   - [Spend Limit Policy](#spend-limit-policy)
   - [USD Spend Limit Policy](#usd-spend-limit-policy)
   - [Velocity Check Policy](#velocity-check-policy)
   - [Allowlist Policy](#allowlist-policy)
   - [Combined Multi-Rule Policy](#combined-multi-rule-policy)
5. [Worked Examples for Every Rule Type](#5-worked-examples-for-every-rule-type)
   - [Example Fixtures](#example-fixtures)
   - [Rule Type Matrix](#rule-type-matrix)
   - [Running the Examples in CI](#running-the-examples-in-ci)
6. [Evaluation Reason Codes](#6-evaluation-reason-codes)
7. [Policy Export and Import](#7-policy-export-and-import)
8. [Rollback to a Previously Approved Policy Version](#8-rollback-to-a-previously-approved-policy-version)
9. [Policy Dry-Run and Structured Rule Decisions](#9-policy-dry-run-and-structured-rule-decisions)
10. [Policy Versioning and Immutable Evaluation Snapshots](#10-policy-versioning-and-immutable-evaluation-snapshots)
11. [Policy Change Preview and Impact Summary](#11-policy-change-preview-and-impact-summary)

---

## 1. TypeScript Interfaces

The policy-related types are exported by the `@lumen/types` package:

```typescript
export interface Policy {
  id: string;          // Automatically generated UUID
  walletId: string;    // The public Stellar address of the user wallet
  rules: PolicyRule[]; // Array of active rules applied to this wallet
  createdAt: Date;     // Server creation timestamp
}

export type PolicyRule =
  | SpendLimit
  | UsdSpendLimit
  | VelocityRule
  | AllowlistRule
  | AssetAllowlistRule
  | SessionKeyPolicyRule
  | TimeBoundsRule;

/**
 * Optional activation/expiry window shared by every rule and by the policy
 * itself. All timestamps are Unix seconds (UTC).
 *
 * - `notBefore` (optional): the rule is inactive before this instant.
 * - `expiresAt` (optional): the rule is inactive at or after this instant.
 *
 * Both bounds are inclusive of the start and exclusive of the end:
 * `notBefore <= now < expiresAt`. When both are omitted the rule is always
 * active (backwards-compatible default).
 */
export interface PolicyWindow {
  notBefore?: number;
  expiresAt?: number;
}

/**
 * Optional inheritance metadata. A policy or rule may inherit from a parent
 * policy (by id) and explicitly override individual rules.
 */
export interface PolicyInheritance {
  parentPolicyId?: string;
  /** Rule types that are explicitly overridden by this policy. */
  overrides?: PolicyRule["type"][];
}

/**
 * Limits spend amounts for specific assets.
 */
export interface SpendLimit {
  type: "spend_limit";
  asset: string;       // "native" (for XLM) or a specific asset code
  maxPerTx: string;    // Decimal string representing max amount per transaction
  maxDaily: string;    // Decimal string representing max cumulative amount per day
}

/**
 * Limits spend amounts expressed in USD, using an on-chain oracle price feed
 * (e.g. Reflector/Band/Pyth or a mock Soroban oracle) to convert asset amounts
 * to their USD equivalent before authorizing a payment.
 *
 * The oracle consumer contract lives in `contracts/oracle-spend-limit/`.
 */
export interface UsdSpendLimit {
  type: "usd_spend_limit";
  asset: string;          // "native" (for XLM) or a specific asset code
  maxPerTxUsd: string;    // Decimal string, max USD value per transaction
  maxDailyUsd: string;    // Decimal string, max cumulative USD value per day
  oracle: OracleConfig;   // Price feed the consumer reads from
}

/**
 * Configuration for the oracle price feed consumed by the USD spend limit.
 */
export interface OracleConfig {
  contractId: string;     // Address of the oracle contract (e.g. Reflector)
  assetKey: string;       // Asset identifier the oracle prices (e.g. "XLM")
  maxPriceAgeSeconds: number; // Max acceptable age of a price before it is stale
}

/**
 * Prevents transaction spam or limits transaction frequency.
 */
export interface VelocityRule {
  type: "velocity";
  maxTransactions: number; // Max number of transactions permitted
  windowMinutes: number;   // Rolling window size in minutes
}

/**
 * Restricts outgoing payments only to pre-approved destinations.
 */
export interface AllowlistRule {
  type: "allowlist";
  destinations: string[]; // List of allowed destination Stellar G... public keys
  /**
   * Optional destination memo requirement. When present, the payment must
   * carry a memo that satisfies the requirement.
   */
  memo?: DestinationMemoRequirement;
}

/**
 * Destination memo requirement for payment policies.
 *
 * - `required`: when `true`, a memo must be present. Defaults to `false`.
 * - `format`: optional regex the memo text must match (e.g. `^INV-[0-9]+$`).
 * - `minLength` / `maxLength`: inclusive bounds on the memo text length.
 */
export interface DestinationMemoRequirement {
  required?: boolean;
  format?: string;
  minLength?: number;
  maxLength?: number;
}

/**
 * Restricts outgoing payments to approved asset codes and/or approved asset
 * issuers. Both lists are evaluated together: an asset is allowed only if it
 * satisfies every configured restriction.
 */
export interface AssetAllowlistRule {
  type: "asset_allowlist";
  assets?: string[];   // Allowed asset codes ("native" for XLM)
  issuers?: string[];  // Allowed asset issuer Stellar G... public keys
}

export interface SessionKeyPolicyRule {
  type: "session_key";
  sessionPublicKey: string;
  maxSpend: string;
  expiresAt: number;
}

export interface TimeBoundsRule {
  type: "timebounds";
  maxWindowSeconds?: number;
  allowUnbounded?: boolean;
}
```

### Activation and expiry windows (#645)

Every rule may carry an optional `window` (`PolicyWindow`). A policy may also
carry a top-level `window` that applies to all of its rules.

- **Defaults:** when `window` is omitted, or when `notBefore`/`expiresAt` are
  omitted, the rule is always active. This preserves backwards compatibility
  with existing policies.
- **Boundary behavior:** the window is half-open — `notBefore <= now < expiresAt`.
  A transaction evaluated exactly at `notBefore` is **allowed**; a transaction
  evaluated exactly at `expiresAt` is **denied**.
- **Inactive rules:** a rule whose window has not yet started or has already
  expired is skipped during evaluation (it does not deny the transaction). If
  every rule is inactive, the policy allows the transaction.
- **Invalid windows:** `notBefore` must be less than `expiresAt` when both are
  present; otherwise the policy is rejected at creation/import time with
  `RULE_INVALID_INPUT`.

### Policy inheritance and override precedence (#646)

A policy may declare `inheritance.parentPolicyId` to inherit the rules of a
parent policy. Inheritance is resolved at evaluation time.

- **Precedence:** rules defined on the child policy always take precedence over
  inherited rules of the same `type`. A child rule with the same `type` as an
  inherited rule replaces it entirely (no field-level merging). Use
  `inheritance.overrides` to make the override explicit; an implicit override
  (same `type`, not listed) is still honored but logs a warning.
- **Ordering:** inherited rules that are not overridden are evaluated after the
  child's own rules, in the parent's declaration order.
- **Cycle detection:** inheritance chains are walked with cycle detection. A
  cycle (including a self-reference) is rejected with
  `RULE_INHERITANCE_CYCLE`.
- **Missing parent:** if `parentPolicyId` does not resolve to an existing
  policy, evaluation fails closed with `RULE_INHERITANCE_PARENT_MISSING`.
- **Depth limit:** inheritance chains deeper than 8 levels are rejected with
  `RULE_INHERITANCE_CYCLE` to bound evaluation cost.

### Asset issuer allowlists (#647)

`asset_allowlist` rules accept an optional `issuers` array alongside `assets`.
Both restrictions are combined with logical AND:

- If only `assets` is configured, the asset code must be in `assets`.
- If only `issuers` is configured, the asset issuer must be in `issuers`.
- If both are configured, the asset must satisfy **both** restrictions.
- `native` (XLM) has no issuer and therefore fails an `issuers` restriction
  unless `native` is explicitly listed in `assets` and the rule has no
  `issuers` restriction.
- A failure of either restriction returns `RULE_ASSET_NOT_ALLOWED`; the
  `reason` string identifies which restriction failed.

### Destination memo requirements (#652)

`allowlist` rules may carry a `memo` requirement:

- `required` defaults to `false`. When `true`, a payment without a memo is
  denied with `RULE_MEMO_REQUIRED`.
- `format` is a regular expression the memo text must match; a mismatch is
  denied with `RULE_MEMO_FORMAT_INVALID`.
- `minLength` / `maxLength` are inclusive bounds on the memo text length; a
  violation is denied with `RULE_MEMO_LENGTH_INVALID`.
- When `memo` is omitted, no memo checks are performed (backwards-compatible
  default).
- Memo checks run only after the destination itself is approved.

---

## 2. JSON Schema

Integrators can use the JSON schema below to validate payloads or autogenerate client models. This schema defines the structure for the `POST /policy` request body.

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "CreatePolicyRequest",
  "type": "object",
  "required": ["walletId", "rules"],
  "properties": {
    "walletId": {
      "type": "string",
      "pattern": "^G[A-Z2-7]{55}$",
      "description": "The Stellar G-address representing the user's wallet."
    },
    "rules": {
      "type": "array",
      "minItems": 1,
      "items": {
        "$ref": "#/definitions/PolicyRule"
      },
      "description": "An array of rules to evaluate before co-signing a transaction."
    }
  },
  "definitions": {
    "PolicyRule": {
      "type": "object",
      "discriminator": {
        "propertyName": "type"
      },
      "oneOf": [
        {
          "title": "SpendLimit",
          "type": "object",
          "required": ["type", "asset", "maxPerTx", "maxDaily"],
          "properties": {
            "type": {
              "type": "string",
              "const": "spend_limit"
            },
            "asset": {
              "type": "string",
              "description": "Asset identifier. Use 'native' for XLM."
            },
            "maxPerTx": {
              "type": "string",
              "pattern": "^[0-9]+(?:\\.[0-9]+)?$",
              "description": "Maximum amount permitted in a single transaction (decimal string)."
            },
            "maxDaily": {
              "type": "string",
              "pattern": "^[0-9]+(?:\\.[0-9]+)?$",
              "description": "Maximum aggregate amount permitted within 24 hours (decimal string)."
            }
          }
        },
        {
          "title": "UsdSpendLimit",
          "type": "object",
          "required": ["type", "asset", "maxPerTxUsd", "maxDailyUsd", "oracle"],
          "properties": {
            "type": {
              "type": "string",
              "const": "usd_spend_limit"
            },
            "asset": {
              "type": "string",
              "description": "Asset identifier. Use 'native' for XLM."
            },
            "maxPerTxUsd": {
              "type": "string",
              "pattern": "^[0-9]+(?:\\.[0-9]+)?$",
              "description": "Maximum USD value permitted in a single transaction (decimal string)."
            },
            "maxDailyUsd": {
              "type": "string",
              "pattern": "^[0-9]+(?:\\.[0-9]+)?$",
              "description": "Maximum aggregate USD value permitted within 24 hours (decimal string)."
            },
            "oracle": {
              "type": "object",
              "required": ["contractId", "assetKey", "maxPriceAgeSeconds"],
              "properties": {
                "contractId": {
                  "type": "string",
                  "description": "Address of the oracle contract (e.g. Reflector)."
                },
                "assetKey": {
                  "type": "string",
                  "description": "Asset identifier the oracle prices (e.g. 'XLM')."
                },
                "maxPriceAgeSeconds": {
                  "type": "integer",
                  "minimum": 1,
                  "description": "Maximum acceptable age of a price before it is treated as stale."
                }
              }
            }
          }
        },
        {
          "title": "VelocityRule",
          "type": "object",
          "required": ["type", "maxTransactions", "windowMinutes"],
          "properties": {
            "type": {
              "type": "string",
              "const": "velocity"
            },
            "maxTransactions": {
              "type": "integer",
              "minimum": 1,
              "description": "Maximum number of transactions allowed in the window."
            },
            "windowMinutes": {
              "type": "integer",
              "minimum": 1,
              "description": "Rolling window size in minutes."
            }
          }
        },
        {
          "title": "AllowlistRule",
          "type": "object",
          "required": ["type", "destinations"],
          "properties": {
            "type": {
              "type": "string",
              "const": "allowlist"
            },
            "destinations": {
              "type": "array",
              "items": {
                "type": "string",
                "pattern": "^G[A-Z2-7]{55}$",
                "description": "Stellar public address (G...)."
              },
              "description": "Approved destination addresses."
            },
            "memo": {
              "type": "object",
              "properties": {
                "required": { "type": "boolean", "default": false },
                "format": { "type": "string" },
                "minLength": { "type": "integer", "minimum": 0 },
                "maxLength": { "type": "integer", "minimum": 0 }
              },
              "description": "Optional destination memo requirement."
            }
          }
        },
        {
          "title": "AssetAllowlistRule",
          "type": "object",
          "required": ["type"],
          "properties": {
            "type": {
              "type": "string",
              "const": "asset_allowlist"
            },
            "assets": {
              "type": "array",
              "items": { "type": "string" },
              "description": "Allowed asset codes. Use 'native' for XLM."
            },
            "issuers": {
              "type": "array",
              "items": {
                "type": "string",
                "pattern": "^G[A-Z2-7]{55}$"
              },
              "description": "Allowed asset issuer addresses."
            }
          }
        }
      ]
    }
  }
}
```

---

## 3. API Reference

### POST `/policy`

Registers or updates the co-signing policy rules associated with a wallet.

- **URL**: `/policy`
- **Method**: `POST`
- **Headers**:
  - `Content-Type: application/json`

#### Request Body
```json
{
  "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "100.0",
      "maxDaily": "500.0"
    }
  ]
}
```

#### Response (200 OK)
Returns the created policy containing the generated `id` and `createdAt` timestamp.
```json
{
  "id": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
  "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "100.0",
      "maxDaily": "500.0"
    }
  ],
  "createdAt": "2026-07-16T13:40:00.000Z"
}
```

### GET `/policy/:walletId`

Retrieves the policy currently configured for the specified wallet.

- **URL**: `/policy/:walletId`
- **Method**: `GET`

#### Response (200 OK)
```json
{
  "id": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
  "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "100.0",
      "maxDaily": "500.0"
    }
  ],
  "createdAt": "2026-07-16T13:40:00.000Z"
}
```

#### Response (404 Not Found)
Returned when no policy configuration exists for the provided `walletId`.
```json
{
  "error": "No policy found"
}
```

### GET `/policy/:walletId/export`

Exports the currently active policy for a wallet as a portable, versioned
document. The exported document is self-describing and can be re-imported on
another wallet or environment via `POST /policy/import`.

- **URL**: `/policy/:walletId/export`
- **Method**: `GET`

#### Response (200 OK)
```json
{
  "schemaVersion": 1,
  "exportedAt": "2026-07-16T13:40:00.000Z",
  "policy": {
    "id": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
    "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
    "version": 3,
    "rules": [
      {
        "type": "spend_limit",
        "asset": "native",
        "maxPerTx": "100.0",
        "maxDaily": "500.0"
      }
    ],
    "createdAt": "2026-07-16T13:40:00.000Z"
  }
}
```

#### Response (404 Not Found)
Returned when no policy configuration exists for the provided `walletId`.
```json
{
  "error": "No policy found"
}
```

### POST `/policy/import`

Imports a policy document produced by `GET /policy/:walletId/export`. The
document is validated against the policy JSON schema (see
[Policy Export and Import](#7-policy-export-and-import)) before it is stored.

- **URL**: `/policy/import`
- **Method**: `POST`
- **Headers**:
  - `Content-Type: application/json`

#### Request Body
```json
{
  "schemaVersion": 1,
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200"
    }
  ]
}
```

#### Response (200 OK)
Returns the imported policy, including the newly assigned `id` and `version`.
```json
{
  "id": "d2b3f4a5-6c7d-8e9f-0a1b-2c3d4e5f6a7b",
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "version": 1,
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200"
    }
  ],
  "createdAt": "2026-07-16T13:45:00.000Z"
}
```

#### Response (400 Bad Request)
Returned when the document fails schema validation. The `errors` array lists
each validation failure with a JSON pointer to the offending field.
```json
{
  "error": "Invalid policy document",
  "errors": [
    {
      "path": "/rules/0/maxPerTx",
      "message": "must match pattern ^[0-9]+(?:\\.[0-9]+)?$"
    }
  ]
}
```

### POST `/policy/:walletId/rollback`

Restores a previously approved policy version for the wallet. The target
version must exist in the wallet's approved version history; rollback creates a
new version whose contents match the target version, so history is never
rewritten.

- **URL**: `/policy/:walletId/rollback`
- **Method**: `POST`
- **Headers**:
  - `Content-Type: application/json`

#### Request Body
```json
{
  "version": 2
}
```

#### Response (200 OK)
```json
{
  "id": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
  "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "version": 4,
  "rolledBackFrom": 2,
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200"
    }
  ],
  "createdAt": "2026-07-16T14:00:00.000Z"
}
```

#### Response (404 Not Found)
Returned when the wallet has no policy or the requested version does not exist.
```json
{
  "error": "Policy version not found"
}
```

#### Response (409 Conflict)
Returned when the requested version is not in an approved state and therefore
cannot be rolled back to.
```json
{
  "error": "Policy version is not approved"
}
```

### POST `/policy/:walletId/dry-run`

Evaluates a candidate transaction against the wallet's active policy **without**
co-signing, persisting state, or consuming velocity/spend counters. The response
contains a structured per-rule decision list so integrators can explain exactly
why a transaction would be allowed or denied.

- **URL**: `/policy/:walletId/dry-run`
- **Method**: `POST`
- **Headers**:
  - `Content-Type: application/json`

#### Request Body
```json
{
  "transaction": {
    "source": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
    "destination": "GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
    "asset": "native",
    "amount": "10",
    "operations": 1,
    "feeStroops": 100
  },
  "now": 1785542400
}
```

`now` is optional (Unix seconds, UTC). When omitted the server clock is used.
Supplying `now` lets integrators test activation/expiry windows and session key
expiry deterministically.

#### Response (200 OK)
```json
{
  "allowed": false,
  "reasonCode": "RULE_SPEND_LIMIT_EXCEEDED",
  "reason": "amount 75 exceeds maxPerTx 50",
  "policyId": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
  "policyVersion": 3,
  "evaluatedAt": "2026-07-16T13:40:00.000Z",
  "decisions": [
    {
      "ruleType": "spend_limit",
      "ruleIndex": 0,
      "allowed": false,
      "reasonCode": "RULE_SPEND_LIMIT_EXCEEDED",
      "reason": "amount 75 exceeds maxPerTx 50"
    },
    {
      "ruleType": "velocity",
      "ruleIndex": 1,
      "allowed": true,
      "reasonCode": "POLICY_ALLOWED",
      "reason": "rule passed"
    }
  ]
}
```

#### Response (404 Not Found)
Returned when no policy configuration exists for the provided `walletId`.
```json
{
  "error": "No policy found"
}
```

#### Response (400 Bad Request)
Returned when the transaction payload is malformed.
```json
{
  "error": "Invalid transaction",
  "reasonCode": "RULE_INVALID_INPUT"
}
```

### GET `/policy/:walletId/versions`

Lists the immutable version history for a wallet's policy, newest first.

- **URL**: `/policy/:walletId/versions`
- **Method**: `GET`

#### Response (200 OK)
```json
{
  "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "versions": [
    {
      "version": 3,
      "status": "active",
      "createdAt": "2026-07-16T13:40:00.000Z",
      "snapshotId": "snap_9f0a1b2c3d4e"
    },
    {
      "version": 2,
      "status": "superseded",
      "createdAt": "2026-07-15T09:00:00.000Z",
      "snapshotId": "snap_1b2c3d4e5f6a"
    }
  ]
}
```

### GET `/policy/:walletId/versions/:version`

Retrieves a single immutable version, including its frozen evaluation snapshot.

- **URL**: `/policy/:walletId/versions/:version`
- **Method**: `GET`

#### Response (200 OK)
```json
{
  "version": 2,
  "status": "superseded",
  "createdAt": "2026-07-15T09:00:00.000Z",
  "snapshotId": "snap_1b2c3d4e5f6a",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200"
    }
  ]
}
```

#### Response (404 Not Found)
```json
{
  "error": "Policy version not found"
}
```

### POST `/policy/:walletId/preview`

Previews the impact of a proposed policy change without applying it. The
candidate rules are evaluated against a caller-supplied set of sample
transactions and compared with the currently active policy version.

- **URL**: `/policy/:walletId/preview`
- **Method**: `POST`
- **Headers**:
  - `Content-Type: application/json`

#### Request Body
```json
{
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "25",
      "maxDaily": "100"
    }
  ],
  "samples": [
    {
      "label": "payroll",
      "transaction": {
        "source": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
        "destination": "GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
        "asset": "native",
        "amount": "40"
      }
    }
  ]
}
```

#### Response (200 OK)
```json
{
  "baseVersion": 3,
  "summary": {
    "total": 1,
    "newlyDenied": 1,
    "newlyAllowed": 0,
    "unchanged": 0
  },
  "impacts": [
    {
      "label": "payroll",
      "before": {
        "allowed": true,
        "reasonCode": "POLICY_ALLOWED"
      },
      "after": {
        "allowed": false,
        "reasonCode": "RULE_SPEND_LIMIT_EXCEEDED",
        "ruleType": "spend_limit",
        "ruleIndex": 0
      },
      "change": "newly_denied"
    }
  ]
}
```

#### Response (400 Bad Request)
Returned when the candidate rules fail schema validation or `samples` is not an
array.
```json
{
  "error": "Invalid policy document",
  "errors": [
    {
      "path": "/rules/0/maxPerTx",
      "message": "must match pattern ^[0-9]+(?:\\.[0-9]+)?$"
    }
  ]
}
```

---

## 4. Example Configurations

### Spend Limit Policy

Limits user transactions to a maximum of 50 XLM per transaction, and an aggregate of 200 XLM per day.

#### Request Payload
```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200"
    }
  ]
}
```

### USD Spend Limit Policy

Limits spend by **USD value** rather than a static asset amount, so limits stay
stable when the fiat value of XLM fluctuates. The oracle consumer contract
(`contracts/oracle-spend-limit/`) reads the price feed, converts the payment
amount to USD using standard precision math, and compares the result against
`maxPerTxUsd` and `maxDailyUsd`.

- `oracle.contractId` — address of the price feed contract (e.g. Reflector).
- `oracle.assetKey` — the asset the oracle prices (e.g. `XLM`).
- `oracle.maxPriceAgeSeconds` — a price older than this is considered **stale**.

**Fail-safe behavior:** if the oracle price is stale (older than
`maxPriceAgeSeconds`) or missing (no price published for the asset), the rule
**fails closed** — the transaction is rejected and never co-signed. The consumer
does not fall back to a cached or default price.

#### Request Payload
```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "usd_spend_limit",
      "asset": "native",
      "maxPerTxUsd": "25.00",
      "maxDailyUsd": "100.00",
      "oracle": {
        "contractId": "CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
        "assetKey": "XLM",
        "maxPriceAgeSeconds": 300
      }
    }
  ]
}
```

### Velocity Check Policy

Allows a maximum of 5 transactions every 60 minutes.

#### Request Payload
```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "velocity",
      "maxTransactions": 5,
      "windowMinutes": 60
    }
  ]
}
```

### Allowlist Policy

Restricts outgoing payments to a specific set of safe addresses (e.g. withdrawal endpoints or internal storage).

#### Request Payload
```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "allowlist",
      "destinations": [
        "GBL7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2KGD3Y2Z5XQ7Y6F3",
        "GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K"
      ]
    }
  ]
}
```

### Activation and Expiry Window Policy (#645)

Rules can be scoped to a time window. The rule below is only enforced between
2026-08-01T00:00:00Z and 2026-09-01T00:00:00Z (Unix seconds).

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200",
      "window": { "notBefore": 1785542400, "expiresAt": 1788220800 }
    }
  ]
}
```

### Inherited Policy with Explicit Override (#646)

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "inheritance": {
    "parentPolicyId": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
    "overrides": ["spend_limit"]
  },
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "25",
      "maxDaily": "100"
    }
  ]
}
```

### Asset Issuer Allowlist Policy (#647)

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "asset_allowlist",
      "assets": ["USDC", "EURC"],
      "issuers": ["GBL7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2KGD3Y2Z5XQ7Y6F3"]
    }
  ]
}
```

### Destination Memo Requirement Policy (#652)

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "allowlist",
      "destinations": ["GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K"],
      "memo": { "required": true, "format": "^INV-[0-9]+$", "minLength": 5, "maxLength": 32 }
    }
  ]
}
```

### Combined Multi-Rule Policy

All rules in the array are evaluated sequentially. A transaction will only be co-signed if it passes **every** rule.

In the example below:
1. Max transaction size is 10 XLM, max daily is 50 XLM.
2. Max 3 transactions are allowed every 10 minutes.
3. Transactions can only send to the listed addresses.

#### Request Payload
```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "10",
      "maxDaily": "50"
    },
    {
      "type": "velocity",
      "maxTransactions": 3,
      "windowMinutes": 10
    },
    {
      "type": "allowlist",
      "destinations": [
        "GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K"
      ]
    }
  ]
}
```

---

## 5. Worked Examples for Every Rule Type

Every `PolicyRule` variant has a worked example: a policy JSON, a sample
transaction that **passes** the rule, and a sample transaction that is
**denied**. The examples are stored as JSON fixtures under
[`docs/examples/policy/`](./examples/policy/) and are loaded and evaluated by
the test `test/policy/examples.test.ts`, so they are verified on every CI run.

### Example Fixtures

Each rule type has three files in `docs/examples/policy/`:

| File | Contents |
| --- | --- |
| `<rule>.policy.json` | A `CreatePolicyRequest` body containing a single rule of that type. |
| `<rule>.pass.json` | A sample transaction that satisfies the rule. |
| `<rule>.deny.json` | A sample transaction that violates the rule. |

Sample transactions share a common shape:

```json
{
  "source": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "destination": "GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "asset": "native",
  "amount": "10",
  "operations": 1,
  "feeStroops": 100,
  "contractId": "CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "function": "transfer",
  "timeBounds": { "minTime": 0, "maxTime": 600 },
  "sessionPublicKey": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "usdValue": "5.00",
  "usdDailyTotal": "20.00",
  "transactionsInWindow": 1,
  "dailyTotal": "10"
}
```

Only the fields relevant to a given rule need to be present; the evaluator
ignores the rest.

### Rule Type Matrix

| Rule type | Policy fixture | Passing transaction | Denied transaction | Why the denied case fails |
| --- | --- | --- | --- | --- |
| `spend_limit` | [`spend_limit.policy.json`](./examples/policy/spend_limit.policy.json) | [`spend_limit.pass.json`](./examples/policy/spend_limit.pass.json) | [`spend_limit.deny.json`](./examples/policy/spend_limit.deny.json) | `amount` exceeds `maxPerTx` |
| `velocity` | [`velocity.policy.json`](./examples/policy/velocity.policy.json) | [`velocity.pass.json`](./examples/policy/velocity.pass.json) | [`velocity.deny.json`](./examples/policy/velocity.deny.json) | `transactionsInWindow` exceeds `maxTransactions` |
| `allowlist` | [`allowlist.policy.json`](./examples/policy/allowlist.policy.json) | [`allowlist.pass.json`](./examples/policy/allowlist.pass.json) | [`allowlist.deny.json`](./examples/policy/allowlist.deny.json) | `destination` is not in `destinations` |
| `blocklist` | [`blocklist.policy.json`](./examples/policy/blocklist.policy.json) | [`blocklist.pass.json`](./examples/policy/blocklist.pass.json) | [`blocklist.deny.json`](./examples/policy/blocklist.deny.json) | `destination` is in `destinations` |
| `asset_allowlist` | [`asset_allowlist.policy.json`](./examples/policy/asset_allowlist.policy.json) | [`asset_allowlist.pass.json`](./examples/policy/asset_allowlist.pass.json) | [`asset_allowlist.deny.json`](./examples/policy/asset_allowlist.deny.json) | `asset` is not in `assets` |
| `session_key` | [`session_key.policy.json`](./examples/policy/session_key.policy.json) | [`session_key.pass.json`](./examples/policy/session_key.pass.json) | [`session_key.deny.json`](./examples/policy/session_key.deny.json) | `sessionPublicKey` does not match or `amount` exceeds `maxSpend` |
| `timebounds` | [`timebounds.policy.json`](./examples/policy/timebounds.policy.json) | [`timebounds.pass.json`](./examples/policy/timebounds.pass.json) | [`timebounds.deny.json`](./examples/policy/timebounds.deny.json) | `timeBounds` window exceeds `maxWindowSeconds` |
| `max_operations` | [`max_operations.policy.json`](./examples/policy/max_operations.policy.json) | [`max_operations.pass.json`](./examples/policy/max_operations.pass.json) | [`max_operations.deny.json`](./examples/policy/max_operations.deny.json) | `operations` exceeds `maxOperations` |
| `fee_limit` | [`fee_limit.policy.json`](./examples/policy/fee_limit.policy.json) | [`fee_limit.pass.json`](./examples/policy/fee_limit.pass.json) | [`fee_limit.deny.json`](./examples/policy/fee_limit.deny.json) | `feeStroops` exceeds `maxFeeStroops` |
| `contract_allowlist` | [`contract_allowlist.policy.json`](./examples/policy/contract_allowlist.policy.json) | [`contract_allowlist.pass.json`](./examples/policy/contract_allowlist.pass.json) | [`contract_allowlist.deny.json`](./examples/policy/contract_allowlist.deny.json) | `contractId` is not in `contracts` |
| `contract_invocation` | [`contract_invocation.policy.json`](./examples/policy/contract_invocation.policy.json) | [`contract_invocation.pass.json`](./examples/policy/contract_invocation.pass.json) | [`contract_invocation.deny.json`](./examples/policy/contract_invocation.deny.json) | `function` is not in `allowedFunctions` |
| `usd_spend_limit` | [`usd_spend_limit.policy.json`](./examples/policy/usd_spend_limit.policy.json) | [`usd_spend_limit.pass.json`](./examples/policy/usd_spend_limit.pass.json) | [`usd_spend_limit.deny.json`](./examples/policy/usd_spend_limit.deny.json) | `usdValue` exceeds `maxPerTxUsd` (or the price is stale) |

#### Example: `spend_limit`

Policy (`docs/examples/policy/spend_limit.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    { "type": "spend_limit", "asset": "native", "maxPerTx": "50", "maxDaily": "200" }
  ]
}
```

Passing transaction (`spend_limit.pass.json`) — 10 XLM is under both limits:

```json
{ "asset": "native", "amount": "10", "dailyTotal": "10" }
```

Denied transaction (`spend_limit.deny.json`) — 75 XLM exceeds `maxPerTx`:

```json
{ "asset": "native", "amount": "75", "dailyTotal": "10" }
```

#### Example: `velocity`

Policy (`velocity.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    { "type": "velocity", "maxTransactions": 5, "windowMinutes": 60 }
  ]
}
```

Passing transaction (`velocity.pass.json`) — 2 transactions in the window:

```json
{ "transactionsInWindow": 2 }
```

Denied transaction (`velocity.deny.json`) — 6 transactions in the window:

```json
{ "transactionsInWindow": 6 }
```

#### Example: `allowlist`

Policy (`allowlist.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "allowlist",
      "destinations": ["GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K"]
    }
  ]
}
```

Passing transaction (`allowlist.pass.json`) — destination is approved:

```json
{ "destination": "GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K" }
```

Denied transaction (`allowlist.deny.json`) — destination is not approved:

```json
{ "destination": "GBL7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2KGD3Y2Z5XQ7Y6F3" }
```

#### Example: `blocklist`

Policy (`blocklist.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "blocklist",
      "destinations": ["GBL7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2KGD3Y2Z5XQ7Y6F3"]
    }
  ]
}
```

Passing transaction (`blocklist.pass.json`) — destination is not blocked:

```json
{ "destination": "GC2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K" }
```

Denied transaction (`blocklist.deny.json`) — destination is blocked:

```json
{ "destination": "GBL7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2KGD3Y2Z5XQ7Y6F3" }
```

#### Example: `asset_allowlist`

Policy (`asset_allowlist.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    { "type": "asset_allowlist", "assets": ["native", "USDC"] }
  ]
}
```

Passing transaction (`asset_allowlist.pass.json`) — asset is approved:

```json
{ "asset": "USDC", "amount": "10" }
```

Denied transaction (`asset_allowlist.deny.json`) — asset is not approved:

```json
{ "asset": "AQUA", "amount": "10" }
```

#### Example: `session_key`

Policy (`session_key.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "session_key",
      "sessionPublicKey": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
      "maxSpend": "25",
      "expiresAt": 1893456000
    }
  ]
}
```

Passing transaction (`session_key.pass.json`) — matching key, within spend:

```json
{
  "sessionPublicKey": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "amount": "10"
}
```

Denied transaction (`session_key.deny.json`) — spend exceeds `maxSpend`:

```json
{
  "sessionPublicKey": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "amount": "40"
}
```

#### Example: `timebounds`

Policy (`timebounds.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    { "type": "timebounds", "maxWindowSeconds": 3600, "allowUnbounded": false }
  ]
}
```

Passing transaction (`timebounds.pass.json`) — 10 minute window:

```json
{ "timeBounds": { "minTime": 0, "maxTime": 600 } }
```

Denied transaction (`timebounds.deny.json`) — 2 hour window:

```json
{ "timeBounds": { "minTime": 0, "maxTime": 7200 } }
```

#### Example: `max_operations`

Policy (`max_operations.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    { "type": "max_operations", "maxOperations": 3 }
  ]
}
```

Passing transaction (`max_operations.pass.json`):

```json
{ "operations": 2 }
```

Denied transaction (`max_operations.deny.json`):

```json
{ "operations": 5 }
```

#### Example: `fee_limit`

Policy (`fee_limit.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    { "type": "fee_limit", "maxFeeStroops": 1000 }
  ]
}
```

Passing transaction (`fee_limit.pass.json`):

```json
{ "feeStroops": 100 }
```

Denied transaction (`fee_limit.deny.json`):

```json
{ "feeStroops": 5000 }
```

#### Example: `contract_allowlist`

Policy (`contract_allowlist.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "contract_allowlist",
      "contracts": ["CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K"]
    }
  ]
}
```

Passing transaction (`contract_allowlist.pass.json`) — contract is approved:

```json
{ "contractId": "CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K" }
```

Denied transaction (`contract_allowlist.deny.json`) — contract is not approved:

```json
{ "contractId": "CD4Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K" }
```

#### Example: `contract_invocation`

Policy (`contract_invocation.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "contract_invocation",
      "contractId": "CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
      "allowedFunctions": ["transfer"]
    }
  ]
}
```

Passing transaction (`contract_invocation.pass.json`) — allowed function:

```json
{
  "contractId": "CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "function": "transfer"
}
```

Denied transaction (`contract_invocation.deny.json`) — function not allowed:

```json
{
  "contractId": "CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "function": "admin_withdraw"
}
```

#### Example: `usd_spend_limit`

Policy (`usd_spend_limit.policy.json`):

```json
{
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "usd_spend_limit",
      "asset": "native",
      "maxPerTxUsd": "25.00",
      "maxDailyUsd": "100.00",
      "oracle": {
        "contractId": "CBX2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
        "assetKey": "XLM",
        "maxPriceAgeSeconds": 300
      }
    }
  ]
}
```

Passing transaction (`usd_spend_limit.pass.json`) — USD value under the limit:

```json
{ "asset": "native", "amount": "10", "usdValue": "5.00", "usdDailyTotal": "20.00" }
```

Denied transaction (`usd_spend_limit.deny.json`) — USD value over the limit:

```json
{ "asset": "native", "amount": "100", "usdValue": "50.00", "usdDailyTotal": "20.00" }
```

### Running the Examples in CI

The fixtures above are exercised by `test/policy/examples.test.ts`. The test:

1. Reads every `*.policy.json` file in `docs/examples/policy/`.
2. Loads the matching `*.pass.json` and `*.deny.json` sample transactions.
3. Evaluates each transaction against the policy with the `PolicyEngine`.
4. Asserts the pass sample is allowed and the deny sample is rejected.
5. Asserts that every `PolicyRule` type has a fixture set, so a new rule type
   cannot be added without a worked example.

Run it locally with:

```bash
npm test -- test/policy/examples.test.ts
```

Because the test runs as part of the default `npm test` suite, the examples are
validated on every CI run.

---

## 6. Evaluation Reason Codes

Every policy evaluation returns a stable, machine-readable `reasonCode` in
addition to the human-readable `reason`. SDK consumers should branch on
`reasonCode` only — the `reason` string is informational and may change.

```typescript
export type PolicyEvaluationReasonCode =
  | "POLICY_ALLOWED"
  | "POLICY_DENIED"
  | "RULE_SPEND_LIMIT_EXCEEDED"
  | "RULE_USD_SPEND_LIMIT_EXCEEDED"
  | "RULE_ORACLE_PRICE_STALE"
  | "RULE_VELOCITY_EXCEEDED"
  | "RULE_DESTINATION_NOT_ALLOWED"
  | "RULE_DESTINATION_BLOCKED"
  | "RULE_ASSET_NOT_ALLOWED"
  | "RULE_SESSION_KEY_INVALID"
  | "RULE_SESSION_KEY_EXPIRED"
  | "RULE_SESSION_KEY_SPEND_EXCEEDED"
  | "RULE_TIMEBOUNDS_EXCEEDED"
  | "RULE_MAX_OPERATIONS_EXCEEDED"
  | "RULE_FEE_LIMIT_EXCEEDED"
  | "RULE_CONTRACT_NOT_ALLOWED"
  | "RULE_CONTRACT_FUNCTION_NOT_ALLOWED"
  | "RULE_RULE_INACTIVE"
  | "RULE_INHERITANCE_CYCLE"
  | "RULE_INHERITANCE_PARENT_MISSING"
  | "RULE_MEMO_REQUIRED"
  | "RULE_MEMO_FORMAT_INVALID"
  | "RULE_MEMO_LENGTH_INVALID"
  | "RULE_INVALID_INPUT";

export interface PolicyEvaluationResult {
  allowed: boolean;
  reasonCode: PolicyEvaluationReasonCode;
  reason: string;
  ruleType?: PolicyRule["type"];
  ruleIndex?: number;
}
```

### Semantics

| `reasonCode` | `allowed` | Meaning |
| --- | --- | --- |
| `POLICY_ALLOWED` | `true` | Every rule passed. |
| `POLICY_DENIED` | `false` | Generic denial not attributable to a specific rule. |
| `RULE_SPEND_LIMIT_EXCEEDED` | `false` | `amount` or `dailyTotal` exceeds the configured asset limits. |
| `RULE_USD_SPEND_LIMIT_EXCEEDED` | `false` | `usdValue` or `usdDailyTotal` exceeds the configured USD limits. |
| `RULE_ORACLE_PRICE_STALE` | `false` | Oracle price is missing or older than `maxPriceAgeSeconds` (fails closed). |
| `RULE_VELOCITY_EXCEEDED` | `false` | `transactionsInWindow` exceeds `maxTransactions`. |
| `RULE_DESTINATION_NOT_ALLOWED` | `false` | `destination` is not in an `allowlist` rule. |
| `RULE_DESTINATION_BLOCKED` | `false` | `destination` is in a `blocklist` rule. |
| `RULE_ASSET_NOT_ALLOWED` | `false` | `asset` is not in an `asset_allowlist` rule. |
| `RULE_SESSION_KEY_INVALID` | `false` | `sessionPublicKey` does not match the rule. |
| `RULE_SESSION_KEY_EXPIRED` | `false` | The session key is past `expiresAt`. |
| `RULE_SESSION_KEY_SPEND_EXCEEDED` | `false` | `amount` exceeds the session key `maxSpend`. |
| `RULE_TIMEBOUNDS_EXCEEDED` | `false` | The transaction time window exceeds `maxWindowSeconds` or is unbounded when disallowed. |
| `RULE_MAX_OPERATIONS_EXCEEDED` | `false` | `operations` exceeds `maxOperations`. |
| `RULE_FEE_LIMIT_EXCEEDED` | `false` | `feeStroops` exceeds `maxFeeStroops`. |
| `RULE_CONTRACT_NOT_ALLOWED` | `false` | `contractId` is not in a `contract_allowlist` rule. |
| `RULE_CONTRACT_FUNCTION_NOT_ALLOWED` | `false` | `function` is not in `allowedFunctions`. |
| `RULE_RULE_INACTIVE` | `true` | Informational: the rule was skipped because `now` is outside its activation/expiry window. |
| `RULE_INHERITANCE_CYCLE` | `false` | The inheritance chain contains a cycle or exceeds the maximum depth. |
| `RULE_INHERITANCE_PARENT_MISSING` | `false` | `inheritance.parentPolicyId` does not resolve to an existing policy (fails closed). |
| `RULE_MEMO_REQUIRED` | `false` | The payment has no memo but the allowlist rule requires one. |
| `RULE_MEMO_FORMAT_INVALID` | `false` | The memo text does not match the configured `format` regex. |
| `RULE_MEMO_LENGTH_INVALID` | `false` | The memo text length is outside `minLength`/`maxLength`. |
| `RULE_INVALID_INPUT` | `false` | The transaction or rule payload is malformed (e.g. non-numeric amount). |

### Failure semantics

- Reason codes are **stable**: existing codes are never renamed or removed;
  new codes may be added in future releases.
- Rules are evaluated in order and evaluation stops at the first failing rule,
  so `ruleIndex` identifies the first rule that denied the transaction.
- Invalid input fails closed with `RULE_INVALID_INPUT`; it never falls through
  to `POLICY_ALLOWED`.
- `reasonCode` is always present on a result, including when `allowed` is
  `true`.
- Rules outside their activation/expiry window are skipped, never denied; a
  policy whose rules are all inactive allows the transaction.
- Inheritance resolution failures (`RULE_INHERITANCE_CYCLE`,
  `RULE_INHERITANCE_PARENT_MISSING`) always fail closed.
- Memo requirement failures are reported only after the destination itself is
  approved.

### Example

```typescript
const result = engine.evaluate(policy, transaction);

if (!result.allowed) {
  switch (result.reasonCode) {
    case "RULE_ORACLE_PRICE_STALE":
      // Prompt the user to retry once the oracle refreshes.
      break;
    case "RULE_SPEND_LIMIT_EXCEEDED":
      // Surface the remaining daily allowance.
      break;
    default:
      // Generic denial handling.
      break;
  }
}
```

---

## 7. Policy Export and Import

Policies can be exported as a portable JSON document and imported into another
wallet or environment. Import always runs full schema validation before the
policy is persisted.

### Export payload format

```json
{
  "schemaVersion": 1,
  "exportedAt": "2026-07-16T13:40:00.000Z",
  "policy": {
    "id": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
    "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
    "version": 3,
    "rules": [
      {
        "type": "spend_limit",
        "asset": "native",
        "maxPerTx": "100.0",
        "maxDaily": "500.0"
      }
    ],
    "createdAt": "2026-07-16T13:40:00.000Z"
  }
}
```

| Field | Type | Description |
| --- | --- | --- |
| `schemaVersion` | integer | Export document schema version. Currently `1`. |
| `exportedAt` | string (ISO 8601) | Timestamp the export was generated. |
| `policy.id` | string | Source policy id (informational; a new id is assigned on import). |
| `policy.walletId` | string | Source wallet address (informational; the import request supplies the target wallet). |
| `policy.version` | integer | Source policy version (informational). |
| `policy.rules` | `PolicyRule[]` | The rules to import. |
| `policy.createdAt` | string (ISO 8601) | Source creation timestamp (informational). |

### Import payload format

```json
{
  "schemaVersion": 1,
  "walletId": "GD3Y2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200"
    }
  ]
}
```

### Schema validation rules

The import document is validated against the `CreatePolicyRequest` schema in
[Section 2](#2-json-schema) plus the following constraints:

- `schemaVersion` is required and must be an integer equal to a supported
  version (`1`). Unknown versions are rejected.
- `walletId` is required and must match `^G[A-Z2-7]{55}$`.
- `rules` is required, must be a non-empty array, and every item must match one
  of the `PolicyRule` variants.
- Decimal string fields (`maxPerTx`, `maxDaily`, `maxPerTxUsd`, `maxDailyUsd`,
  `maxSpend`) must match `^[0-9]+(?:\.[0-9]+)?$`.
- Integer fields (`maxTransactions`, `windowMinutes`, `maxPriceAgeSeconds`,
  `maxOperations`, `maxFeeStroops`) must be integers within their documented
  minimums.
- Unknown properties on rule objects are rejected.
- `window.notBefore` and `window.expiresAt`, when present, must be non-negative
  integers and `notBefore` must be less than `expiresAt`.
- `inheritance.parentPolicyId`, when present, must be a non-empty string.
- `memo.minLength` and `memo.maxLength`, when present, must be non-negative
  integers and `minLength` must be less than or equal to `maxLength`.
- `memo.format`, when present, must be a valid regular expression.
- `asset_allowlist.issuers`, when present, must contain only valid Stellar
  G-addresses.

### Failure semantics

- Validation failures return `400 Bad Request` with an `errors` array of
  `{ path, message }` entries; nothing is persisted.
- Importing a policy for a wallet that already has one creates a new version
  rather than overwriting history.
- Import never bypasses the signing or network validation boundaries: the
  imported policy is subject to the same evaluation rules as a policy created
  via `POST /policy`.

### Example

```typescript
const exported = await client.exportPolicy(walletId);
const imported = await client.importPolicy({
  schemaVersion: exported.schemaVersion,
  walletId: targetWalletId,
  rules: exported.policy.rules,
});
```

---

## 8. Rollback to a Previously Approved Policy Version

`POST /policy/:walletId/rollback` restores the contents of a previously
approved policy version. Rollback is append-only: it creates a **new** version
whose rules match the target version, leaving the full version history intact.

### Request

```json
{
  "version": 2
}
```

### Response

```json
{
  "id": "c1a2e3f4-5b6c-7d8e-9f0a-1b2c3d4e5f6a",
  "walletId": "GB2X2Z5XQ7Y6F3T3C7F5N5YUXW2QZQXUYQ7C5W4F5A6S7D8F9G0H1J2K",
  "version": 4,
  "rolledBackFrom": 2,
  "rules": [
    {
      "type": "spend_limit",
      "asset": "native",
      "maxPerTx": "50",
      "maxDaily": "200"
    }
  ],
  "createdAt": "2026-07-16T14:00:00.000Z"
}
```

### Behavior

- `version` is required and must be a positive integer.
- The target version must exist in the wallet's version history and must have
  been approved; unapproved or rejected versions cannot be rolled back to.
- Rolling back to the currently active version is a no-op that still returns
  the current policy (no new version is created).
- Rollback does not re-run approval; it reuses the approval recorded for the
  target version.

### Failure semantics

| Status | Condition | Body |
| --- | --- | --- |
| `400 Bad Request` | `version` missing or not a positive integer | `{ "error": "Invalid version" }` |
| `404 Not Found` | Wallet has no policy, or the version does not exist | `{ "error": "Policy version not found" }` |
| `409 Conflict` | Target version exists but is not approved | `{ "error": "Policy version is not approved" }` |

### Example

```typescript
// Roll back to version 2 after a bad policy change in version 3.
const restored = await client.rollbackPolicy(walletId, 2);
console.log(restored.version, restored.rolledBackFrom); // 4, 2
```

---

## 9. Policy Dry-Run and Structured Rule Decisions

`POST /policy/:walletId/dry-run` lets integrators validate a transaction against
the wallet's active policy before submitting it for co-signing. It is a pure
read: it never co-signs, never persists state, and never increments velocity or
spend counters.

### Structured rule decisions

Every dry-run response includes a `decisions` array with one entry per
evaluated rule, in evaluation order:

```typescript
export interface PolicyRuleDecision {
  ruleType: PolicyRule["type"];
  ruleIndex: number;
  allowed: boolean;
  reasonCode: PolicyEvaluationReasonCode;
  reason: string;
}

export interface PolicyDryRunResult {
  allowed: boolean;
  reasonCode: PolicyEvaluationReasonCode;
  reason: string;
  policyId: string;
  policyVersion: number;
  evaluatedAt: string;
  decisions: PolicyRuleDecision[];
}
```

- `decisions` is always present, even when the transaction is allowed.
- Rules are evaluated in order; the top-level `allowed`, `reasonCode`, and
  `reason` mirror the first failing decision (or `POLICY_ALLOWED` when every
  rule passes).
- Rules outside their activation/expiry window appear in `decisions` with
  `allowed: true` and `reasonCode: "RULE_RULE_INACTIVE"`.
- Inheritance resolution failures (`RULE_INHERITANCE_CYCLE`,
  `RULE_INHERITANCE_PARENT_MISSING`) fail closed and are reported at the top
  level with an empty `decisions` array.

### Configuration

- Dry-run uses the same `PolicyEngine` and reason codes as live evaluation, so
  results are consistent with co-signing decisions.
- `now` may be supplied to pin the evaluation clock; it must be a non-negative
  integer (Unix seconds). Invalid values are rejected with `RULE_INVALID_INPUT`.
- Dry-run requires the same authentication as other policy endpoints; it does
  not bypass authentication, signing, or network validation boundaries.

### Failure semantics

| Status | Condition | Body |
| --- | --- | --- |
| `400 Bad Request` | Malformed transaction payload or invalid `now` | `{ "error": "Invalid transaction", "reasonCode": "RULE_INVALID_INPUT" }` |
| `404 Not Found` | Wallet has no policy | `{ "error": "No policy found" }` |
| `401 Unauthorized` | Missing or invalid credentials | `{ "error": "Unauthorized" }` |

### Example

```typescript
const result = await client.dryRunPolicy(walletId, {
  transaction: { asset: "native", amount: "75", destination: "GC2X..." },
});

for (const decision of result.decisions) {
  console.log(decision.ruleIndex, decision.ruleType, decision.reasonCode);
}
```

---

## 10. Policy Versioning and Immutable Evaluation Snapshots

Every policy mutation (create, import, rollback) appends a new version to the
wallet's history. Versions are append-only and never rewritten.

### Version model

```typescript
export type PolicyVersionStatus = "active" | "superseded" | "pending" | "rejected";

export interface PolicyVersion {
  version: number;          // Monotonic, starts at 1
  status: PolicyVersionStatus;
  createdAt: string;        // ISO 8601
  snapshotId: string;       // Immutable evaluation snapshot identifier
  rules: PolicyRule[];
}
```

### Immutable evaluation snapshots

Each version is paired with an immutable evaluation snapshot that freezes the
fully resolved rule set at the moment the version was created:

- The snapshot contains the resolved rules **after** inheritance resolution, so
  later changes to a parent policy never alter how an older version evaluates.
- Snapshots are content-addressed (`snapshotId`) and are never mutated; a new
  version always produces a new snapshot.
- Evaluation results record the `policyVersion` and `snapshotId` used, so a
  decision can be reproduced exactly.
- Snapshots are retained for the lifetime of the wallet's policy history and
  are not garbage-collected by rollback.

### Configuration

- Version numbers are assigned by the server and are strictly increasing per
  wallet; clients cannot choose a version number.
- Only one version per wallet is `active` at a time. Creating a new version
  marks the previous active version `superseded`.
- `GET /policy/:walletId/versions` returns the history newest-first;
  `GET /policy/:walletId/versions/:version` returns a single version including
  its frozen rules.

### Failure semantics

| Status | Condition | Body |
| --- | --- | --- |
| `400 Bad Request` | `version` is not a positive integer | `{ "error": "Invalid version" }` |
| `404 Not Found` | Wallet has no policy or version does not exist | `{ "error": "Policy version not found" }` |

- Snapshot creation is atomic with version creation: a version is never
  visible without its snapshot.
- If snapshot persistence fails, the version creation fails and the previous
  active version remains in effect (fail closed, no partial state).

### Example

```typescript
const { versions } = await client.listPolicyVersions(walletId);
const previous = await client.getPolicyVersion(walletId, versions[1].version);
console.log(previous.snapshotId, previous.rules);
```

---

## 11. Policy Change Preview and Impact Summary

`POST /policy/:walletId/preview` evaluates a candidate rule set against a
caller-supplied list of sample transactions and reports how each sample's
decision would change relative to the currently active policy version. Nothing
is persisted and no version is created.

### Request model

```typescript
export interface PolicyPreviewSample {
  label?: string;
  transaction: PolicyTransaction;
}

export interface PolicyPreviewRequest {
  rules: PolicyRule[];
  samples: PolicyPreviewSample[];
  now?: number; // Optional Unix seconds (UTC) evaluation clock
}
```

### Response model

```typescript
export type PolicyPreviewChange = "newly_allowed" | "newly_denied" | "unchanged";

export interface PolicyPreviewImpact {
  label?: string;
  before: PolicyEvaluationResult;
  after: PolicyEvaluationResult;
  change: PolicyPreviewChange;
}

export interface PolicyPreviewSummary {
  total: number;
  newlyDenied: number;
  newlyAllowed: number;
  unchanged: number;
}

export interface PolicyPreviewResult {
  baseVersion: number;
  summary: PolicyPreviewSummary;
  impacts: PolicyPreviewImpact[];
}
```

### Behavior

- `before` is evaluated with the currently active policy version (and its
  immutable snapshot); `after` is evaluated with the candidate `rules`.
- `change` is `newly_denied` when `before.allowed` is `true` and
  `after.allowed` is `false`, `newly_allowed` for the reverse, and `unchanged`
  otherwise.
- `summary` counts each `change` category across all samples; `total` equals
  `samples.length`.
- `impacts` preserves the order of `samples`.
- Candidate rules are validated with the same schema as `POST /policy` before
  any evaluation runs.
- Preview requires the same authentication as other policy endpoints and does
  not bypass signing or network validation boundaries.

### Failure semantics

| Status | Condition | Body |
| --- | --- | --- |
| `400 Bad Request` | Candidate rules fail schema validation, `samples` is not an array, or a sample transaction is malformed | `{ "error": "Invalid policy document", "errors": [...] }` |
| `404 Not Found` | Wallet has no active policy to compare against | `{ "error": "No policy found" }` |
| `401 Unauthorized` | Missing or invalid credentials | `{ "error": "Unauthorized" }` |

- An empty `samples` array is valid and returns `summary.total === 0` with an
  empty `impacts` array.
- Preview never mutates the active policy, its version history, or its
  snapshots.

### Example

```typescript
const preview = await client.previewPolicyChange(walletId, {
  rules: [{ type: "spend_limit", asset: "native", maxPerTx: "25", maxDaily: "100" }],
  samples: [{ label: "payroll", transaction: { asset: "native", amount: "40" } }],
});

console.log(preview.summary.newlyDenied); // 1
```
