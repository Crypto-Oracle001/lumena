export const openApiSpec = {
  openapi: "3.0.3",
  info: {
    title: "Lumen Server API",
    description:
      "API specification and documentation portal for @lumen/server co-signing, fee sponsorship, and policy engine services.",
    version: "0.1.0",
  },
  servers: [
    {
      url: "http://localhost:3000",
      description: "Local development server",
    },
  ],
  paths: {
    "/health": {
      get: {
        summary: "Health Check",
        description:
          "Public, minimal liveness probe. Returns only the overall status and never exposes " +
          "hostnames, dependency versions, or error details. Use GET /health/details for the " +
          "authenticated detailed view.",
        security: [],
        responses: {
          "200": {
            description: "Server is healthy",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    status: { type: "string", example: "ok" },
                  },
                  required: ["status"],
                },
              },
            },
          },
        },
      },
    },
    "/health/details": {
      get: {
        summary: "Detailed Health Check",
        description:
          "Returns per-dependency health information (database, Horizon, Redis, etc.). " +
          "Requires admin authentication; non-admin callers receive 403. " +
          "The public /health endpoint intentionally omits this information.",
        security: [{ bearerAuth: [] }],
        responses: {
          "200": {
            description: "Detailed dependency health",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    status: { type: "string", example: "ok" },
                    dependencies: {
                      type: "array",
                      items: {
                        type: "object",
                        properties: {
                          name: { type: "string", example: "database" },
                          status: {
                            type: "string",
                            enum: ["ok", "degraded", "down"],
                            example: "ok",
                          },
                          latencyMs: { type: "integer", example: 3 },
                          error: {
                            type: "string",
                            nullable: true,
                            description: "Error message when the dependency is not healthy.",
                          },
                        },
                        required: ["name", "status"],
                      },
                    },
                    uptimeSeconds: { type: "integer", example: 3600 },
                    version: { type: "string", example: "0.1.0" },
                  },
                  required: ["status", "dependencies"],
                },
              },
            },
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
        },
      },
    },
    "/auth/challenge": {
      get: {
        summary: "SEP-10 Challenge",
        description:
          "Generates a SEP-10 challenge transaction envelope signed by the server for the given Stellar account. " +
          "The client must sign the challenge transaction and submit it to POST /auth/token to obtain a JWT.",
        security: [],
        parameters: [
          {
            name: "account",
            in: "query",
            required: true,
            schema: { type: "string" },
            description: "Stellar public key (G...) of the account requesting authentication.",
            example: "GAD7654...",
          },
        ],
        responses: {
          "200": {
            description: "SEP-10 challenge transaction envelope",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    transaction: {
                      type: "string",
                      description: "Base64 encoded challenge transaction envelope XDR.",
                      example: "AAAAAG...",
                    },
                    network_passphrase: {
                      type: "string",
                      description: "Stellar network passphrase the challenge is valid for.",
                      example: "Test SDF Network ; September 2015",
                    },
                  },
                  required: ["transaction", "network_passphrase"],
                },
              },
            },
          },
          "400": { description: "Missing or invalid account parameter" },
        },
      },
    },
    "/auth/token": {
      post: {
        summary: "SEP-10 Token Exchange",
        description:
          "Validates the client signature on a SEP-10 challenge transaction and issues a JWT valid for 24 hours.",
        security: [],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  transaction: {
                    type: "string",
                    description: "Base64 encoded signed challenge transaction envelope XDR.",
                    example: "AAAAAG...",
                  },
                },
                required: ["transaction"],
              },
            },
          },
        },
        responses: {
          "200": {
            description: "JWT issued successfully",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    token: {
                      type: "string",
                      description: "Signed JWT valid for 24 hours.",
                      example: "eyJhbGciOi...",
                    },
                  },
                  required: ["token"],
                },
              },
            },
          },
          "400": { description: "Invalid or malformed challenge transaction" },
          "401": { description: "Challenge signature verification failed or challenge expired" },
        },
      },
    },
    "/cosign": {
      post: {
        summary: "Cosign Transaction",
        description:
          "Validates transaction operations against active policy rules and appends co-signer signature if approved. " +
          "Every policy evaluation returns a stable, machine-readable reason code (see the " +
          "PolicyEvaluationReasonCode schema) so SDK consumers can branch on outcomes without parsing " +
          "human-readable messages. Reason codes are additive: new codes may be introduced in future " +
          "releases, so consumers should treat unknown codes as a generic denial. " +
          "Policy activation and expiry windows are enforced during evaluation: a policy whose " +
          "activationAt is in the future or whose expiresAt has passed is not applied, and the " +
          "request is denied with POLICY_NOT_ACTIVE or POLICY_EXPIRED respectively. " +
          "Inherited policies are resolved before evaluation (child overrides parent); asset " +
          "issuer allowlists/denylists and destination memo requirements are enforced as part of " +
          "the same evaluation pass.",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  xdr: {
                    type: "string",
                    description: "Base64 encoded Stellar transaction envelope XDR.",
                    example: "AAAAAG...",
                  },
                  walletAddress: {
                    type: "string",
                    description: "Stellar public key address of the originating wallet.",
                    example: "GAD7654...",
                  },
                },
                required: ["xdr", "walletAddress"],
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Transaction approved and co-signed",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    signedXdr: { type: "string", example: "AAAAAG..." },
                    reasonCode: {
                      $ref: "#/components/schemas/PolicyEvaluationReasonCode",
                    },
                    reason: {
                      type: "string",
                      description: "Human-readable explanation of the policy decision.",
                      example: "All policy rules passed",
                    },
                  },
                  required: ["signedXdr"],
                },
              },
            },
          },
          "400": { description: "Invalid request validation error" },
          "401": { description: "Missing or invalid tenant API key" },
          "403": {
            description:
              "Transaction denied by policy rules. The response includes a stable reasonCode " +
              "(see PolicyEvaluationReasonCode) and a human-readable reason. " +
              "Denials caused by activation/expiry windows report POLICY_NOT_ACTIVE or " +
              "POLICY_EXPIRED; denials caused by asset issuer restrictions report " +
              "ASSET_ISSUER_NOT_ALLOWED or ASSET_ISSUER_DENIED; denials caused by a missing or " +
              "mismatched destination memo report MEMO_REQUIRED or MEMO_MISMATCH.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Transaction denied by policy rules" },
                    code: { type: "string", example: "POLICY_DENIED" },
                    reasonCode: { $ref: "#/components/schemas/PolicyEvaluationReasonCode" },
                    reason: {
                      type: "string",
                      description: "Human-readable explanation of the policy denial.",
                      example: "Amount exceeds the per-transaction limit",
                    },
                  },
                  required: ["error", "reasonCode", "reason"],
                },
              },
            },
          },
          "422": {
            description:
              "Soroban simulation failed or the simulated resource fee exceeds the configured policy. " +
              "The transaction is not co-signed. The response includes the simulation summary and a machine-readable reason.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Soroban simulation failed" },
                    code: {
                      type: "string",
                      enum: ["SIMULATION_FAILED", "RESOURCE_FEE_EXCEEDED"],
                      example: "SIMULATION_FAILED",
                    },
                    reasonCode: { $ref: "#/components/schemas/PolicyEvaluationReasonCode" },
                    reason: {
                      type: "string",
                      description: "Human-readable explanation of the simulation failure.",
                      example: "HostError: Error(Contract, #1)",
                    },
                    simulation: { $ref: "#/components/schemas/SimulationSummary" },
                  },
                  required: ["error", "code", "reason"],
                },
              },
            },
          },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
        },
      },
    },
    "/cosign/batch": {
      post: {
        summary: "Batch Cosign Transactions",
        description:
          "Validates and co-signs multiple transactions in a single request. Policies are evaluated atomically across all items; the response reports per-item results, including item-level policy failures. " +
          "Each item result carries a stable reasonCode (see PolicyEvaluationReasonCode) in addition " +
          "to the legacy code field. Activation/expiry window, inheritance, asset issuer, and " +
          "destination memo failures are reported per item using the same reason codes as POST /cosign.",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  transactions: {
                    type: "array",
                    description: "Transactions to evaluate and co-sign.",
                    minItems: 1,
                    items: {
                      type: "object",
                      properties: {
                        xdr: {
                          type: "string",
                          description: "Base64 encoded Stellar transaction envelope XDR.",
                          example: "AAAAAG...",
                        },
                        walletAddress: {
                          type: "string",
                          description: "Stellar public key address of the originating wallet.",
                          example: "GAD7654...",
                        },
                      },
                      required: ["xdr", "walletAddress"],
                    },
                  },
                },
                required: ["transactions"],
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Batch processed; per-item results returned",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    results: {
                      type: "array",
                      items: {
                        type: "object",
                        properties: {
                          index: {
                            type: "integer",
                            description: "Position of the item in the request array.",
                            example: 0,
                          },
                          signedXdr: {
                            type: "string",
                            description: "Co-signed XDR, present when approved.",
                            example: "AAAAAG...",
                          },
                          approved: { type: "boolean", example: true },
                          reason: {
                            type: "string",
                            description: "Human-readable explanation when not approved.",
                            example: "Transaction denied by policy rules",
                          },
                          code: {
                            type: "string",
                            description: "Machine-readable error code when not approved.",
                            example: "POLICY_DENIED",
                          },
                          reasonCode: {
                            $ref: "#/components/schemas/PolicyEvaluationReasonCode",
                          },
                        },
                        required: ["index", "approved"],
                      },
                    },
                  },
                  required: ["results"],
                },
              },
            },
          },
          "400": { description: "Invalid request validation error" },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Batch denied by policy or fraud rules" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
        },
      },
    },
    "/policies/dry-run": {
      post: {
        summary: "Dry-Run Policy Evaluation",
        description:
          "Evaluates a transaction against the active policy (or a specific policy version) without " +
          "co-signing, submitting, or persisting anything. The response returns the overall decision " +
          "together with a structured, per-rule decision list so operators and SDK consumers can " +
          "understand exactly which rules matched, which were skipped, and why the transaction would " +
          "be approved or denied. " +
          "Dry-run is side-effect free: no signature is produced, no transaction is submitted to the " +
          "Stellar network, and no policy state is mutated. Soroban simulation is performed only when " +
          "the selected policy contains resource-fee rules, and simulation failures are reported in " +
          "the response rather than as an HTTP error. " +
          "The evaluation is performed against an immutable snapshot of the selected policy version " +
          "(see the PolicySnapshot schema); the snapshotId in the response identifies the exact " +
          "policy content that was evaluated. " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: a malformed request body (missing xdr/walletAddress, non-integer or " +
          "out-of-range version, unknown network or workload identifier) returns 400; an unknown " +
          "policy or requested policy version returns 404; if the policy store cannot be read the " +
          "endpoint returns 500.",
        security: [{ bearerAuth: [] }],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  xdr: {
                    type: "string",
                    description: "Base64 encoded Stellar transaction envelope XDR to evaluate.",
                    example: "AAAAAG...",
                  },
                  walletAddress: {
                    type: "string",
                    description: "Stellar public key address of the originating wallet.",
                    example: "GAD7654...",
                  },
                  version: {
                    type: "integer",
                    minimum: 1,
                    description:
                      "Policy version to evaluate against. When omitted, the currently active " +
                      "policy version is used.",
                    example: 3,
                  },
                  network: {
                    type: "string",
                    description:
                      "Select the policy configured for this network. Defaults to the server's " +
                      "configured default network.",
                    example: "testnet",
                  },
                  workload: {
                    type: "string",
                    description:
                      "Select the policy dedicated to this workload. When omitted, the network's " +
                      "default policy is used.",
                    example: "payroll",
                  },
                },
                required: ["xdr", "walletAddress"],
              },
            },
          },
        },
        responses: {
          "200": {
            description:
              "Dry-run evaluation completed. The HTTP status is 200 regardless of whether the " +
              "transaction would be approved or denied; inspect the approved field and the " +
              "per-rule decisions.",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/PolicyDryRunResult" },
              },
            },
          },
          "400": {
            description:
              "Invalid request body (missing or malformed xdr/walletAddress, non-integer or " +
              "out-of-range version, unknown network or workload identifier)",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "404": { description: "Policy or requested policy version does not exist" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Policy store could not be read" },
        },
      },
    },
    "/policies/versions": {
      get: {
        summary: "List Policy Versions",
        description:
          "Lists the immutable versions of a policy, newest first. Each entry reports the version " +
          "number, its lifecycle status, the content digest, the immutable snapshot identifier, " +
          "and the timestamps at which the version was created, approved, and activated. " +
          "Versions are append-only: once written, a version's content and digest never change, " +
          "and every evaluation records the snapshotId of the exact version it used. " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: an unknown network or workload identifier returns 400; an unknown " +
          "policy returns 404; if the policy store cannot be read the endpoint returns 500.",
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: "network",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the policy configured for this network. Defaults to the server's configured " +
              "default network.",
            example: "testnet",
          },
          {
            name: "workload",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the policy dedicated to this workload. When omitted, the network's default " +
              "policy is used.",
            example: "payroll",
          },
          {
            name: "status",
            in: "query",
            required: false,
            schema: {
              type: "string",
              enum: ["DRAFT", "APPROVED", "ACTIVE", "REJECTED", "ARCHIVED"],
            },
            description: "Restrict the listing to versions with this lifecycle status.",
          },
          {
            name: "limit",
            in: "query",
            required: false,
            schema: { type: "integer", minimum: 1, maximum: 200, default: 50 },
            description: "Maximum number of versions to return.",
          },
          {
            name: "offset",
            in: "query",
            required: false,
            schema: { type: "integer", minimum: 0, default: 0 },
            description: "Number of versions to skip for pagination.",
          },
        ],
        responses: {
          "200": {
            description: "Policy versions",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    versions: {
                      type: "array",
                      items: { $ref: "#/components/schemas/PolicyVersionSummary" },
                    },
                    count: { type: "integer", example: 3 },
                    activeVersion: {
                      type: "integer",
                      nullable: true,
                      description: "Version number of the currently active policy, if any.",
                      example: 3,
                    },
                  },
                  required: ["versions", "count"],
                },
              },
            },
          },
          "400": {
            description:
              "Invalid query parameter (out-of-range pagination values, unknown status, or an " +
              "unknown network/workload identifier)",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "404": { description: "Policy does not exist" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Policy store could not be read" },
        },
      },
    },
    "/policies/versions/{version}": {
      get: {
        summary: "Get Policy Version Snapshot",
        description:
          "Returns the immutable evaluation snapshot for a single policy version. The snapshot " +
          "contains the full policy content, its content digest, and the snapshotId that is " +
          "recorded on every evaluation performed against this version. Snapshots are immutable: " +
          "the response for a given version and snapshotId never changes. " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: a non-integer or non-positive version returns 400; an unknown " +
          "network or workload identifier returns 400; an unknown policy or version returns 404; " +
          "if the policy store cannot be read the endpoint returns 500.",
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: "version",
            in: "path",
            required: true,
            schema: { type: "integer", minimum: 1 },
            description: "Policy version number to retrieve.",
            example: 3,
          },
          {
            name: "network",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the policy configured for this network. Defaults to the server's configured " +
              "default network.",
            example: "testnet",
          },
          {
            name: "workload",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the policy dedicated to this workload. When omitted, the network's default " +
              "policy is used.",
            example: "payroll",
          },
        ],
        responses: {
          "200": {
            description: "Immutable policy version snapshot",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/PolicySnapshot" },
              },
            },
          },
          "400": {
            description:
              "Invalid version path parameter or unknown network/workload identifier",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "404": { description: "Policy or requested policy version does not exist" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Policy store could not be read" },
        },
      },
    },
    "/policies/preview": {
      post: {
        summary: "Preview Policy Change and Impact Summary",
        description:
          "Previews the effect of a proposed policy change without persisting it. The request " +
          "supplies a candidate policy document (the same shape as the document accepted by " +
          "POST /policies/import) and, optionally, a set of sample transactions. The response " +
          "contains a structured diff between the currently active policy and the candidate, plus " +
          "an impact summary describing which rules were added, removed, or modified and how the " +
          "decision for each supplied sample transaction would change. " +
          "Preview is side-effect free: no policy version is created, no policy is activated, and " +
          "no transaction is co-signed or submitted. " +
          "When sample transactions are omitted, the impact summary is computed from rule-level " +
          "analysis only and the sampleResults array is empty. " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: a malformed request body (missing document, invalid sample " +
          "transaction, unknown network or workload identifier) returns 400; a candidate document " +
          "that fails schema validation returns 422 with a list of validation errors; an unknown " +
          "base policy or base version returns 404; if the policy store cannot be read the " +
          "endpoint returns 500.",
        security: [{ bearerAuth: [] }],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  document: { $ref: "#/components/schemas/PolicyExportDocument" },
                  baseVersion: {
                    type: "integer",
                    minimum: 1,
                    description:
                      "Version to diff the candidate against. When omitted, the currently active " +
                      "policy version is used as the base.",
                    example: 3,
                  },
                  samples: {
                    type: "array",
                    maxItems: 100,
                    description:
                      "Optional sample transactions used to compute the decision impact of the " +
                      "proposed change. Each sample is evaluated against both the base policy and " +
                      "the candidate policy.",
                    items: {
                      type: "object",
                      properties: {
                        label: {
                          type: "string",
                          description: "Caller-supplied label echoed back in sampleResults.",
                          example: "payroll-100-xlm",
                        },
                        xdr: {
                          type: "string",
                          description: "Base64 encoded Stellar transaction envelope XDR.",
                          example: "AAAAAG...",
                        },
                        walletAddress: {
                          type: "string",
                          description: "Stellar public key address of the originating wallet.",
                          example: "GAD7654...",
                        },
                      },
                      required: ["xdr", "walletAddress"],
                    },
                  },
                  network: {
                    type: "string",
                    description:
                      "Select the policy configured for this network. Defaults to the server's " +
                      "configured default network.",
                    example: "testnet",
                  },
                  workload: {
                    type: "string",
                    description:
                      "Select the policy dedicated to this workload. When omitted, the network's " +
                      "default policy is used.",
                    example: "payroll",
                  },
                },
                required: ["document"],
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Policy change preview and impact summary",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/PolicyChangePreview" },
              },
            },
          },
          "400": {
            description:
              "Invalid request body (missing document, malformed sample transaction, non-integer " +
              "or out-of-range baseVersion, unknown network or workload identifier)",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "404": { description: "Base policy or base policy version does not exist" },
          "422": {
            description:
              "Candidate policy document failed schema validation. No preview is produced. " +
              "code is SCHEMA_VALIDATION_FAILED, UNSUPPORTED_SCHEMA_VERSION, or DIGEST_MISMATCH; " +
              "errors lists each individual validation failure.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Policy document failed schema validation" },
                    code: {
                      type: "string",
                      enum: [
                        "SCHEMA_VALIDATION_FAILED",
                        "UNSUPPORTED_SCHEMA_VERSION",
                        "DIGEST_MISMATCH",
                      ],
                      example: "SCHEMA_VALIDATION_FAILED",
                    },
                    reason: { type: "string" },
                    errors: {
                      type: "array",
                      items: {
                        type: "object",
                        properties: {
                          path: {
                            type: "string",
                            description: "JSON pointer to the offending field.",
                            example: "/rules/0/limit",
                          },
                          message: { type: "string", example: "must be greater than 0" },
                        },
                        required: ["path", "message"],
                      },
                    },
                  },
                  required: ["error", "code", "reason"],
                },
              },
            },
          },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Policy store could not be read" },
        },
      },
    },
    "/policies/export": {
      get: {
        summary: "Export Policy",
        description:
          "Exports the active policy (or a specific policy version) as a portable, versioned JSON " +
          "document suitable for storage, review, or transfer to another Lumen deployment. " +
          "The exported document embeds a schemaVersion and a content digest so that imports can " +
          "be validated deterministically. " +
          "The exported document includes the policy's activationAt/expiresAt window, its " +
          "parentId and explicit overrides when the policy inherits from a parent, asset issuer " +
          "allowlist/denylist fields on asset allowlist rules, and memoRequirement on payment rules. " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: an unknown policy or version returns 404; an unknown network/workload " +
          "identifier returns 400; if the policy store cannot be read the endpoint returns 500.",
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: "version",
            in: "query",
            required: false,
            schema: { type: "integer", minimum: 1 },
            description:
              "Policy version to export. When omitted, the currently active policy version is exported.",
            example: 3,
          },
          {
            name: "network",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the policy configured for this network. Defaults to the server's configured default network.",
            example: "testnet",
          },
          {
            name: "workload",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the policy dedicated to this workload. When omitted, the network's default policy is used.",
            example: "payroll",
          },
        ],
        responses: {
          "200": {
            description: "Exported policy document",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/PolicyExportDocument" },
              },
            },
          },
          "400": {
            description:
              "Invalid query parameter (non-integer or out-of-range version, unknown network or workload identifier)",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "404": { description: "Policy or requested policy version does not exist" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Policy store could not be read" },
        },
      },
    },
    "/policies/import": {
      post: {
        summary: "Import Policy",
        description:
          "Imports a policy document previously produced by GET /policies/export. The document is " +
          "validated against the policy schema before it is persisted: schemaVersion must be " +
          "supported, all required fields must be present with the correct types, rule bounds must " +
          "be within their allowed ranges, and the embedded content digest must match the document " +
          "body. " +
          "Additional validation covers the activation/expiry window (activationAt must be a valid " +
          "ISO-8601 timestamp and, when both are present, must not be later than expiresAt), " +
          "inheritance (parentId must reference an existing policy version and the inheritance " +
          "chain must not contain a cycle), asset issuer allowlist/denylist entries (each must be a " +
          "valid Stellar public key), and memoRequirement values. " +
          "By default the import creates a new policy version in DRAFT state and does not change the " +
          "active policy; set activate=true to promote the imported version to active immediately " +
          "(subject to the same approval rules as any other activation). " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: a document that fails schema validation returns 422 with a list of " +
          "validation errors and no policy is written; a digest mismatch returns 422 with code " +
          "DIGEST_MISMATCH; an unsupported schemaVersion returns 422 with code " +
          "UNSUPPORTED_SCHEMA_VERSION; a version conflict (when versionConflictPolicy is REJECT and " +
          "the version already exists) returns 409; an unknown network/workload identifier returns 400.",
        security: [{ bearerAuth: [] }],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  document: { $ref: "#/components/schemas/PolicyExportDocument" },
                  activate: {
                    type: "boolean",
                    default: false,
                    description:
                      "When true, the imported policy version is activated immediately after a " +
                      "successful import. Defaults to false (imported as DRAFT).",
                  },
                  versionConflictPolicy: {
                    type: "string",
                    enum: ["REJECT", "OVERWRITE"],
                    default: "REJECT",
                    description:
                      "Behaviour when the imported document's version already exists. REJECT " +
                      "returns 409; OVERWRITE replaces the existing version. Defaults to REJECT.",
                  },
                  network: {
                    type: "string",
                    description:
                      "Select the policy configured for this network. Defaults to the server's configured default network.",
                    example: "testnet",
                  },
                  workload: {
                    type: "string",
                    description:
                      "Select the policy dedicated to this workload. When omitted, the network's default policy is used.",
                    example: "payroll",
                  },
                },
                required: ["document"],
              },
            },
          },
        },
        responses: {
          "201": {
            description: "Policy imported successfully",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/PolicyImportResult" },
              },
            },
          },
          "400": {
            description:
              "Invalid request body (missing document, unknown network or workload identifier)",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "409": {
            description:
              "Version conflict: the imported policy version already exists and " +
              "versionConflictPolicy is REJECT.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Policy version already exists" },
                    code: { type: "string", enum: ["VERSION_CONFLICT"] },
                    reason: { type: "string" },
                    existingVersion: { type: "integer", example: 3 },
                  },
                  required: ["error", "code", "reason"],
                },
              },
            },
          },
          "422": {
            description:
              "Policy document failed schema validation. No policy is written. code is " +
              "SCHEMA_VALIDATION_FAILED, UNSUPPORTED_SCHEMA_VERSION, or DIGEST_MISMATCH; " +
              "errors lists each individual validation failure. Validation failures include " +
              "malformed activationAt/expiresAt timestamps, activationAt later than expiresAt, " +
              "unknown or cyclic parentId references, invalid issuer public keys in asset " +
              "allowlist/denylist fields, and invalid memoRequirement values.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Policy document failed schema validation" },
                    code: {
                      type: "string",
                      enum: [
                        "SCHEMA_VALIDATION_FAILED",
                        "UNSUPPORTED_SCHEMA_VERSION",
                        "DIGEST_MISMATCH",
                      ],
                      example: "SCHEMA_VALIDATION_FAILED",
                    },
                    reason: { type: "string" },
                    errors: {
                      type: "array",
                      items: {
                        type: "object",
                        properties: {
                          path: {
                            type: "string",
                            description: "JSON pointer to the offending field.",
                            example: "/rules/0/limit",
                          },
                          message: { type: "string", example: "must be greater than 0" },
                        },
                        required: ["path", "message"],
                      },
                    },
                  },
                  required: ["error", "code", "reason"],
                },
              },