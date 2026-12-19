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
                  transactionHash: {
                    type: "string",
                    description:
                      "Hex-encoded SHA-256 hash of the transaction the approval is bound to. " +
                      "The server recomputes the hash from the submitted xdr and rejects the " +
                      "request with 422 (code APPROVAL_BINDING_MISMATCH) when it does not match.",
                    example: "7f3b0c...",
                  },
                  networkPassphrase: {
                    type: "string",
                    description:
                      "Stellar network passphrase the approval is bound to. Must match the " +
                      "network the server is configured to co-sign for; a mismatch is rejected " +
                      "with 422 (code APPROVAL_BINDING_MISMATCH).",
                    example: "Test SDF Network ; September 2015",
                  },
                },
                required: ["xdr", "walletAddress", "transactionHash", "networkPassphrase"],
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
              "The transaction failed a structural or security validation check and is not co-signed. " +
              "code is SIMULATION_FAILED or RESOURCE_FEE_EXCEEDED when Soroban simulation failed or " +
              "the simulated resource fee exceeds the configured policy; MAX_OPERATIONS_EXCEEDED " +
              "when the transaction contains more operations than the configured maximum " +
              "(see the maxOperations setting); APPROVAL_BINDING_MISMATCH when the supplied " +
              "transactionHash or networkPassphrase does not match the submitted transaction or " +
              "the server's configured network.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Soroban simulation failed" },
                    code: {
                      type: "string",
                      enum: [
                        "SIMULATION_FAILED",
                        "RESOURCE_FEE_EXCEEDED",
                        "MAX_OPERATIONS_EXCEEDED",
                        "APPROVAL_BINDING_MISMATCH",
                      ],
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
                        transactionHash: {
                          type: "string",
                          description:
                            "Hex-encoded SHA-256 hash of the transaction the approval is bound to. " +
                            "Mismatches are reported per item with code APPROVAL_BINDING_MISMATCH.",
                          example: "7f3b0c...",
                        },
                        networkPassphrase: {
                          type: "string",
                          description:
                            "Stellar network passphrase the approval is bound to. Mismatches are " +
                            "reported per item with code APPROVAL_BINDING_MISMATCH.",
                          example: "Test SDF Network ; September 2015",
                        },
                      },
                      required: [
                        "xdr",
                        "walletAddress",
                        "transactionHash",
                        "networkPassphrase",
                      ],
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
                            description:
                              "Machine-readable error code when not approved, including " +
                              "MAX_OPERATIONS_EXCEEDED and APPROVAL_BINDING_MISMATCH.",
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
            },
          },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Policy store could not be written" },
        },
      },
    },
    "/policies/rollback": {
      post: {
        summary: "Rollback Policy to a Previously Approved Version",
        description:
          "Rolls the active policy back to a previously approved policy version. Only versions " +
          "whose status is APPROVED (or that were previously active) are eligible; DRAFT, " +
          "REJECTED, and never-approved versions are rejected with 422. " +
          "A rollback does not delete history: it creates a new policy version whose content is " +
          "identical to the target version and marks it ACTIVE, recording the target version as " +
          "its rollback source. The rollback is audited with the acting operator and reason. " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: an unknown target version returns 404; a target version that was " +
          "never approved returns 422 with code VERSION_NOT_APPROVED; rolling back to the version " +
          "that is already active returns 409 with code ALREADY_ACTIVE; an unknown network/workload " +
          "identifier returns 400; if the policy store cannot be written the endpoint returns 500.",
        security: [{ bearerAuth: [] }],
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  targetVersion: {
                    type: "integer",
                    minimum: 1,
                    description:
                      "Previously approved policy version to restore as the active policy.",
                    example: 2,
                  },
                  reason: {
                    type: "string",
                    maxLength: 512,
                    description: "Operator-supplied justification recorded in the audit trail.",
                    example: "Reverting limit change after incident 1234",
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
                required: ["targetVersion"],
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Policy rolled back; the newly created active version is returned",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/PolicyRollbackResult" },
              },
            },
          },
          "400": {
            description:
              "Invalid request body (missing or non-positive targetVersion, unknown network or " +
              "workload identifier)",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "404": { description: "Target policy version does not exist" },
          "409": {
            description:
              "The target version is already the active policy version.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Target version is already active" },
                    code: { type: "string", enum: ["ALREADY_ACTIVE"] },
                    reason: { type: "string" },
                  },
                  required: ["error", "code", "reason"],
                },
              },
            },
          },
          "422": {
            description:
              "The target version was never approved and therefore cannot be restored.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Target version was never approved" },
                    code: { type: "string", enum: ["VERSION_NOT_APPROVED"] },
                    reason: { type: "string" },
                    targetVersion: { type: "integer", example: 2 },
                  },
                  required: ["error", "code", "reason"],
                },
              },
            },
          },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Policy store could not be written" },
        },
      },
    },
    "/fee-bump": {
      post: {
        summary: "Wrap Fee-Bump Transaction",
        description:
          "Wraps a transaction envelope in a FeeBumpTransaction signed by the fee sponsor account. " +
          "When multiple sponsor accounts are configured, the sponsor account is selected by the " +
          "optional network and workload parameters (see the sponsor account selection rules below); " +
          "if neither is supplied the default sponsor account for the request's network is used. " +
          "The inner transaction is validated before wrapping: it must not already be a fee-bump " +
          "transaction, must have at least one operation and no more than the configured maximum " +
          "operation count, must have a valid fee and sequence number, and its source account " +
          "must be a valid Stellar public key. Outer fee-bump invariants (fee must cover the " +
          "inner fee, maxFee must be at least the fee, and the sponsor account must differ from " +
          "the inner source account) are also enforced. Violations return 400 with a " +
          "machine-readable code (see the response schema).",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: {
                  xdr: {
                    type: "string",
                    description: "Base64 encoded Stellar transaction envelope XDR to wrap.",
                    example: "AAAAAG...",
                  },
                  network: {
                    type: "string",
                    description:
                      "Optional Stellar network identifier used to select the sponsor account " +
                      "(e.g. testnet, mainnet, or a configured network name). Defaults to the " +
                      "server's configured default network.",
                    example: "testnet",
                  },
                  workload: {
                    type: "string",
                    description:
                      "Optional workload identifier used to select a dedicated sponsor account " +
                      "(e.g. payroll, dapp-session). When omitted, the network's default sponsor " +
                      "account is used.",
                    example: "payroll",
                  },
                },
                required: ["xdr"],
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Fee bump transaction wrapped successfully",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    feeBumpXdr: { type: "string", example: "AAAAAG..." },
                    sponsorAccount: {
                      type: "string",
                      description: "Stellar public key of the sponsor account that signed the fee bump.",
                      example: "GAD7654...",
                    },
                    network: { type: "string", example: "testnet" },
                    workload: { type: "string", nullable: true, example: "payroll" },
                  },
                  required: ["feeBumpXdr"],
                },
              },
            },
          },
          "400": {
            description:
              "Invalid request validation error, including an unknown network or workload " +
              "identifier that does not match any configured sponsor account, or a fee-bump " +
              "invariant violation. code is one of INNER_ALREADY_FEE_BUMP, " +
              "INNER_NO_OPERATIONS, MAX_OPERATIONS_EXCEEDED, INNER_INVALID_FEE, " +
              "INNER_INVALID_SEQUENCE, INNER_INVALID_SOURCE, OUTER_FEE_TOO_LOW, " +
              "OUTER_MAX_FEE_TOO_LOW, or OUTER_SPONSOR_EQUALS_INNER_SOURCE.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Invalid fee-bump transaction" },
                    code: {
                      type: "string",
                      enum: [
                        "INNER_ALREADY_FEE_BUMP",
                        "INNER_NO_OPERATIONS",
                        "MAX_OPERATIONS_EXCEEDED",
                        "INNER_INVALID_FEE",
                        "INNER_INVALID_SEQUENCE",
                        "INNER_INVALID_SOURCE",
                        "OUTER_FEE_TOO_LOW",
                        "OUTER_MAX_FEE_TOO_LOW",
                        "OUTER_SPONSOR_EQUALS_INNER_SOURCE",
                      ],
                      example: "MAX_OPERATIONS_EXCEEDED",
                    },
                    reason: {
                      type: "string",
                      description: "Human-readable explanation of the invariant violation.",
                    },
                  },
                  required: ["error", "code", "reason"],
                },
              },
            },
          },
          "401": { description: "Missing or invalid tenant API key" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "503": {
            description:
              "No sponsor account is configured for the requested network/workload combination",
          },
        },
      },
    },
    "/fee-bump/submit": {
      post: {
        summary: "Submit Fee-Bump Transaction",
        description:
          "Wraps and immediately submits a transaction to the Stellar network using the fee sponsor account. " +
          "Sponsor account selection follows the same network/workload rules as POST /fee-bump.",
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
                  network: {
                    type: "string",
                    description:
                      "Optional Stellar network identifier used to select the sponsor account. " +
                      "Defaults to the server's configured default network.",
                    example: "testnet",
                  },
                  workload: {
                    type: "string",
                    description:
                      "Optional workload identifier used to select a dedicated sponsor account.",
                    example: "payroll",
                  },
                },
                required: ["xdr"],
              },
            },
          },
        },
        responses: {
          "200": {
            description: "Transaction submitted successfully",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    hash: { type: "string", example: "7f3b..." },
                    successful: { type: "boolean", example: true },
                    sponsorAccount: {
                      type: "string",
                      description: "Stellar public key of the sponsor account that signed the fee bump.",
                      example: "GAD7654...",
                    },
                  },
                },
              },
            },
          },
          "400": {
            description:
              "Invalid request validation error, including an unknown network or workload " +
              "identifier, or a fee-bump invariant violation (see POST /fee-bump for the " +
              "list of codes, including MAX_OPERATIONS_EXCEEDED).",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    error: { type: "string", example: "Invalid fee-bump transaction" },
                    code: {
                      type: "string",
                      enum: [
                        "INNER_ALREADY_FEE_BUMP",
                        "INNER_NO_OPERATIONS",
                        "MAX_OPERATIONS_EXCEEDED",
                        "INNER_INVALID_FEE",
                        "INNER_INVALID_SEQUENCE",
                        "INNER_INVALID_SOURCE",
                        "OUTER_FEE_TOO_LOW",
                        "OUTER_MAX_FEE_TOO_LOW",
                        "OUTER_SPONSOR_EQUALS_INNER_SOURCE",
                      ],
                      example: "MAX_OPERATIONS_EXCEEDED",
                    },
                    reason: {
                      type: "string",
                      description: "Human-readable explanation of the invariant violation.",
                    },
                  },
                  required: ["error", "code", "reason"],
                },
              },
            },
          },
          "401": { description: "Missing or invalid tenant API key" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "503": {
            description:
              "No sponsor account is configured for the requested network/workload combination",
          },
        },
      },
    },
    "/sponsor/accounts": {
      get: {
        summary: "List Sponsor Accounts",
        description:
          "Lists the sponsor accounts configured on this server, grouped by network and workload. " +
          "Each entry reports the sponsor account public key, the network it operates on, the " +
          "optional workload it is dedicated to, and whether it is the default account for its " +
          "network. Requires admin RBAC; non-admin callers receive 403. " +
          "Failure semantics: if no sponsor accounts are configured the endpoint returns an empty " +
          "list with 200; if the sponsor configuration is invalid the endpoint returns 500.",
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: "network",
            in: "query",
            required: false,
            schema: { type: "string" },
            description: "Restrict the listing to sponsor accounts configured for this network.",
            example: "testnet",
          },
          {
            name: "workload",
            in: "query",
            required: false,
            schema: { type: "string" },
            description: "Restrict the listing to sponsor accounts dedicated to this workload.",
            example: "payroll",
          },
        ],
        responses: {
          "200": {
            description: "Configured sponsor accounts",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    accounts: {
                      type: "array",
                      items: { $ref: "#/components/schemas/SponsorAccount" },
                    },
                    count: { type: "integer", example: 2 },
                  },
                  required: ["accounts", "count"],
                },
              },
            },
          },
          "400": { description: "Invalid query parameter" },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "500": { description: "Sponsor account configuration is invalid" },
        },
      },
    },
    "/sponsor/reserves/exposure": {
      get: {
        summary: "Sponsor Reserve Exposure Report by Wallet",
        description:
          "Reports the reserve exposure of the fee sponsor account broken down by sponsored wallet. " +
          "For each wallet the report includes the number of sponsored ledger entries (subentries), " +
          "the reserve amount those entries lock up on the sponsor account, and the share of the " +
          "sponsor's total exposure. Exposure is computed from the sponsor account's sponsorship " +
          "relationships as observed on the configured Stellar network. " +
          "Requires admin RBAC; non-admin callers receive 403. " +
          "Results are ordered by exposure descending, then by wallet address ascending, and can be " +
          "paginated with limit and offset. " +
          "When multiple sponsor accounts are configured, the report is scoped to the account " +
          "selected by the network and workload parameters; if neither is supplied the default " +
          "sponsor account for the server's default network is used. " +
          "Failure semantics: if the sponsor account is not configured the endpoint returns 503; " +
          "if Horizon is unreachable or returns an error the endpoint returns 502 and no partial " +
          "report is returned.",
        security: [{ bearerAuth: [] }],
        parameters: [
          {
            name: "limit",
            in: "query",
            required: false,
            schema: { type: "integer", minimum: 1, maximum: 200, default: 50 },
            description: "Maximum number of wallet exposure entries to return.",
          },
          {
            name: "offset",
            in: "query",
            required: false,
            schema: { type: "integer", minimum: 0, default: 0 },
            description: "Number of wallet exposure entries to skip for pagination.",
          },
          {
            name: "wallet",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Restrict the report to a single sponsored wallet address. Must be a valid Stellar public key (G...).",
            example: "GAD7654...",
          },
          {
            name: "minExposure",
            in: "query",
            required: false,
            schema: { type: "string", pattern: "^\\d+(\\.\\d+)?$" },
            description:
              "Only include wallets whose total reserve exposure is greater than or equal to this " +
              "amount, expressed as a decimal string in the native asset (XLM).",
            example: "1.5",
          },
          {
            name: "network",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the sponsor account configured for this network. Defaults to the server's " +
              "configured default network.",
            example: "testnet",
          },
          {
            name: "workload",
            in: "query",
            required: false,
            schema: { type: "string" },
            description:
              "Select the sponsor account dedicated to this workload. When omitted, the network's " +
              "default sponsor account is used.",
            example: "payroll",
          },
        ],
        responses: {
          "200": {
            description: "Sponsor reserve exposure report",
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/SponsorReserveExposureReport" },
              },
            },
          },
          "400": {
            description:
              "Invalid query parameter (malformed wallet address, non-numeric minExposure, " +
              "out-of-range pagination values, or an unknown network/workload identifier)",
          },
          "401": { description: "Missing or invalid tenant API key" },
          "403": { description: "Caller is not an admin" },
          "429": { $ref: "#/components/responses/QuotaExceeded" },
          "502": {
            description:
              "Upstream Stellar network (Horizon) request failed; no partial report is returned",
          },
          "503": {
            description:
              "Sponsor account is not configured on this server, or no sponsor account is " +
              "configured for the