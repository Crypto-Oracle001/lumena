import { Keypair, Asset, TransactionBuilder, Address, xdr, scValToNative } from "@stellar/stellar-sdk";
import {
  StellarClient,
  Wallet,
  KNOWN_ASSETS,
  PasskeyManager,
  getAssetFlags,
  getAssetFlagWarnings,
  setupMultisig,
  resolveNetwork,
  TESTNET,
  PUBLIC,
  FUTURENET,
  LOCAL,
  type AssetFlags,
  type PasskeyRegistrationOpts,
} from "@lumen/core";
import type {
  StellarNetwork,
  ContractSimulationResult,
  ScValInput,
  TransactionStatus,
  TransactionTrackingResult,
  TrackTransactionOpts,
  PolicyDryRunRequest,
  PolicyDryRunResult,
  PolicyVersion,
  PolicyVersionListResult,
  PolicyEvaluationRequest,
  PolicyEvaluationResult,
  PolicyChangePreviewRequest,
  PolicyChangePreviewResult,
} from "@lumen/types";

export { TESTNET, PUBLIC, FUTURENET, LOCAL, resolveNetwork };
export type { NetworkConfig } from "@lumen/core";

export interface LumenClientOpts {
  network?: StellarNetwork;
  horizonUrl?: string;
  rpcUrl?: string;
  serverUrl: string;
  /**
   * @deprecated Storing the sponsor secret key in browser environments is a
   * severe security vulnerability. This field is ignored and will be removed
   * in a future release. Account sponsorship is now handled exclusively by
   * calling the backend REST endpoints (POST /wallet/create, POST /fee-bump/submit).
   */
  sponsorSecret?: string;
  serverPublicKey: string;
  /** Optional API key sent as `Authorization: Bearer <apiKey>` on every request. */
  apiKey?: string;
  /** Optional extra headers merged into every outgoing request. */
  headers?: Record<string, string>;
}

export interface SessionKeyInfo {
  keypair: Keypair;
  publicKey: string;
  secretKey: string;
  expiresAt: number;
}

export interface PasskeyWalletResult {
  address: string;
  id: string;
  credentialId: string;
  keypair: Keypair;
}

export interface KeypairWalletResult {
  address: string;
  id: string;
  keypair: Keypair;
}

/**
 * Thrown when a cosign approval returned by the backend is not bound to the
 * expected transaction hash and/or network passphrase.
 */
export class CosignApprovalBindingError extends Error {
  readonly expectedTransactionHash: string;
  readonly actualTransactionHash?: string;
  readonly expectedNetworkPassphrase: string;
  readonly actualNetworkPassphrase?: string;

  constructor(
    message: string,
    details: {
      expectedTransactionHash: string;
      actualTransactionHash?: string;
      expectedNetworkPassphrase: string;
      actualNetworkPassphrase?: string;
    },
  ) {
    super(message);
    this.name = "CosignApprovalBindingError";
    this.expectedTransactionHash = details.expectedTransactionHash;
    this.actualTransactionHash = details.actualTransactionHash;
    this.expectedNetworkPassphrase = details.expectedNetworkPassphrase;
    this.actualNetworkPassphrase = details.actualNetworkPassphrase;
  }
}

export interface CosignApprovalRequest {
  transactionHash: string;
  networkPassphrase: string;
  transactionXdr?: string;
}

export interface CosignApprovalResponse {
  transactionHash?: string;
  networkPassphrase?: string;
  signedXdr?: string;
  signature?: string;
  [key: string]: unknown;
}

export function createSessionKey(durationSeconds: number = 3600): SessionKeyInfo {
  const keypair = Keypair.random();
  const expiresAt = crypto.now() + durationSeconds * 1000;
  return {
    keypair,
    publicKey: keypair.publicKey(),
    secretKey: keypair.secret(),
    expiresAt,
  };
}

export class LumenClient {
  private client: StellarClient;
  private serverPublicKey: string;
  private serverUrl: string;
  private defaultHeaders: Record<string, string>;
  private wallets: Map<string, Wallet> = new Map();

  constructor(opts: LumenClientOpts) {
    if (opts.sponsorSecret !== undefined) {
      console.warn(
        "[LumenClient] The `sponsorSecret` option is deprecated and has no effect. " +
          "Storing sponsor secret keys in browser environments is a severe security vulnerability. " +
          "Account creation and fee sponsorship are now handled exclusively by backend REST endpoints. " +
          "Please remove `sponsorSecret` from your LumenClientOpts.",
      );
    }

    const network = resolveNetwork(opts.network);
    this.client = new StellarClient({
      network: network.name,
      horizonUrl: opts.horizonUrl ?? network.horizonUrl,
      rpcUrl: opts.rpcUrl ?? network.rpcUrl,
    });
    this.serverPublicKey = opts.serverPublicKey;
    this.serverUrl = opts.serverUrl.replace(/\/+$/, "");

    this.defaultHeaders = {
      "Content-Type": "application/json",
      ...(opts.apiKey ? { Authorization: `Bearer ${opts.apiKey}` } : {}),
      ...opts.headers,
    };
  }

  /**
   * Makes an authenticated HTTP request to the configured serverUrl.
   * All headers (including Authorization) are merged from defaultHeaders.
   */
  private requestDefaults: { timeoutMs?: number; retries?: number } = {};

  configureRequest(options: { timeoutMs?: number; retries?: number }): void {
    this.requestDefaults = { ...this.requestDefaults, ...options };
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    callOpts: { signal?: AbortSignal; timeoutMs?: number; retries?: number } = {},
  ): Promise<T> {
    const { fetchWithRetry } = await import("./fetch-with-retry.js");
    const res = await fetchWithRetry(`${this.serverUrl}${path}`, {
      method,
      headers: this.defaultHeaders,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      timeoutMs: callOpts.timeoutMs ?? this.requestDefaults.timeoutMs,
      retries: callOpts.retries ?? this.requestDefaults.retries ?? (method === "GET" ? 2 : 0),
      signal: callOpts.signal,
    });
    return res.json() as Promise<T>;
  }

  createSessionKey(durationSeconds: number = 3600): SessionKeyInfo {
    return createSessionKey(durationSeconds);
  }

  /**
   * Creates a new sponsored wallet by calling POST /wallet/create on the
   * backend server. No sponsor secret key is required in the browser.
   */
  async createWallet(): Promise<{ address: string; id: string }> {
    const result = await this.request<{ address: string; id?: string }>(
      "POST",
      "/wallet/create",
    );

    // Build a client-side Wallet instance (for balance/send operations) backed
    // by the address returned from the server. The wallet does not need a
    // sponsorKeypair — it calls the server for co-signing and fee-bumping.
    const wallet = new Wallet({
      client: this.client,
      serverPublicKey: this.serverPublicKey,
      serverUrl: this.serverUrl,
    });
    // Restore the address from the server response so balance/send work.
    (wallet as any)._address = result.address;

    const id = result.id ?? result.address;
    this.wallets.set(id, wallet);

    return { address: result.address, id };
  }

  /**
   * Creates a sponsored wallet using a caller-managed signer. Useful for
   * native platforms where passkey APIs are not available.
   */
  async createWalletWithKeypair(keypair: Keypair): Promise<KeypairWalletResult> {
    const result = await this.request<{ address: string; id?: string }>(
      "POST",
      "/wallet/create",
      { ownerPublicKey: keypair.publicKey() },
    );
    if (result.address !== keypair.publicKey()) {
      throw new Error(
        "Wallet creation returned an address that does not match the supplied signer",
      );
    }

    await setupMultisig({
      client: this.client,
      accountKeypair: keypair,
      coSignerPublicKey: this.serverPublicKey,
    });

    const address = result.address;
    const wallet = new Wallet({
      client: this.client,
      serverPublicKey: this.serverPublicKey,
      serverUrl: this.serverUrl,
      ownerKeypair: keypair,
    });
    (wallet as any)._address = address;

    const id = result.id ?? address;
    this.wallets.set(id, wallet);

    return { address, id, keypair };
  }

  async createWalletWithPasskey(opts?: PasskeyRegistrationOpts): Promise<PasskeyWalletResult> {
    const passkeyManager = new PasskeyManager();
    const username = opts?.username ?? `user-${crypto.now()}`;
    const { credentialId, keypair } = await passkeyManager.registerPasskey({
      username,
      rpName: opts?.rpName,
      challenge: opts?.challenge,
    });

    const wallet = await this.createWalletWithKeypair(keypair);
    return {
      address: wallet.address,
      id: wallet.id,
      credentialId,
      keypair,
    };
  }

  /**
   * Requests a cosign approval from the backend for a transaction.
   *
   * The request always includes the transaction hash and the network
   * passphrase so the backend can bind its approval to both. The returned
   * approval is validated against the expected hash and network before being
   * returned; any mismatch throws a {@link CosignApprovalBindingError}.
   *
   * @param transactionXdr - base64-encoded transaction envelope
   * @param path           - backend endpoint (defaults to `/cosign/approve`)
   */
  async requestCosignApproval(
    transactionXdr: string,
    path: string = "/cosign/approve",
  ): Promise<CosignApprovalResponse> {
    const tx = TransactionBuilder.fromXDR(transactionXdr, this.client.networkPassphrase);
    const transactionHash = tx.hash().toString("hex");
    const networkPassphrase = this.client.networkPassphrase;

    const body: CosignApprovalRequest = {
      transactionHash,
      networkPassphrase,
      transactionXdr,
    };

    const approval = await this.request<CosignApprovalResponse>("POST", path, body);

    if (!approval || typeof approval !== "object") {
      throw new CosignApprovalBindingError(
        "Cosign approval response is missing or malformed",
        { expectedTransactionHash: transactionHash, expectedNetworkPassphrase: networkPassphrase },
      );
    }

    if (approval.transactionHash !== transactionHash) {
      throw new CosignApprovalBindingError(
        `Cosign approval transaction hash mismatch: expected ${transactionHash}, got ${String(approval.transactionHash)}`,
        {
          expectedTransactionHash: transactionHash,
          actualTransactionHash: approval.transactionHash,
          expectedNetworkPassphrase: networkPassphrase,
          actualNetworkPassphrase: approval.networkPassphrase,
        },
      );
    }

    if (approval.networkPassphrase !== networkPassphrase) {
      throw new CosignApprovalBindingError(
        `Cosign approval network mismatch: expected ${networkPassphrase}, got ${String(approval.networkPassphrase)}`,
        {
          expectedTransactionHash: transactionHash,
          actualTransactionHash: approval.transactionHash,
          expectedNetworkPassphrase: networkPassphrase,
          actualNetworkPassphrase: approval.networkPassphrase,
        },
      );
    }

    return approval;
  }

  async signWithPasskey(opts: {
    credentialId?: string;
    transactionXdr: string;
    username?: string;
  }): Promise<{ signedXdr: string; publicKey: string }> {
    const passkeyManager = new PasskeyManager();
    const { keypair } = await passkeyManager.authenticatePasskey({
      credentialId: opts.credentialId,
      username: opts.username,
    });

    const tx = TransactionBuilder.fromXDR(opts.transactionXdr, this.client.networkPassphrase);
    tx.sign(keypair);

    return {
      signedXdr: tx.toXDR(),
      publicKey: keypair.publicKey(),
    };
  }

  getWallet(id: string): Wallet | undefined {
    return this.wallets.get(id);
  }

  /**
   * Imports an existing wallet from a Stellar secret key.
   *
   * @param secretKey - the Stellar secret key (starts with `S`)
   * @returns the wallet address and id
   */
  async importWallet(secretKey: string): Promise<{ address: string; id: string }> {
    if (typeof secretKey !== "string" || !secretKey.startsWith("S")) {
      throw new Error(
        "Invalid secret key: expected a Stellar secret key starting with 'S'.",
      );
    }

    let keypair: Keypair;
    try {
      keypair = Keypair.fromSecret(secretKey);
    } catch (err) {
      throw new Error(
        `Invalid secret key: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const address = keypair.publicKey();
    const wallet = new Wallet({
      client: this.client,
      serverPublicKey: this.serverPublicKey,
      serverUrl: this.serverUrl,
      ownerKeypair: keypair,
    });
    (wallet as any)._address = address;

    const id = address;
    this.wallets.set(id, wallet);

    return { address, id };
  }

  /**
   * Exports the Stellar secret key for the given wallet so the user can back
   * it up. The returned value starts with `S`.
   *
   * @param id - wallet id
   */
  async exportWallet(id: string): Promise<string> {
    const wallet = this.wallets.get(id);
    if (!wallet) throw new Error(`Wallet not found: ${id}`);

    const keypair = (wallet as any).ownerKeypair as Keypair | undefined;
    if (!keypair) {
      throw new Error(
        `Wallet ${id} has no exportable secret key (it may be server-sponsored or passkey-backed).`,
      );
    }

    return keypair.secret();
  }

  /**
   * Returns the transaction history for the given wallet.
   *
   * When `serverUrl` is configured, queries
   * `GET /wallet/:address/transactions` on the backend; otherwise falls back
   * to Horizon via `client.horizon.transactions().forAccount(address)`.
   */
  async getTransactions(
    walletId: string,
    opts?: { limit?: number; cursor?: string; order?: "asc" | "desc" },
  ): Promise<any[]> {
    const wallet = this.wallets.get(walletId);
    if (!wallet) throw new Error(`Wallet not found: ${walletId}`);

    const address = (wallet as any)._address as string | undefined;
    if (!address) {
      throw new Error(`Unable to resolve address for wallet: ${walletId}`);
    }

    if (this.serverUrl) {
      const params = new URLSearchParams();
      if (opts?.limit !== undefined) params.set("limit", String(opts.limit));
      if (opts?.cursor !== undefined) params.set("cursor", opts.cursor);
      if (opts?.order !== undefined) params.set("order", opts.order);
      const query = params.toString();
      const path = `/wallet/${encodeURIComponent(address)}/transactions${query ? `?${query}` : ""}`;

      const result = await this.request<any>("GET", path);
      if (Array.isArray(result)) return result;
      if (result && Array.isArray(result.records)) return result.records;
      return [];
    }

    let builder = this.client.horizon.transactions().forAccount(address);
    if (opts?.limit !== undefined) builder = builder.limit(opts.limit);
    if (opts?.cursor !== undefined) builder = builder.cursor(opts.cursor);
    if (opts?.order !== undefined) builder = builder.order(opts.order);

    const page = await builder.call();
    return page.records;
  }

  async getBalance(id: string, assetCode?: string): Promise<string> {
    const wallet = this.wallets.get(id);
    if (!wallet) throw new Error(`Wallet not found: ${id}`);

    if (!assetCode || assetCode === "XLM") {
      return wallet.getBalance();
    }

    const network = this.client.config.network;
    const knownAsset = KNOWN_ASSETS[network]?.[assetCode];
    if (!knownAsset) {
      throw new Error(
        `Unknown asset: ${assetCode}. Known assets: ${Object.keys(KNOWN_ASSETS[network] ?? {}).join(", ")}`,
      );
    }

    return wallet.getBalance(knownAsset);
  }

  async sendPayment(
    id: string,
    destination: string,
    assetCode: string,
    amount: string,
  ): Promise<{ hash: string }> {
    const wallet = this.wallets.get(id);
    if (!wallet) throw new Error(`Wallet not found: ${id}`);

    let asset: Asset;
    if (assetCode === "XLM") {
      asset = Asset.native();
    } else {
      const network = this.client.config.network;
      const knownAsset = KNOWN_ASSETS[network]?.[assetCode];
      if (!knownAsset) {
        throw new Error(
          `Unknown asset: ${assetCode}. Known assets: ${Object.keys(KNOWN_ASSETS[network] ?? {}).join(", ")}`,
        );
      }
      asset = knownAsset;
    }

    return wallet.send(destination, asset, amount);
  }

  /**
   * Reads the issuer's authorization and clawback flags for an asset and
   * returns them with user-facing warnings for swap/send flows.
   *
   * @param assetCode - `'XLM'`, a known asset code (e.g. `'USDC'`) or a `'CODE:ISSUER'` string
   */
  async getAssetFlags(assetCode: string): Promise<{ flags: AssetFlags; warnings: string[] }> {
    let asset: Asset;
    if (assetCode === "XLM") {
      asset = Asset.native();
    } else if (assetCode.includes(":")) {
      const [code, issuer] = assetCode.split(":", 2) as [string, string];
      asset = new Asset(code, issuer);
    } else {
      const network = this.client.config.network;
      const knownAsset = KNOWN_ASSETS[network]?.[assetCode];
      if (!knownAsset) {
        throw new Error(
          `Unknown asset: ${assetCode}. Known assets: ${Object.keys(KNOWN_ASSETS[network] ?? {}).join(", ")}`,
        );
      }
      asset = knownAsset;
    }

    const flags = await getAssetFlags(asset, this.client);
    return { flags, warnings: getAssetFlagWarnings(flags) };
  }

  async simulateContract(
    id: string,
    contractId: string,
    method: string,
    args?: ScValInput[],
  ): Promise<ContractSimulationResult> {
    const wallet = this.wallets.get(id);
    if (!wallet) throw new Error(`Wallet not found: ${id}`);
    return wallet.simulateContract(contractId, method, args);
  }

  async invokeContract(
    id: string,
    contractId: string,
    method: string,
    args?: ScValInput[],
    fee?: string,
  ): Promise<{ hash: string }> {
    const wallet = this.wallets.get(id);
    if (!wallet) throw new Error(`Wallet not found: ${id}`);
    return wallet.invokeContract(contractId, method, args, fee);
  }

  /**
   * Establish or modify a trustline for the given wallet.
   *
   * The asset is resolved in this order:
   *   1. If `assetCode` contains a colon (e.g. `"USDC:G..."`), it is parsed
   *      as `<code>:<issuer>` directly.
   *   2. Otherwise, `KNOWN_ASSETS[network][assetCode]` is looked up.
   *
   * Pass `limit = '0'` to remove the trustline.
   *
   * @param id        - wallet id (account address)
   * @param assetCode - the asset code (e.g. `'USDC'`) or a `'CODE:ISSUER'` string
   * @param limit     - maximum balance limit (omit for default; `'0'` to remove)
   */
  async changeTrust(id: string, assetCode: string, limit?: string): Promise<{ hash: string }> {
    const wallet = this.wallets.get(id);
    if (!wallet) throw new Error(`Wallet not found: ${id}`);

    let asset: Asset;

    if (assetCode.includes(":")) {
      // Custom asset passed as "CODE:ISSUER"
      const [code, issuer] = assetCode.split(":", 2) as [string, string];
      asset = new Asset(code, issuer);
    } else {
      const network = this.client.config.network;
      const knownAsset = KNOWN_ASSETS[network]?.[assetCode];
      if (!knownAsset) {
        throw new Error(
          `Unknown asset: ${assetCode}. Pass as 'CODE:ISSUER' or use one of the known assets: ${Object.keys(KNOWN_ASSETS[network] ?? {}).join(", ")}`,
        );
      }
      asset = knownAsset;
    }

    return wallet.changeTrust(asset, limit);
  }

  /** Returns the sequence number of the latest ledger known to Soroban RPC. */
  async getLatestLedger(): Promise<number> {
    const { sequence } = await this.client.rpc.getLatestLedger();
    return sequence;
  }

  /**
   * Reads the expiration ledger of a SEP-41 token allowance from the token
   * contract's temporary storage. Returns `null` when no allowance entry exists.
   */
  async getAllowanceExpirationLedger(
    tokenAddress: string,
    from: string,
    spender: string,
  ): Promise<number | null> {
    const key = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(tokenAddress).toScAddress(),
        key: xdr.ScVal.scvVec([
          xdr.ScVal.scvSymbol("Allowance"),
          xdr.ScVal.scvMap([
            new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("from"), val: new Address(from).toScVal() }),
            new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol("spender"), val: new Address(spender).toScVal() }),
          ]),
        ]),
        durability: xdr.ContractDataDurability.temporary(),
      }),
    );

    const { entries } = await this.client.rpc.getLedgerEntries(key);
    const entry = entries[0];
    if (!entry) return null;

    const value = scValToNative(entry.val.contractData().val()) as { expiration_ledger?: number };
    return value.expiration_ledger ?? null;
  }

  /**
   * Generic HTTP GET against the configured serverUrl.
   * Used by hooks that need to query server-side endpoints directly.
   */
  async get<T>(path: string): Promise<T> {
    return this.request<T>("GET", path);
  }

  /** Makes an authenticated HTTP POST with an optional JSON body. */
  async post<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("POST", path, body);
  }

  /**
   * Runs a policy dry-run against the server without persisting any state.
   *
   * Calls `POST /policy/dry-run` with the supplied request and returns the
   * structured per-rule decisions. Throws if the server rejects the request
   * (e.g. invalid input or unauthorized caller).
   */
  async dryRunPolicy(request: PolicyDryRunRequest): Promise<PolicyDryRunResult> {
    return this.request<PolicyDryRunResult>("POST", "/policy/dry-run", request);
  }

  /**
   * Lists the immutable policy versions known to the server.
   *
   * Calls `GET /policy/versions`.
   */
  async listPolicyVersions(): Promise<PolicyVersionListResult> {
    return this.request<PolicyVersionListResult>("GET", "/policy/versions");
  }

  /**
   * Fetches a single immutable policy version snapshot by id.
   *
   * Calls `GET /policy/versions/:versionId`.
   */
  async getPolicyVersion(versionId: string): Promise<PolicyVersion> {
    if (typeof versionId !== "string" || versionId.trim() === "") {
      throw new Error("Invalid policy version id: expected a non-empty string.");
    }
    return this.request<PolicyVersion>(
      "GET",
      `/policy/versions/${encodeURIComponent(versionId)}`,
    );
  }

  /**
   * Evaluates a request against a specific immutable policy version snapshot.
   *
   * Calls `POST /policy/versions/:versionId/evaluate`.
   */
  async evaluatePolicyVersion(
    versionId: string,
    request: PolicyEvaluationRequest,
  ): Promise<PolicyEvaluationResult> {
    if (typeof versionId !== "string" || versionId.trim() === "") {
      throw new Error("Invalid policy version id: expected a non-empty string.");
    }
    return this.request<PolicyEvaluationResult>(
      "POST",
      `/policy/versions/${encodeURIComponent(versionId)}/evaluate`,
      request,
    );
  }

  /**
   * Previews a proposed policy change and returns an impact summary without
   * applying it.
   *
   * Calls `POST /policy/preview`.
   */
  async previewPolicyChange(
    request: PolicyChangePreviewRequest,
  ): Promise<PolicyChangePreviewResult> {
    return this.request<PolicyChangePreviewResult>("POST", "/policy/preview", request);
  }

  /**
   * Submits a signed transaction and tracks it from pending to a final state.
   *
   * Behavior:
   * - The transaction is submitted via Soroban RPC (`sendTransaction`).
   * - The returned hash is polled via `getTransaction` until a final status
   *   (`SUCCESS` or `FAILED`) is observed, or until `timeoutMs` elapses.
   * - If the transaction is rejected at submission time, the promise rejects
   *   with an `Error` describing the rejection.
   * - If the timeout elapses before a final state is reached, the promise
   *   resolves with `status: "NOT_FOUND"` and `final: false` so callers can
   *   decide whether to keep polling.
   *
   * @param signedXdr - base64-encoded signed transaction envelope
   * @param opts      - polling options (`timeoutMs`, `pollIntervalMs`, `signal`)
   */
  async submitAndTrackTransaction(
    signedXdr: string,
    opts: TrackTransactionOpts = {},
  ): Promise<TransactionTrackingResult> {
    const timeoutMs = opts.timeoutMs ?? 60_000;
    const pollIntervalMs = opts.pollIntervalMs ?? 1_000;
    const deadline = Date.now() + timeoutMs;

    const sendResult = await this.client.rpc.sendTransaction(
      TransactionBuilder.fromXDR(signedXdr, this.client.networkPassphrase) as any,
    );

    if (sendResult.status === "ERROR") {
      throw new Error(
        `Transaction submission failed: ${sendResult.errorResult?.toXDR("base64") ?? "unknown error"}`,
      );
    }

    const hash = sendResult.hash;
    let status: TransactionStatus = "PENDING";

    while (Date.now() < deadline) {
      if (opts.signal?.aborted) {
        throw new Error("Transaction tracking aborted");
      }

      const txResult = await this.client.rpc.getTransaction(hash);
      status = txResult.status as TransactionStatus;

      if (status === "SUCCESS" || status === "FAILED") {
        return {
          hash,
          status,
          final: true,
          ledger: txResult.ledger,
          resultXdr: txResult.resultXdr?.toXDR("base64"),
        };
      }

      await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
    }

    return { hash, status, final: false };
  }
}

export async function createWalletWithPasskey(
  client: LumenClient,
  opts?: PasskeyRegistrationOpts,
): Promise<PasskeyWalletResult> {
  return client.createWalletWithPasskey(opts);
}

export async function signWithPasskey(
  client: LumenClient,
  opts: { credentialId?: string; transactionXdr: string; username?: string },
): Promise<{ signedXdr: string; publicKey: string }> {
  return client.signWithPasskey(opts);
}

export async function requestCosignApproval(
  client: LumenClient,
  transactionXdr: string,
  path?: string,
): Promise<CosignApprovalResponse> {
  return client.requestCosignApproval(transactionXdr, path);
}

export async function submitAndTrackTransaction(
  client: LumenClient,
  signedXdr: string,
  opts?: TrackTransactionOpts,
): Promise<TransactionTrackingResult> {
  return client.submitAndTrackTransaction(signedXdr, opts);
}

export async function dryRunPolicy(
  client: LumenClient,
  request: PolicyDryRunRequest,
): Promise<PolicyDryRunResult> {
  return client.dryRunPolicy(request);
}

export async function listPolicyVersions(
  client: LumenClient,
): Promise<PolicyVersionListResult> {
  return client.listPolicyVersions();
}

export async function getPolicyVersion(
  client: LumenClient,
  versionId: string,
): Promise<PolicyVersion> {
  return client.getPolicyVersion(versionId);
}

export async function evaluatePolicyVersion(
  client: LumenClient,
  versionId: string,
  request: PolicyEvaluationRequest,
): Promise<PolicyEvaluationResult> {
  return client.evaluatePolicyVersion(versionId, request);
}

export async function previewPolicyChange(
  client: LumenClient,
  request: PolicyChangePreviewRequest,
): Promise<PolicyChangePreviewResult> {
  return client.previewPolicyChange(request);
}
