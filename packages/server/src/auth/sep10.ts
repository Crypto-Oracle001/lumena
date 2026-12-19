import express, { Request, Response, Router } from 'express';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import {
  Keypair,
  TransactionBuilder,
  Transaction,
  Account,
  Operation,
  BASE_FEE,
  Memo,
} from '@stellar/stellar-sdk';
import {
  verifyRegistrationResponse,
  WebAuthnRegistrationOptions,
} from './webauthn';
import { resolveJwtKeySet, signJwt, type JwtKeySet } from './jwt-keys';

/**
 * SEP-10 Web Authentication Protocol implementation.
 *
 * Provides:
 *  - GET  /auth/challenge?account=<publicKey>  -> server-signed challenge transaction envelope
 *  - POST /auth/token                          -> validates client signature and issues a 24h JWT
 */

const JWT_TTL_SECONDS = 24 * 60 * 60; // 24 hours
const CHALLENGE_TTL_SECONDS = 5 * 60; // 5 minutes
const NONCE_BYTES = 48;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

function getServerKeypair(): Keypair {
  const secret = process.env.LUMEN_SERVER_SECRET;
  if (!secret) {
    throw new Error('LUMEN_SERVER_SECRET environment variable is not set');
  }
  return Keypair.fromSecret(secret);
}

function getNetworkPassphrase(): string {
  const passphrase = process.env.LUMEN_NETWORK_PASSPHRASE;
  if (passphrase) {
    return passphrase;
  }
  return resolveNetwork(process.env.LUMEN_NETWORK ?? 'testnet').networkPassphrase;
}

function getJwtKeySet(): JwtKeySet {
  const keySet = resolveJwtKeySet();
  if (!keySet) {
    throw new Error('LUMEN_JWT_KEYS (or LUMEN_JWT_SECRET) environment variable is not set');
  }
  return keySet;
}

// ---------------------------------------------------------------------------
// Consumed-challenge (replay) protection
// ---------------------------------------------------------------------------

/**
 * Minimal Redis client surface required by the shared consumed-challenge store.
 * Compatible with `ioredis` and `node-redis` v4+ clients (their `set` method
 * accepts the `NX` and `EX` options and resolves to `'OK'` or `null`).
 */
export interface RedisSetClient {
  set(
    key: string,
    value: string,
    mode: 'EX',
    ttlSeconds: number,
    flag: 'NX',
  ): Promise<string | null>;
}

/**
 * Store tracking SEP-10 challenges that have already been consumed.
 *
 * `consume` MUST be atomic: it returns `true` only for the first caller that
 * consumes a given challenge hash, and `false` for every subsequent caller
 * (including callers on other server instances sharing the same backing
 * store). Implementations must throw on backend errors so that callers can
 * fail closed and reject verification rather than allowing a replay.
 */
export interface ConsumedChallengeStore {
  consume(challengeHash: string, ttlSeconds: number): Promise<boolean>;
}

/**
 * In-memory consumed-challenge store. Suitable for tests and single-instance
 * deployments; state is NOT shared across server instances.
 */
export class InMemoryConsumedChallengeStore implements ConsumedChallengeStore {
  private readonly entries = new Map<string, number>();

  private prune(): void {
    const now = Date.now();
    for (const [hash, expiresAt] of this.entries) {
      if (expiresAt <= now) {
        this.entries.delete(hash);
      }
    }
  }

  async consume(challengeHash: string, ttlSeconds: number): Promise<boolean> {
    this.prune();
    const now = Date.now();
    const expiresAt = this.entries.get(challengeHash);
    if (expiresAt !== undefined && expiresAt > now) {
      return false;
    }
    this.entries.set(challengeHash, now + Math.max(1, ttlSeconds) * 1000);
    return true;
  }
}

/**
 * Redis-backed consumed-challenge store for multi-instance deployments.
 *
 * Uses `SET key value EX <ttl> NX`, which is atomic on the Redis server, so a
 * challenge consumed on one instance is rejected on all instances sharing the
 * same Redis. Backend errors are propagated to the caller (fail closed).
 */
export class RedisConsumedChallengeStore implements ConsumedChallengeStore {
  constructor(
    private readonly client: RedisSetClient,
    private readonly keyPrefix: string = 'lumen:sep10:consumed:',
  ) {}

  async consume(challengeHash: string, ttlSeconds: number): Promise<boolean> {
    const ttl = Math.max(1, Math.ceil(ttlSeconds));
    const result = await this.client.set(
      `${this.keyPrefix}${challengeHash}`,
      '1',
      'EX',
      ttl,
      'NX',
    );
    return result === 'OK';
  }
}

/**
 * Clock-skew margin (seconds) added to the remaining challenge validity when
 * recording a consumed challenge, so entries outlive the challenge on every
 * instance even if clocks drift slightly.
 */
const CONSUMED_CHALLENGE_SKEW_MARGIN_SECONDS = 60;

/**
 * Computes the SHA-256 hex digest of a challenge transaction envelope. Used as
 * the store key so the full envelope is never persisted.
 */
export function hashChallengeEnvelope(signedXdr: string): string {
  return crypto.createHash('sha256').update(signedXdr).digest('hex');
}

let consumedChallengeStore: ConsumedChallengeStore =
  new InMemoryConsumedChallengeStore();

/**
 * Allows swapping the consumed-challenge store (e.g. for a Redis-backed
 * implementation shared across server instances).
 */
export function setConsumedChallengeStore(store: ConsumedChallengeStore): void {
  consumedChallengeStore = store;
}

/**
 * Resolves the consumed-challenge store from environment configuration.
 *
 * Configuration:
 *  - LUMEN_SEP10_CONSUMED_STORE: "memory" (default) or "redis".
 *  - LUMEN_REDIS_URL: required when LUMEN_SEP10_CONSUMED_STORE=redis.
 *  - LUMEN_SEP10_CONSUMED_KEY_PREFIX: optional Redis key prefix
 *    (default: "lumen:sep10:consumed:").
 *
 * Failure semantics: if the Redis store is selected but cannot be constructed
 * (missing URL or client), this throws so the server fails closed at startup.
 * Runtime Redis errors during verification cause verification to reject.
 */
export function createConsumedChallengeStoreFromEnv(): ConsumedChallengeStore {
  const mode = (process.env.LUMEN_SEP10_CONSUMED_STORE ?? 'memory').toLowerCase();
  if (mode === 'memory') {
    return new InMemoryConsumedChallengeStore();
  }
  if (mode === 'redis') {
    const url = process.env.LUMEN_REDIS_URL;
    if (!url) {
      throw new Error(
        'LUMEN_REDIS_URL is required when LUMEN_SEP10_CONSUMED_STORE=redis',
      );
    }
    // Lazily require ioredis so single-instance deployments do not need it.
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const Redis = require('ioredis');
    const client = new Redis(url);
    const prefix =
      process.env.LUMEN_SEP10_CONSUMED_KEY_PREFIX ?? 'lumen:sep10:consumed:';
    return new RedisConsumedChallengeStore(client, prefix);
  }
  throw new Error(
    `Unsupported LUMEN_SEP10_CONSUMED_STORE value: ${mode} (expected "memory" or "redis")`,
  );
}
=======

// ---------------------------------------------------------------------------
// Challenge building
// ---------------------------------------------------------------------------

export interface ChallengeResult {
  transaction: string;
  network_passphrase: string;
}

/**
 * Builds a SEP-10 challenge transaction for the given account.
 *
 * The transaction:
 *  - is sourced from the server account,
 *  - contains a single ManageData operation with a random nonce,
 *  - has timebounds valid for CHALLENGE_TTL_SECONDS,
 *  - is signed by the server keypair.
 */
export function buildChallenge(account: string): ChallengeResult {
  if (!account || typeof account !== 'string') {
    throw new Error('account is required');
  }

  // Validate the account is a valid Stellar public key.
  Keypair.fromPublicKey(account);

  const serverKeypair = getServerKeypair();
  const networkPassphrase = getNetworkPassphrase();
  const now = Math.floor(Date.now() / 1000);

  const nonce = crypto.randomBytes(NONCE_BYTES).toString('base64');

  const sourceAccount = new Account(serverKeypair.publicKey(), '-1');

  const transaction = new TransactionBuilder(sourceAccount, {
    fee: BASE_FEE,
    networkPassphrase,
    timebounds: {
      minTime: now,
      maxTime: now + CHALLENGE_TTL_SECONDS,
    },
  })
    .addOperation(
      Operation.manageData({
        name: 'lumen auth',
        value: nonce,
        source: account,
      }),
    )
    .addMemo(Memo.text('lumen-sep10'))
    .build();

  transaction.sign(serverKeypair);

  return {
    transaction: transaction.toEnvelope().toXDR('base64'),
    network_passphrase: networkPassphrase,
  };
}

// ---------------------------------------------------------------------------
// Challenge verification
// ---------------------------------------------------------------------------

export interface VerifyResult {
  account: string;
  nonce: string;
}

/**
 * Verifies a client-signed challenge transaction.
 *
 * Checks:
 *  - the envelope parses,
 *  - the transaction is signed by the server,
 *  - the transaction is signed by the client account,
 *  - the timebounds are currently valid,
 *  - the nonce has not been replayed.
 *
 * On success, the nonce is recorded to prevent replay and the client account
 * is returned.
 */
export async function verifyChallenge(signedXdr: string): Promise<VerifyResult> {
  if (!signedXdr || typeof signedXdr !== 'string') {
    throw new Error('transaction is required');
  }

  const serverKeypair = getServerKeypair();
  const networkPassphrase = getNetworkPassphrase();

  let transaction: Transaction;
  try {
    transaction = new Transaction(signedXdr, networkPassphrase);
  } catch (err) {
    throw new Error('invalid transaction envelope');
  }

  // The transaction must be sourced from the server account.
  if (transaction.source !== serverKeypair.publicKey()) {
    throw new Error('transaction source must be the server account');
  }

  // Validate timebounds.
  const now = Math.floor(Date.now() / 1000);
  const timebounds = transaction.timeBounds;
  if (!timebounds) {
    throw new Error('transaction is missing timebounds');
  }
  const minTime = Number(timebounds.minTime);
  const maxTime = Number(timebounds.maxTime);
  if (now < minTime) {
    throw new Error('transaction is not yet valid');
  }
  if (now > maxTime) {
    throw new Error('transaction has expired');
  }

  // Validate the operation structure: exactly one ManageData operation.
  const operations = transaction.operations;
  if (operations.length !== 1) {
    throw new Error('transaction must contain exactly one operation');
  }
  const op = operations[0];
  if (op.type !== 'manageData') {
    throw new Error('transaction must contain a manageData operation');
  }
  if (op.name !== 'lumen auth') {
    throw new Error('invalid manageData operation name');
  }
  if (!op.value) {
    throw new Error('manageData operation is missing a nonce');
  }
  const clientAccount = op.source;
  if (!clientAccount) {
    throw new Error('manageData operation is missing a source account');
  }

  // Validate signatures.
  const serverSigned = transaction.signatures.some((sig) => {
    try {
      return serverKeypair.verify(
        transaction.hash(),
        sig.signature(),
      );
    } catch {
      return false;
    }
  });
  if (!serverSigned) {
    throw new Error('transaction is not signed by the server');
  }

  const clientKeypair = Keypair.fromPublicKey(clientAccount);
  const clientSigned = transaction.signatures.some((sig) => {
    try {
      return clientKeypair.verify(
        transaction.hash(),
        sig.signature(),
      );
    } catch {
      return false;
    }
  });
  if (!clientSigned) {
    throw new Error('transaction is not signed by the client account');
  }

  // Replay protection: atomically consume the challenge envelope hash. The
  // entry TTL is the remaining challenge validity plus a clock-skew margin.
  // If the store errors (e.g. Redis unavailable), fail closed and reject.
  const nonce = Buffer.from(op.value).toString('base64');
  const challengeHash = hashChallengeEnvelope(signedXdr);
  const remainingSeconds = Math.max(1, maxTime - now);
  const consumeTtlSeconds =
    remainingSeconds + CONSUMED_CHALLENGE_SKEW_MARGIN_SECONDS;
  let consumed: boolean;
  try {
    consumed = await consumedChallengeStore.consume(
      challengeHash,
      consumeTtlSeconds,
    );
  } catch {
    throw new Error('challenge replay store unavailable');
  }
  if (!consumed) {
    throw new Error('challenge has already been used');
  }

  return { account: clientAccount, nonce };
}

// ---------------------------------------------------------------------------
// Token issuance
// ---------------------------------------------------------------------------

export interface TokenResult {
  token: string;
  expires_in: number;
}

/**
 * Issues a 24-hour HS256 JWT for the given account.
 */
export function issueToken(account: string): TokenResult {
  if (!account || typeof account !== 'string') {
    throw new Error('account is required');
  }

  const token = signJwt(
    {
      sub: account,
      iss: 'lumen',
    },
    getJwtKeySet(),
    JWT_TTL_SECONDS,
  );

  return { token, expires_in: JWT_TTL_SECONDS };
}

// ---------------------------------------------------------------------------
// WebAuthn registration
// ---------------------------------------------------------------------------

/**
 * Configuration for WebAuthn registration verification. Callers can override
 * any of these values; unspecified values fall back to environment variables.
 */
export type WebAuthnRegistrationConfig = WebAuthnRegistrationOptions;

/**
 * Resolves WebAuthn registration options from environment variables, with
 * any explicitly provided overrides taking precedence.
 *
 * Environment variables:
 *  - LUMEN_WEBAUTHN_REQUIRE_UV   ("true"/"false", default: true)
 *  - LUMEN_WEBAUTHN_ORIGIN       (expected origin, e.g. https://app.example.com)
 *  - LUMEN_WEBAUTHN_RP_ID        (expected relying party ID, e.g. example.com)
 */
export function getWebAuthnRegistrationConfig(
  overrides: Partial<WebAuthnRegistrationConfig> = {},
): WebAuthnRegistrationConfig {
  const envRequireUv = process.env.LUMEN_WEBAUTHN_REQUIRE_UV;
  const requireUserVerification =
    overrides.requireUserVerification ??
    (envRequireUv === undefined ? true : envRequireUv.toLowerCase() === 'true');

  const expectedOrigin =
    overrides.expectedOrigin ?? process.env.LUMEN_WEBAUTHN_ORIGIN;
  if (!expectedOrigin) {
    throw new Error(
      'expectedOrigin is required (set LUMEN_WEBAUTHN_ORIGIN or pass expectedOrigin)',
    );
  }

  const expectedRpId =
    overrides.expectedRpId ?? process.env.LUMEN_WEBAUTHN_RP_ID;
  if (!expectedRpId) {
    throw new Error(
      'expectedRpId is required (set LUMEN_WEBAUTHN_RP_ID or pass expectedRpId)',
    );
  }

  return {
    ...overrides,
    requireUserVerification,
    expectedOrigin,
    expectedRpId,
  };
}

/**
 * Verifies a WebAuthn registration response using the core helper, applying
 * environment-derived defaults for origin, RP ID and user verification.
 *
 * Throws if attestation, origin, RP ID hash or user verification checks fail.
 */
export async function verifyWebAuthnRegistration(
  response: unknown,
  overrides: Partial<WebAuthnRegistrationConfig> = {},
): Promise<{ credentialId: string; publicKey: string }> {
  if (!response || typeof response !== 'object') {
    throw new Error('registration response is required');
  }

  const config = getWebAuthnRegistrationConfig(overrides);
  return verifyRegistrationResponse(response, config);
}

// ---------------------------------------------------------------------------
// Express router
// ---------------------------------------------------------------------------

export const authRouter: Router = express.Router();

authRouter.get('/auth/challenge', (req: Request, res: Response) => {
  const account = req.query.account;
  if (!account || typeof account !== 'string') {
    res.status(400).json({ error: 'account query parameter is required' });
    return;
  }

  try {
    const challenge = buildChallenge(account);
    res.status(200).json({
      transaction: challenge.transaction,
      network_passphrase: challenge.network_passphrase,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'failed to build challenge';
    res.status(400).json({ error: message });
  }
});

authRouter.post('/auth/webauthn/register', async (req: Request, res: Response) => {
  const response = req.body?.response ?? req.body;
  if (!response || typeof response !== 'object') {
    res.status(400).json({ error: 'registration response is required' });
    return;
  }

  try {
    const result = await verifyWebAuthnRegistration(response);
    res.status(200).json({
      verified: true,
      credential_id: result.credentialId,
    });
  } catch (err) {
    const message =
      err instanceof Error ? err.message : 'registration verification failed';
    res.status(400).json({ error: message });
  }
});

authRouter.post('/auth/token', async (req: Request, res: Response) => {
  const transaction = req.body?.transaction;
  if (!transaction || typeof transaction !== 'string') {
    res.status(400).json({ error: 'transaction is required' });
    return;
  }

  try {
    const { account } = await verifyChallenge(transaction);
    const { token, expires_in } = issueToken(account);
    res.status(200).json({ token, expires_in });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'authentication failed';
    res.status(401).json({ error: message });
  }
});

export default authRouter;