import { signRoleToken, type Role } from "../../middleware/rbac.js";

export interface TestTokenPayload {
  /** Actor identifier recorded in the token's `sub` claim. */
  sub: string;
  /** Roles granted to the actor. The first entry becomes the token's role. */
  roles: Role[];
}

export interface TestTokenOptions {
  /** Signing secret to use. Defaults to `JWT_SECRET` or the test fallback. */
  secret?: string;
  /** Optional `kid` header value used to select a signing key. */
  kid?: string;
  /** Token lifetime in seconds. Defaults to the signer's default lifetime. */
  expiresInSeconds?: number;
  /** Optional `iat` override (seconds since epoch) for clock-skew tests. */
  issuedAt?: number;
  /** Optional `exp` override (seconds since epoch) for lifetime tests. */
  expiresAt?: number;
  /** Optional `nbf` claim (seconds since epoch). */
  notBefore?: number;
  /** Optional `iss` claim. */
  issuer?: string;
  /** Optional `aud` claim. */
  audience?: string | string[];
  /** Additional custom claims merged into the token payload. */
  claims?: Record<string, unknown>;
}

/**
 * Mint a bearer token for the given actor and roles.
 *
 * The server verifies these tokens with the `JWT_SECRET` environment variable;
 * when it is not set, signature verification is skipped and any well-formed
 * token is accepted.
 */
export function signTestToken(
  payload: TestTokenPayload,
  options: TestTokenOptions = {},
): string {
  const role = payload.roles[0] ?? "auditor";
  const secret = options.secret ?? process.env.JWT_SECRET ?? "lumen-test-secret";

  const extraClaims: Record<string, unknown> = {
    ...(options.claims ?? {}),
  };

  if (options.issuedAt !== undefined) {
    extraClaims.iat = options.issuedAt;
  }
  if (options.expiresAt !== undefined) {
    extraClaims.exp = options.expiresAt;
  }
  if (options.notBefore !== undefined) {
    extraClaims.nbf = options.notBefore;
  }
  if (options.issuer !== undefined) {
    extraClaims.iss = options.issuer;
  }
  if (options.audience !== undefined) {
    extraClaims.aud = options.audience;
  }

  return signRoleToken(
    { sub: payload.sub, role, ...extraClaims },
    secret,
    {
      kid: options.kid,
      expiresInSeconds: options.expiresInSeconds,
    },
  );
}