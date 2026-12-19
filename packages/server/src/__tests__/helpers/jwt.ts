import { signRoleToken, type Role } from "../../middleware/rbac.js";

export interface TestTokenPayload {
  /** Actor identifier recorded in the token's `sub` claim. */
  sub: string;
  /** Roles granted to the actor. The first entry becomes the token's role. */
  roles: Role[];
}

export interface SignTestTokenOptions {
  /**
   * Signing algorithm to use when minting the token.
   *
   * Defaults to `"HS256"`, the algorithm the server accepts. Pass a different
   * algorithm (for example `"HS384"`, `"HS512"`, or `"none"`) to mint tokens
   * that must be rejected during verification.
   */
  algorithm?: string;
  /**
   * Secret used to sign the token. Defaults to `process.env.JWT_SECRET`, or
   * `"lumen-test-secret"` when the environment variable is not set.
   */
  secret?: string;
}

/**
 * Mint a bearer token for the given actor and roles.
 *
 * The server verifies these tokens with the `JWT_SECRET` environment variable;
 * when it is not set, signature verification is skipped and any well-formed
 * token is accepted.
 *
 * By default the token is signed with `HS256`. Use `options.algorithm` to mint
 * tokens with a mismatched or unsupported algorithm (including `"none"`) so
 * tests can assert that verification rejects them.
 */
export function signTestToken(
  payload: TestTokenPayload,
  options: SignTestTokenOptions = {},
): string {
  const role = payload.roles[0] ?? "auditor";
  const secret = options.secret ?? process.env.JWT_SECRET ?? "lumen-test-secret";
  const algorithm = options.algorithm ?? "HS256";

  if (algorithm.toLowerCase() === "none") {
    return signRoleToken(
      { sub: payload.sub, role },
      secret,
      { algorithm: "none" },
    );
  }

  return signRoleToken(
    { sub: payload.sub, role },
    secret,
    { algorithm },
  );
}