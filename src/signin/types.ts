/**
 * Who the user is. This is the one part of the template you're meant to replace: Cognito is the default, and an existing app session,
 * Auth0, Entra ID or anything else fits the same three methods. The authorization server around it (clients, consent, codes,
 * tokens, refresh, revocation) stays the same, because none of that is about who the user is.
 */
export interface SignIn {
  /**
   * Sends the browser to sign in. `requestId` must come back on the callback (`requestIdFrom` reads it). `keep` is stored with the
   * authorization request and handed to `finish`, for state such as a PKCE verifier.
   */
  start(input: { requestId: string; callbackUrl: string }): Promise<{ redirectTo: string; keep?: Record<string, string> }>;
  /** Reads the authorization request id from the callback, or null. */
  requestIdFrom(query: URLSearchParams): string | null;
  /** Finishes sign-in on `GET /callback` and returns the user. Throws if sign-in failed. */
  finish(input: { query: URLSearchParams; callbackUrl: string; kept: Record<string, string> }): Promise<SignedInUser>;
  /**
   * Optional: whether the user may still use the server. Called on every refresh (at most every 15 minutes per client), so a user you
   * disable or delete loses access when their current access token expires. Without it, they keep access until the grant runs out
   * (`Config.grantSeconds`), or until you revoke their grants.
   */
  isActive?(userId: string): Promise<boolean>;
}

export interface SignedInUser {
  /** Stable and unique: it becomes the token's `sub` and keys the user's data. */
  userId: string;
  /** Shown on the consent page. */
  name?: string;
}

/** The user cancelled or the identity provider refused. Answered with `access_denied` to the MCP client. */
export class SignInDenied extends Error {}
