/**
 * Everything the authorization server and the sample tools keep. Two implementations: DynamoDB (deployed) and in-memory (tests).
 * Times are epoch seconds. Every getter treats a record past its `expiresAt` as gone, because DynamoDB TTL deletes expired items
 * eventually (usually within a few days), not at the second they expire.
 */

/** An OAuth client: registered through Dynamic Client Registration, or resolved from a Client ID Metadata Document. */
export interface ClientRecord {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  source: 'dcr' | 'cimd';
  createdAt: number;
}

/** An authorization request between `/authorize` and `/consent`, while the user signs in. */
export interface AuthRequest {
  id: string;
  clientId: string;
  clientName: string;
  source: ClientRecord['source'];
  redirectUri: string;
  scopes: string[];
  state: string | null;
  codeChallenge: string;
  resource: string;
  /** Whatever the sign-in step needs to keep between `start` and `finish` (for Cognito: its own PKCE verifier). */
  signIn: Record<string, string>;
  /** Set after sign-in. */
  userId?: string;
  userName?: string;
  /** Set after sign-in; the consent form and its cookie must both carry it. */
  csrf?: string;
  expiresAt: number;
}

export interface CodeRecord {
  codeHash: string;
  clientId: string;
  userId: string;
  grantId: string;
  redirectUri: string;
  codeChallenge: string;
  scopes: string[];
  resource: string;
  expiresAt: number;
  /** Set when the code is redeemed. A second redemption finds it and ends the grant (OAuth 2.1, section 4.1.3). */
  usedAt?: number;
}

/** One user's approval of one client. Every token carries its id, so revoking the grant ends all of them. */
export interface GrantRecord {
  grantId: string;
  userId: string;
  clientId: string;
  scopes: string[];
  createdAt: number;
  /** The grant's maximum lifetime (`Config.grantSeconds`). Refreshing doesn't extend it. */
  expiresAt: number;
  revokedAt?: number;
}

export interface RefreshTokenRecord {
  tokenHash: string;
  grantId: string;
  clientId: string;
  userId: string;
  scopes: string[];
  resource: string;
  expiresAt: number;
  rotatedAt?: number;
}

/** The result of using a single-use credential (a code or a refresh token). */
export type UseResult<T> =
  | { kind: 'used'; record: T }
  /** Presented again after it was already used: a client retrying, or a copied credential. */
  | { kind: 'reused'; record: T }
  | { kind: 'unknown' };

export interface Note {
  id: string;
  text: string;
  createdAt: number;
}

export interface Store {
  /** `expiresAt` set: the client is removed unless a grant keeps it (see `keepClient`). */
  putClient(client: ClientRecord, expiresAt?: number): Promise<void>;
  getClient(clientId: string): Promise<ClientRecord | null>;
  /** Removes the expiry from a registered client once a user approves it. */
  keepClient(clientId: string): Promise<void>;

  putAuthRequest(request: AuthRequest): Promise<void>;
  getAuthRequest(id: string): Promise<AuthRequest | null>;
  /** Returns the request and deletes it, so it can be used once. */
  takeAuthRequest(id: string): Promise<AuthRequest | null>;

  putCode(code: CodeRecord): Promise<void>;
  /** Reads a code without using it, so a token request can be checked before it uses the code up. */
  getCode(codeHash: string): Promise<CodeRecord | null>;
  /** Marks the code used, once. Of two token requests with the same code, exactly one gets `used`; the other gets `reused`. */
  useCode(codeHash: string): Promise<UseResult<CodeRecord>>;

  putGrant(grant: GrantRecord): Promise<void>;
  getGrant(grantId: string): Promise<GrantRecord | null>;
  revokeGrant(grantId: string): Promise<void>;

  putRefreshToken(token: RefreshTokenRecord): Promise<void>;
  /** Reads a refresh token without using it, so a refresh request can be checked before it spends the token. */
  getRefreshToken(tokenHash: string): Promise<RefreshTokenRecord | null>;
  /** Marks the token used, once. A second call for the same token answers `reused`. */
  rotateRefreshToken(tokenHash: string): Promise<UseResult<RefreshTokenRecord>>;

  /** Adds one to a counter for the current window and returns the new count. For rate limits. */
  hit(key: string, windowSeconds: number): Promise<number>;

  addNote(userId: string, text: string): Promise<Note>;
  listNotes(userId: string, limit: number): Promise<Note[]>;
}
