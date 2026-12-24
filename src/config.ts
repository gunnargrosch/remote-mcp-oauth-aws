/** The scopes the sample tools use. Replace with your own; each tool says which one it needs (src/mcp/tools.ts). */
export const SCOPES = {
  'notes:read': 'Read your notes',
  'notes:write': 'Add notes',
} as const;
export type Scope = keyof typeof SCOPES;

export interface Config {
  /** The authorization server's issuer and the base of every URL: `https://<api-id>.execute-api.<region>.amazonaws.com`, no slash. */
  issuer: string;
  /** The MCP server's canonical URI (RFC 8707): what clients send as `resource` and what access tokens carry as `aud`. */
  resource: string;
  /**
   * How long one sign-in lasts at most, in seconds. Refreshing doesn't extend it: when it runs out, the user signs in again. This is
   * the longest a user who was removed from the identity provider can keep access, unless the sign-in can check (`SignIn.isActive`).
   */
  grantSeconds: number;
}

/** The default for `Config.grantSeconds`: 90 days. Change it with `-c grantDays=30` when you deploy. */
export const DEFAULT_GRANT_DAYS = 90;

export const LIMITS = {
  accessTokenSeconds: 15 * 60,
  refreshTokenSeconds: 30 * 24 * 3600,
  codeSeconds: 5 * 60,
  authRequestSeconds: 10 * 60,
  /** A registered client nobody approves within a day is deleted: some clients register again on every connection. */
  unusedClientSeconds: 24 * 3600,
  /** A refresh token presented again within this many seconds is treated as a client retry, not as theft. */
  refreshReuseGraceSeconds: 10,
  registrationsPerIpPerHour: 20,
  registrationsPerHour: 500,
  /** A metadata document that couldn't be fetched isn't tried again for this long, per URL and Lambda execution environment. */
  failedDocumentSeconds: 60,
} as const;

export function configFrom(issuer: string, grantDays: number = DEFAULT_GRANT_DAYS): Config {
  if (!Number.isFinite(grantDays) || grantDays <= 0) throw new Error(`grantDays must be a positive number, not ${grantDays}`);
  const base = issuer.replace(/\/+$/, '');
  return { issuer: base, resource: `${base}/mcp`, grantSeconds: Math.round(grantDays * 24 * 3600) };
}
