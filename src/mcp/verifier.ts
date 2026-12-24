import { OAuthError, OAuthErrorCode, type AuthInfo } from '@modelcontextprotocol/server';
import { importJWK, jwtVerify, type CryptoKey } from 'jose';
import type { Config } from '../config.js';
import type { Signer } from '../signer/types.js';
import type { Store } from '../store/types.js';

export interface McpUser {
  userId: string;
  grantId: string;
}

/**
 * The resource server's token check, in the shape the SDK's `requireBearerAuth` takes. The signature, issuer, audience (this MCP
 * server, RFC 8707) and expiry are checked locally; then one read confirms the grant hasn't been revoked, so revoking a grant
 * takes effect at once instead of when its access tokens expire.
 */
export function tokenVerifier(config: Config, signer: Signer, store: Store, now: () => number) {
  let key: Promise<CryptoKey | Uint8Array> | undefined;
  const publicKey = () => {
    key ??= signer.publicJwk().then((jwk) => importJWK(jwk, 'RS256'));
    key.catch(() => { key = undefined; }); // a failed lookup is tried again on the next request, not kept for the container's life
    return key;
  };

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      let payload;
      try {
        ({ payload } = await jwtVerify(token, await publicKey(), {
          issuer: config.issuer, audience: config.resource, algorithms: ['RS256'], typ: 'at+jwt', requiredClaims: ['sub', 'exp', 'gid', 'client_id'],
          currentDate: new Date(now() * 1000),
        }));
      } catch {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid or expired access token');
      }
      const grant = await store.getGrant(String(payload['gid']));
      if (!grant || grant.revokedAt !== undefined || grant.userId !== payload.sub || grant.clientId !== payload['client_id']) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, 'The grant behind this token was revoked');
      }
      const user: McpUser = { userId: payload.sub!, grantId: grant.grantId };
      return {
        token,
        clientId: String(payload['client_id']),
        scopes: String(payload['scope'] ?? '').split(' ').filter(Boolean),
        expiresAt: payload.exp!,
        resource: new URL(config.resource),
        extra: { user },
      };
    },
  };
}
