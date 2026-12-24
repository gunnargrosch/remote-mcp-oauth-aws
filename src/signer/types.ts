import type { JWK, JWTPayload } from 'jose';

/** Signs access tokens (RS256) and gives out the public key for verification and the JWKS document. */
export interface Signer {
  sign(payload: JWTPayload): Promise<string>;
  publicJwk(): Promise<JWK & { kid: string }>;
}
