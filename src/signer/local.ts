import { exportJWK, generateKeyPair, SignJWT, type JWTPayload } from 'jose';
import type { Signer } from './types.js';

/** An in-memory RSA key. For tests and local runs only: the key is gone when the process ends. */
export class LocalSigner implements Signer {
  private keys = generateKeyPair('RS256', { extractable: true });
  private readonly kid = 'local';

  async sign(payload: JWTPayload) {
    const { privateKey } = await this.keys;
    return new SignJWT(payload).setProtectedHeader({ alg: 'RS256', kid: this.kid, typ: 'at+jwt' }).sign(privateKey);
  }

  async publicJwk() {
    const { publicKey } = await this.keys;
    return { ...(await exportJWK(publicKey)), kid: this.kid, alg: 'RS256', use: 'sig' };
  }
}
