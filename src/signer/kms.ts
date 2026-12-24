import { createHash, createPublicKey } from 'node:crypto';
import { GetPublicKeyCommand, KMSClient, SignCommand } from '@aws-sdk/client-kms';
import type { JWK, JWTPayload } from 'jose';
import type { Signer } from './types.js';

const b64url = (data: Uint8Array | string) => Buffer.from(data).toString('base64url');

/**
 * Signs with an asymmetric AWS KMS key (RSA_2048, RSASSA_PKCS1_V1_5_SHA_256, which is JWT's RS256). The private key never leaves
 * KMS, so there is no key material to store, rotate by hand or leak in a log. Verification doesn't call KMS: the public key is
 * fetched once per Lambda container and checked locally.
 */
export class KmsSigner implements Signer {
  private jwk?: Promise<JWK & { kid: string }>;

  constructor(private readonly keyId: string, private readonly kms = new KMSClient({})) {}

  async sign(payload: JWTPayload) {
    const { kid } = await this.publicJwk();
    const input = `${b64url(JSON.stringify({ alg: 'RS256', kid, typ: 'at+jwt' }))}.${b64url(JSON.stringify(payload))}`;
    const { Signature } = await this.kms.send(new SignCommand({
      KeyId: this.keyId, Message: Buffer.from(input), MessageType: 'RAW', SigningAlgorithm: 'RSASSA_PKCS1_V1_5_SHA_256',
    }));
    return `${input}.${b64url(Signature!)}`;
  }

  publicJwk() {
    this.jwk ??= (async () => {
      const { PublicKey } = await this.kms.send(new GetPublicKeyCommand({ KeyId: this.keyId }));
      const jwk = createPublicKey({ key: Buffer.from(PublicKey!), format: 'der', type: 'spki' }).export({ format: 'jwk' }) as JWK;
      // The key id is a hash of the public key, so a new KMS key gets a new kid without anyone choosing one.
      const kid = createHash('sha256').update(Buffer.from(PublicKey!)).digest('base64url').slice(0, 16);
      return { ...jwk, kid, alg: 'RS256', use: 'sig' };
    })();
    this.jwk.catch(() => { this.jwk = undefined; }); // don't keep a failed lookup for the container's lifetime
    return this.jwk;
  }
}
