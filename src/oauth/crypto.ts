import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

/** 32 random bytes, base64url. For codes, refresh tokens, request ids and CSRF tokens. */
export const randomToken = (bytes = 32) => randomBytes(bytes).toString('base64url');

/** Codes and refresh tokens are stored only as this hash, so a copy of the table can't be used to mint tokens. */
export const sha256 = (value: string) => createHash('sha256').update(value).digest('base64url');

export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** S256 only: OAuth 2.1 drops `plain`. */
export function pkceMatches(verifier: string, challenge: string): boolean {
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return false;
  return safeEqual(sha256(verifier), challenge);
}

export function pkcePair() {
  const verifier = randomToken(48);
  return { verifier, challenge: sha256(verifier) };
}
