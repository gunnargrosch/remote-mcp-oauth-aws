import type { OAuthClientInformationMixed, OAuthClientMetadata, OAuthClientProvider, OAuthDiscoveryState, OAuthTokens } from '@modelcontextprotocol/client';
import { expect } from 'vitest';
import { createApp } from '../src/app.js';
import { configFrom } from '../src/config.js';
import { pkcePair } from '../src/oauth/crypto.js';
import type { DocumentFetcher } from '../src/oauth/safeFetch.js';
import { fakeSignIn } from '../src/signin/fake.js';
import { LocalSigner } from '../src/signer/local.js';
import type { Signer } from '../src/signer/types.js';
import { MemoryStore } from '../src/store/memory.js';

export const ISSUER = 'https://mcp.example.com';

/** The app with in-memory storage, a local signing key, the fake sign-in and a clock the test controls. */
export function testApp(options: { documents?: Record<string, unknown>; grantDays?: number; signer?: Signer } = {}) {
  const clock = { now: 1_800_000_000 };
  const signedIn = { user: { userId: 'ada', name: 'ada@example.com' } as { userId: string; name?: string } };
  /** Users the identity provider no longer lets in (disabled or deleted). */
  const inactive = new Set<string>();
  const signIn = { ...fakeSignIn(), finish: async () => signedIn.user, isActive: async (userId: string) => !inactive.has(userId) };
  const now = () => clock.now;
  const store = new MemoryStore(now);
  const config = configFrom(ISSUER, options.grantDays);
  const fetched: string[] = [];
  const fetchDocument: DocumentFetcher = async (url) => {
    fetched.push(url.href);
    const doc = options.documents?.[url.href];
    if (!doc) throw new Error('HTTP 404');
    return { body: JSON.stringify(doc), cacheControl: 'max-age=600' };
  };
  const logs: { event: string; data?: Record<string, unknown> }[] = [];
  const signer = options.signer ?? new LocalSigner();
  const app = createApp({
    config, store, signer, signIn, fetchDocument, now,
    log: (event, data) => logs.push(data ? { event, data } : { event }),
  });
  const fetch = (url: string | URL, init?: RequestInit) => app.fetch(new Request(url, init));
  /** Who the next sign-in returns. */
  const signInAs = (userId: string) => { signedIn.user = { userId }; };
  return { app, store, config, clock, fetch, fetched, logs, signInAs, signer, inactive };
}
export type TestApp = ReturnType<typeof testApp>;

/**
 * What a person does in the browser: follow /authorize to the sign-in, land on the consent page, press Allow (or Cancel).
 * Returns the query the client's redirect URI receives.
 */
export async function approve(t: TestApp, authorizationUrl: string | URL, decision: 'approve' | 'deny' = 'approve') {
  const toSignIn = await t.fetch(authorizationUrl);
  expect(toSignIn.status, await toSignIn.clone().text()).toBe(302);
  const consent = await t.fetch(toSignIn.headers.get('location')!);
  expect(consent.status).toBe(200);
  const page = await consent.text();
  const field = (name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(page)?.[1] ?? '';
  const cookie = consent.headers.getSetCookie()[0]!.split(';')[0]!;
  const answer = await t.fetch(`${ISSUER}/consent`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
    body: new URLSearchParams({ request: field('request'), csrf: field('csrf'), decision }),
  });
  expect(answer.status).toBe(303);
  return { params: new URL(answer.headers.get('location')!).searchParams, page, location: answer.headers.get('location')! };
}

/** A client that registers through DCR and keeps everything in memory, as `OAuthClientProvider` asks. */
export class TestClientProvider implements OAuthClientProvider {
  info?: OAuthClientInformationMixed;
  saved?: OAuthTokens;
  verifier = '';
  authorizationUrl?: URL;
  constructor(private readonly scope?: string) {}
  get redirectUrl() {
    return 'http://127.0.0.1:33418/callback';
  }
  get clientMetadata(): OAuthClientMetadata {
    return {
      client_name: 'Test Client', redirect_uris: [this.redirectUrl], grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'], token_endpoint_auth_method: 'none', ...(this.scope ? { scope: this.scope } : {}),
    };
  }
  clientInformation() { return this.info; }
  saveClientInformation(info: OAuthClientInformationMixed) { this.info = info; }
  tokens() { return this.saved; }
  saveTokens(tokens: OAuthTokens) { this.saved = tokens; }
  redirectToAuthorization(url: URL) { this.authorizationUrl = url; }
  saveCodeVerifier(v: string) { this.verifier = v; }
  codeVerifier() { return this.verifier; }
  discovery?: OAuthDiscoveryState;
  saveDiscoveryState(state: OAuthDiscoveryState) { this.discovery = state; }
  discoveryState() { return this.discovery; }
}

/** Registers a client and runs the authorization code flow by hand, for tests that look at the raw OAuth responses. */
export async function signedInClient(t: TestApp, scope = 'notes:read notes:write') {
  const reg = await t.fetch(`${ISSUER}/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Raw Client', redirect_uris: ['http://127.0.0.1:5000/cb'] }),
  });
  const { client_id: clientId } = (await reg.json()) as { client_id: string };
  const { verifier, challenge } = pkcePair();
  const url = new URL(`${ISSUER}/authorize`);
  url.search = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:5000/cb', code_challenge: challenge,
    code_challenge_method: 'S256', state: 'xyz', scope, resource: `${ISSUER}/mcp`,
  }).toString();
  const { params } = await approve(t, url);
  const code = params.get('code')!;
  return { clientId, verifier, code, ...(await redeem(t, clientId, code, verifier)) };
}

/** Exchanges a code for tokens; returns the tokens and a `token` helper for further requests from the same client. */
async function redeem(t: TestApp, clientId: string, code: string, verifier: string) {
  const token = (body: Record<string, string>) => t.fetch(`${ISSUER}/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: clientId, ...body }),
  });
  const res = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: verifier, resource: `${ISSUER}/mcp` });
  const tokens = (await res.json()) as { access_token: string; refresh_token: string; scope: string; expires_in: number };
  return { tokens, token };
}

/** Starts a second authorization for an existing client and returns its code, not redeemed. */
export async function freshCode(t: TestApp, clientId: string) {
  const { verifier, challenge } = pkcePair();
  const url = new URL(`${ISSUER}/authorize`);
  url.search = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:5000/cb', code_challenge: challenge, code_challenge_method: 'S256',
  }).toString();
  const { params } = await approve(t, url);
  return { code: params.get('code')!, verifier };
}

/** A raw JSON-RPC call to /mcp, 2025-era (no envelope), as many clients still send. */
export function mcpCall(t: TestApp, accessToken: string | null, method: string, params: Record<string, unknown> = {}) {
  return t.fetch(`${ISSUER}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18',
      ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
}
