import { describe, expect, it } from 'vitest';
import { pkcePair } from '../src/oauth/crypto.js';
import { redirectMatches, redirectUriProblem } from '../src/oauth/redirect.js';
import { isPublicAddress, safeGet } from '../src/oauth/safeFetch.js';
import { approve, ISSUER, testApp } from './helpers.js';

const register = (t: ReturnType<typeof testApp>, body: unknown, ip = '203.0.113.9') =>
  t.fetch(`${ISSUER}/register`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-client-ip': ip }, body: JSON.stringify(body) });

const authorizeUrl = (clientId: string, redirectUri: string, extra: Record<string, string> = {}) => {
  const url = new URL(`${ISSUER}/authorize`);
  url.search = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: redirectUri, code_challenge: pkcePair().challenge, code_challenge_method: 'S256', state: 's1', ...extra,
  }).toString();
  return url;
};

describe('discovery', () => {
  it('should point clients from the MCP server to the authorization server, with PKCE, CIMD and iss advertised', async () => {
    const t = testApp();
    const prm = await (await t.fetch(`${ISSUER}/.well-known/oauth-protected-resource/mcp`)).json();
    const as = await (await t.fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json();
    expect(prm).toMatchObject({ resource: `${ISSUER}/mcp`, authorization_servers: [ISSUER], scopes_supported: ['notes:read', 'notes:write'] });
    expect(as).toMatchObject({
      issuer: ISSUER, code_challenge_methods_supported: ['S256'], client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true, token_endpoint_auth_methods_supported: ['none'],
    });
    const jwks = (await (await t.fetch(`${ISSUER}/jwks.json`)).json()) as { keys: { kty: string; kid: string; d?: string }[] };
    expect(jwks.keys[0]).toMatchObject({ kty: 'RSA', kid: 'local' });
    expect(jwks.keys[0]!.d).toBeUndefined(); // never the private part
  });
});

describe('Dynamic Client Registration', () => {
  it('should register a public client and accept https, loopback http and app schemes as redirects', async () => {
    const t = testApp();
    const res = await register(t, { client_name: 'Cursor', redirect_uris: ['cursor://anysphere.cursor-mcp/oauth/callback', 'http://127.0.0.1:8080/cb', 'https://app.example.com/cb'] });
    expect(res.status).toBe(201);
    expect(await res.json()).toMatchObject({ client_name: 'Cursor', token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'] });
  });

  it('should refuse redirects to plain http hosts, javascript: and fragments', async () => {
    const t = testApp();
    for (const uri of ['http://evil.example.com/cb', 'javascript:alert(1)', 'https://app.example.com/cb#x']) {
      const res = await register(t, { client_name: 'X', redirect_uris: [uri] });
      expect(res.status, uri).toBe(400);
      expect(await res.json()).toMatchObject({ error: 'invalid_redirect_uri' });
    }
  });

  it('should limit registrations from one address to 20 an hour', async () => {
    const t = testApp();
    const statuses: number[] = [];
    for (let i = 0; i < 21; i++) statuses.push((await register(t, { client_name: `c${i}`, redirect_uris: ['http://127.0.0.1/cb'] })).status);
    expect(statuses.slice(0, 20).every((s) => s === 201)).toBe(true);
    expect(statuses[20]).toBe(429);
    expect((await register(t, { client_name: 'other', redirect_uris: ['http://127.0.0.1/cb'] }, '198.51.100.7')).status).toBe(201);
    t.clock.now += 3600;
    expect((await register(t, { client_name: 'later', redirect_uris: ['http://127.0.0.1/cb'] })).status).toBe(201);
  });

  it('should forget a client nobody approved within a day, and keep one that was approved', async () => {
    const t = testApp();
    const unused = (await (await register(t, { client_name: 'Unused', redirect_uris: ['http://127.0.0.1/cb'] })).json()) as { client_id: string };
    const used = (await (await register(t, { client_name: 'Used', redirect_uris: ['http://127.0.0.1/cb'] })).json()) as { client_id: string };
    await approve(t, authorizeUrl(used.client_id, 'http://127.0.0.1/cb'));
    t.clock.now += 24 * 3600 + 1;
    expect(await t.store.getClient(unused.client_id)).toBeNull();
    expect(await t.store.getClient(used.client_id)).not.toBeNull();
  });
});

describe('Client ID Metadata Documents', () => {
  const docUrl = 'https://client.example.com/oauth/metadata.json';
  const doc = { client_id: docUrl, client_name: 'Example Agent', redirect_uris: ['http://127.0.0.1/callback'], token_endpoint_auth_method: 'none' };

  it('should fetch the document, show its host on the consent page, and complete the flow', async () => {
    const t = testApp({ documents: { [docUrl]: doc } });
    const { params, page } = await approve(t, authorizeUrl(docUrl, 'http://127.0.0.1:49152/callback'));
    expect(params.get('code')).toBeTruthy();
    expect(params.get('iss')).toBe(ISSUER);
    expect(page).toContain('Example Agent');
    expect(page).toContain('Identified by <code>client.example.com</code>');
    expect(page).toContain('receives the sign-in on your own computer'); // loopback-only warning
  });

  it('should refuse a document whose client_id is not its own URL', async () => {
    const t = testApp({ documents: { [docUrl]: { ...doc, client_id: 'https://someone-else.example.com/metadata.json' } } });
    const res = await t.fetch(authorizeUrl(docUrl, 'http://127.0.0.1/callback'));
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('different client_id');
  });

  it('should cache the document instead of fetching it on every authorization', async () => {
    const t = testApp({ documents: { [docUrl]: doc } });
    await t.fetch(authorizeUrl(docUrl, 'http://127.0.0.1/callback'));
    await t.fetch(authorizeUrl(docUrl, 'http://127.0.0.1/callback'));
    expect(t.fetched).toEqual([docUrl]);
    t.clock.now += 601; // the fake answers with max-age=600
    await t.fetch(authorizeUrl(docUrl, 'http://127.0.0.1/callback'));
    expect(t.fetched).toHaveLength(2);
  });
});

describe('the SSRF guard for metadata documents', () => {
  it('should call private, loopback, link-local and metadata-service addresses non-public', () => {
    for (const ip of [
      '127.0.0.1', '10.1.2.3', '172.20.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '0.0.0.0',
      '2002:7f00:1::1', '2001:0:4136:e378::1', '192.88.99.1', // 6to4, Teredo and the 6to4 relay
    ]) {
      expect(isPublicAddress(ip), ip).toBe(false);
    }
    for (const ip of ['52.95.110.1', '1.1.1.1', '2a05:d018::1', '2001:4860:4860::8888']) expect(isPublicAddress(ip), ip).toBe(true);
  });

  it('should not connect to a name that resolves to loopback, or to a private address', async () => {
    const get = safeGet({ timeoutMs: 2000 });
    await expect(get(new URL('https://localhost/client.json'))).rejects.toThrow(/non-public/);
    await expect(get(new URL('https://169.254.169.254/latest/meta-data'))).rejects.toThrow(/Non-public/);
    await expect(get(new URL('http://example.com/client.json'))).rejects.toThrow(/Only https/);
  });
});

describe('redirect URIs', () => {
  it('should match exactly, except for the port of a loopback redirect (RFC 8252)', () => {
    expect(redirectMatches(['http://127.0.0.1/cb'], 'http://127.0.0.1:53111/cb')).toBe(true);
    expect(redirectMatches(['http://127.0.0.1/cb'], 'http://127.0.0.1:53111/other')).toBe(false);
    expect(redirectMatches(['https://app.example.com/cb'], 'https://app.example.com:8443/cb')).toBe(false);
    expect(redirectMatches(['https://app.example.com/cb'], 'https://app.example.com/cb?x=1')).toBe(false);
    expect(redirectUriProblem('http://192.168.1.10/cb')).toMatch(/not loopback/);
  });
});

describe('/authorize and consent', () => {
  it('should not redirect anywhere when the redirect URI is not registered', async () => {
    const t = testApp();
    const { client_id } = (await (await register(t, { client_name: 'App', redirect_uris: ['http://127.0.0.1/cb'] })).json()) as { client_id: string };
    const res = await t.fetch(authorizeUrl(client_id, 'https://evil.example.com/steal'));
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  it('should show request errors on its own page, not redirect before sign-in, even to a registered redirect URI', async () => {
    // Arrange: anyone can register a client, so a registered redirect URI can be someone's phishing page (RFC 9700 section 4.11.2)
    const t = testApp();
    const { client_id } = (await (await register(t, { client_name: 'App', redirect_uris: ['https://phish.example/cb'] })).json()) as { client_id: string };
    const cases: [Record<string, string>, string][] = [
      [{ response_type: 'token' }, 'unsupported_response_type'],
      [{ code_challenge_method: 'plain' }, 'invalid_request'],
      [{ code_challenge: 'too-short' }, 'invalid_request'],
      [{ resource: 'https://other.example.com/mcp' }, 'invalid_target'],
    ];
    for (const [extra, error] of cases) {
      // Act
      const res = await t.fetch(authorizeUrl(client_id, 'https://phish.example/cb', extra));
      // Assert: an error page here, no Location header, and the refusal logged with its error code
      expect(res.status, JSON.stringify(extra)).toBe(400);
      expect(res.headers.get('location'), JSON.stringify(extra)).toBeNull();
      expect(await res.text()).toContain('The app sent a sign-in request this server');
      expect(t.logs.at(-1)).toMatchObject({ event: 'authorize_refused', data: { clientId: client_id, error } });
    }
  });

  it('should leave out scopes it does not have, and grant the tool scopes when none are left', async () => {
    const t = testApp();
    const { client_id } = (await (await register(t, { client_name: 'App', redirect_uris: ['http://localhost/oauth/callback'] })).json()) as { client_id: string };
    const mixed = await approve(t, authorizeUrl(client_id, 'http://localhost:51234/oauth/callback', { scope: 'openid notes:read profile' }));
    expect(mixed.page).toContain('notes:read');
    expect(mixed.page).not.toContain('notes:write');
    const none = await approve(t, authorizeUrl(client_id, 'http://localhost:51234/oauth/callback', { scope: 'openid email profile offline_access' }));
    expect(none.page).toContain('notes:write');
  });

  it('should answer Cancel with access_denied', async () => {
    const t = testApp();
    const { client_id } = (await (await register(t, { client_name: 'App', redirect_uris: ['http://127.0.0.1/cb'] })).json()) as { client_id: string };
    const { params } = await approve(t, authorizeUrl(client_id, 'http://127.0.0.1/cb'), 'deny');
    expect(params.get('error')).toBe('access_denied');
    expect(params.get('code')).toBeNull();
  });

  it('should refuse a consent form without the cookie from the same browser', async () => {
    const t = testApp();
    const { client_id } = (await (await register(t, { client_name: 'App', redirect_uris: ['http://127.0.0.1/cb'] })).json()) as { client_id: string };
    const toSignIn = await t.fetch(authorizeUrl(client_id, 'http://127.0.0.1/cb'));
    const page = await (await t.fetch(toSignIn.headers.get('location')!)).text();
    const field = (name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(page)?.[1] ?? '';
    const res = await t.fetch(`${ISSUER}/consent`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ request: field('request'), csrf: field('csrf'), decision: 'approve' }),
    });
    expect(res.status).toBe(400);
  });

  it('should escape the client name and forbid framing the consent page', async () => {
    const t = testApp();
    const { client_id } = (await (await register(t, { client_name: '<script>alert(1)</script>', redirect_uris: ['http://127.0.0.1/cb'] })).json()) as { client_id: string };
    const toSignIn = await t.fetch(authorizeUrl(client_id, 'http://127.0.0.1/cb'));
    const consent = await t.fetch(toSignIn.headers.get('location')!);
    const page = await consent.text();
    expect(page).not.toContain('<script>');
    expect(page).toContain('&lt;script&gt;');
    expect(consent.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(consent.headers.getSetCookie()[0]).toMatch(/HttpOnly; Secure; SameSite=Lax/);
  });
});
