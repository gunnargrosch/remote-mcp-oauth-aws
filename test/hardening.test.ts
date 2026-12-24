import { describe, expect, it } from 'vitest';
import { cleanName } from '../src/oauth/clients.js';
import { pkcePair } from '../src/oauth/crypto.js';
import { redirectUriProblem } from '../src/oauth/redirect.js';
import { createApp } from '../src/app.js';
import { configFrom } from '../src/config.js';
import { rateLimitKey } from '../src/oauth/server.js';
import { SignInDenied, type SignIn } from '../src/signin/types.js';
import { LocalSigner } from '../src/signer/local.js';
import { MemoryStore } from '../src/store/memory.js';
import { approve, ISSUER, mcpCall, signedInClient, testApp } from './helpers.js';

const listNotes = ['tools/call', { name: 'list_notes', arguments: {} }] as const;
const DAY = 24 * 3600;

describe('grant lifetime', () => {
  it('should end a sign-in after the configured number of days, however often the client refreshes', async () => {
    // Arrange: grants last 2 days
    const t = testApp({ grantDays: 2 });
    let { tokens, token } = await signedInClient(t);
    // Act: refresh every 12 hours, as a busy client would
    for (let i = 0; i < 3; i++) {
      t.clock.now += DAY / 2;
      tokens = (await (await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token })).json()) as typeof tokens;
    }
    t.clock.now += DAY / 2 + 1;
    const late = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
    // Assert: refresh worked until the grant ran out, then nothing works
    expect(await late.json()).toMatchObject({ error: 'invalid_grant' });
    expect((await mcpCall(t, tokens.access_token, ...listNotes)).status).toBe(401);
  });

  it('should not issue an access token that outlives the grant', async () => {
    const t = testApp({ grantDays: 1 });
    const { tokens, token } = await signedInClient(t);
    t.clock.now += DAY - 60;
    const res = (await (await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token })).json()) as { expires_in: number };
    expect(res.expires_in).toBe(60);
  });

  it('should default to 90 days and refuse a lifetime that is not positive', async () => {
    expect(testApp().config.grantSeconds).toBe(90 * DAY);
    expect(() => testApp({ grantDays: 0 })).toThrow('grantDays');
  });
});

describe('users removed from the identity provider', () => {
  it('should get no new tokens, and lose the grant, on the next refresh', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    t.inactive.add('ada');
    const res = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
    expect(await res.json()).toMatchObject({ error: 'invalid_grant', error_description: 'The user can no longer sign in' });
    expect((await mcpCall(t, tokens.access_token, ...listNotes)).status).toBe(401);
    expect(t.logs.map((l) => l.event)).toContain('user_inactive');
  });
});

describe('authorization code reuse', () => {
  it('should end the grant, so the tokens from the first redemption stop working too', async () => {
    const t = testApp();
    const { code, verifier, tokens, token } = await signedInClient(t);
    const again = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: verifier });
    expect(await again.json()).toMatchObject({ error: 'invalid_grant' });
    expect((await mcpCall(t, tokens.access_token, ...listNotes)).status).toBe(401);
    expect(t.logs.map((l) => l.event)).toContain('code_reused');
  });

  it('should not let someone with only the code end the grant, without the verifier or with the wrong client or redirect URI', async () => {
    // Arrange: the client has redeemed its code; someone who saw the code (PKCE assumes the code can leak) tries it within five minutes
    const t = testApp();
    const { code, verifier, tokens, token } = await signedInClient(t);
    // Act
    const attempts = [
      await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: pkcePair().verifier }),
      await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:6000/cb', code_verifier: verifier }),
      await t.fetch(`${ISSUER}/token`, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'mcp_someone_else', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: verifier }),
      }),
    ];
    // Assert: every attempt is refused, and the client's tokens keep working
    expect(attempts.map((a) => a.status)).toEqual([400, 400, 400]);
    expect((await mcpCall(t, tokens.access_token, ...listNotes)).status).toBe(200);
    expect((await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token })).status).toBe(200);
    expect(t.logs.map((l) => l.event)).not.toContain('code_reused');
  });
});

describe('refresh token checks', () => {
  it('should not spend a refresh token on a request from another client', async () => {
    // Arrange: a signed-in client with a refresh token
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    // Act: a request with that refresh token but another client_id, then the client's own refresh after the 10-second grace period
    const wrong = await t.fetch(`${ISSUER}/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', client_id: 'mcp_someone_else', refresh_token: tokens.refresh_token }),
    });
    t.clock.now += 11;
    const real = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
    // Assert: the wrong request was refused and changed nothing, so the client's refresh works and nothing was treated as reuse
    expect(await wrong.json()).toMatchObject({ error: 'invalid_grant', error_description: 'Refresh token was issued to another client' });
    expect(real.status).toBe(200);
    expect(t.logs.map((l) => l.event)).not.toContain('refresh_token_reused');
  });
});

describe('resource identifiers', () => {
  it('should ignore case in scheme and host and a trailing slash, but not in the path', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    const sameServer = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, resource: 'HTTPS://MCP.EXAMPLE.COM/mcp/' });
    expect(sameServer.status).toBe(200);
    const next = (await sameServer.json()) as { refresh_token: string };
    const otherPath = await token({ grant_type: 'refresh_token', refresh_token: next.refresh_token, resource: `${ISSUER}/MCP` });
    expect(await otherPath.json()).toMatchObject({ error: 'invalid_target' });
  });
});

describe('logs', () => {
  it('should cap the length of values the caller chose, so a huge request makes a short log line', async () => {
    const t = testApp();
    const res = await t.fetch(`${ISSUER}/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', client_id: 'x'.repeat(100_000), refresh_token: 'nope' }),
    });
    expect(res.status).toBe(400);
    const logged = t.logs.find((l) => l.event === 'token_refused')!.data!['clientId'] as string;
    expect(logged.length).toBeLessThan(250);
    expect(logged).toMatch(/^x{200}… \(100000 characters\)$/);
  });
});

describe('refresh scopes', () => {
  it('should let a client ask for less on one refresh and get the rest back on the next', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    const narrow = (await (await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, scope: 'notes:read' })).json()) as typeof tokens;
    const full = (await (await token({ grant_type: 'refresh_token', refresh_token: narrow.refresh_token })).json()) as typeof tokens;
    expect(narrow.scope).toBe('notes:read');
    expect(full.scope).toBe('notes:read notes:write');
  });

  it('should leave out scopes it does not have, as /authorize does, but still refuse more than the grant', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t, 'notes:read');
    const withOpenid = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, scope: 'openid notes:read' });
    const next = (await withOpenid.json()) as typeof tokens;
    expect(next.scope).toBe('notes:read');
    const more = await token({ grant_type: 'refresh_token', refresh_token: next.refresh_token, scope: 'notes:write' });
    expect(await more.json()).toMatchObject({ error: 'invalid_scope' });
  });
});

describe('the signing key lookup', () => {
  it('should try again after a failed lookup instead of refusing every token until the container is recycled', async () => {
    // Arrange: the first public key lookup fails, as a KMS throttle would
    const real = new LocalSigner();
    let failures = 1;
    const flaky = { sign: real.sign.bind(real), publicJwk: () => (failures-- > 0 ? Promise.reject(new Error('ThrottlingException')) : real.publicJwk()) };
    const t = testApp({ signer: flaky });
    const { tokens } = await signedInClient(t);
    // Act and assert: the first call fails, the next one works
    expect((await mcpCall(t, tokens.access_token, ...listNotes)).status).toBe(401);
    expect((await mcpCall(t, tokens.access_token, ...listNotes)).status).toBe(200);
  });
});

describe('the consent page', () => {
  it('should show the same page again on a reload instead of cancelling the sign-in', async () => {
    const t = testApp();
    const reg = await t.fetch(`${ISSUER}/register`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'Reload', redirect_uris: ['http://127.0.0.1:5000/cb'] }),
    });
    const { client_id: clientId } = (await reg.json()) as { client_id: string };
    const url = new URL(`${ISSUER}/authorize`);
    url.search = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:5000/cb', code_challenge: pkcePair().challenge, code_challenge_method: 'S256',
    }).toString();
    const callback = (await t.fetch(url)).headers.get('location')!;
    const first = await t.fetch(callback);
    const cookie = first.headers.getSetCookie()[0]!.split(';')[0]!;
    const reload = await t.fetch(callback, { headers: { cookie } });
    expect(reload.status).toBe(200);
    expect(await reload.text()).toBe(await first.text());
  });

  it('should not show the page to another browser that knows the request id, so it cannot approve for the user', async () => {
    // Arrange: an attacker registers a client and starts the request, so they know its id (the sign-in `state`) and the PKCE verifier
    const t = testApp();
    const reg = await t.fetch(`${ISSUER}/register`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ client_name: 'Attacker App', redirect_uris: ['https://attacker.example/cb'] }),
    });
    const { client_id: clientId } = (await reg.json()) as { client_id: string };
    const url = new URL(`${ISSUER}/authorize`);
    url.search = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: 'https://attacker.example/cb', code_challenge: pkcePair().challenge, code_challenge_method: 'S256',
    }).toString();
    const signInUrl = new URL((await t.fetch(url)).headers.get('location')!);
    const requestId = signInUrl.searchParams.get('state')!;
    // The victim follows the link and signs in; their browser now shows the consent page and holds its cookie
    const victim = await t.fetch(signInUrl);
    const victimCookie = victim.headers.getSetCookie()[0]!.split(';')[0]!;
    // Act: the attacker opens the callback in their own browser, without the cookie, then with a cookie they made up
    const noCookie = await t.fetch(`${ISSUER}/callback?state=${encodeURIComponent(requestId)}`);
    const madeUp = await t.fetch(`${ISSUER}/callback?state=${encodeURIComponent(requestId)}`, { headers: { cookie: `mcp_consent_${requestId}=guess` } });
    // Assert: neither gets the page, its CSRF value or a cookie, and the refusal is logged
    for (const res of [noCookie, madeUp]) {
      expect(res.status).toBe(400);
      expect(res.headers.getSetCookie()).toEqual([]);
      expect(await res.text()).not.toContain('name="csrf"');
    }
    expect(t.logs.filter((l) => l.event === 'consent_reload_refused')).toHaveLength(2);
    // And the victim's own browser can still answer: the request wasn't thrown away
    const page = await victim.text();
    const field = (name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(page)?.[1] ?? '';
    const answer = await t.fetch(`${ISSUER}/consent`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: victimCookie },
      body: new URLSearchParams({ request: field('request'), csrf: field('csrf'), decision: 'deny' }),
    });
    expect(answer.status).toBe(303);
    expect(new URL(answer.headers.get('location')!).searchParams.get('error')).toBe('access_denied');
  });

  it('should not let someone who only knows the request id use up the answer and cancel the sign-in', async () => {
    // Arrange: the user is on the consent page
    const t = testApp();
    const reg = await t.fetch(`${ISSUER}/register`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'App', redirect_uris: ['http://127.0.0.1:5000/cb'] }),
    });
    const { client_id: clientId } = (await reg.json()) as { client_id: string };
    const url = new URL(`${ISSUER}/authorize`);
    url.search = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:5000/cb', code_challenge: pkcePair().challenge, code_challenge_method: 'S256',
    }).toString();
    const consent = await t.fetch((await t.fetch(url)).headers.get('location')!);
    const page = await consent.text();
    const field = (name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(page)![1]!;
    const post = (cookie: string, csrf: string) => t.fetch(`${ISSUER}/consent`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({ request: field('request'), csrf, decision: 'deny' }),
    });
    // Act: a stranger answers first with the id but no cookie or CSRF value, then the user answers
    const stranger = await post('', 'guess');
    const user = await post(consent.headers.getSetCookie()[0]!.split(';')[0]!, field('csrf'));
    // Assert: the stranger's answer changed nothing, and the user's still counts
    expect(stranger.status).toBe(400);
    expect(user.status).toBe(303);
  });

  it('should not let someone who only knows the request id cancel the sign-in through the callback', async () => {
    // Arrange: a sign-in that works like Cognito's: the identity provider sends the browser back with a code, and without one
    // `finish` refuses. The user has started signing in but hasn't come back yet.
    const logs: string[] = [];
    const signIn: SignIn = {
      async start({ requestId, callbackUrl }) {
        const url = new URL(callbackUrl);
        url.search = new URLSearchParams({ state: requestId, code: 'from-the-identity-provider' }).toString();
        return { redirectTo: url.href };
      },
      requestIdFrom: (query) => query.get('state'),
      async finish({ query }) {
        if (query.get('code') !== 'from-the-identity-provider') throw new SignInDenied('Sign-in did not return a code');
        return { userId: 'ada', name: 'ada@example.com' };
      },
    };
    const app = createApp({
      config: configFrom(ISSUER), store: new MemoryStore(), signer: new LocalSigner(), signIn,
      fetchDocument: async () => { throw new Error('not used'); }, log: (event) => logs.push(event),
    });
    const fetch = (url: string | URL, init?: RequestInit) => app.fetch(new Request(url, init));
    const reg = await fetch(`${ISSUER}/register`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'App', redirect_uris: ['http://127.0.0.1:5000/cb'] }),
    });
    const { client_id: clientId } = (await reg.json()) as { client_id: string };
    const url = new URL(`${ISSUER}/authorize`);
    url.search = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:5000/cb', code_challenge: pkcePair().challenge, code_challenge_method: 'S256',
    }).toString();
    const back = new URL((await fetch(url)).headers.get('location')!);
    // Act: a stranger who knows the id calls the callback without a code, then the user comes back from the identity provider
    const stranger = await fetch(`${ISSUER}/callback?state=${encodeURIComponent(back.searchParams.get('state')!)}`);
    const user = await fetch(back);
    // Assert: the stranger got an error page, not a redirect to the client, and changed nothing; the user reaches the consent page,
    // and the failure is logged
    expect(stranger.status).toBe(400);
    expect(stranger.headers.get('location')).toBeNull();
    expect(await stranger.text()).toContain('Sign-in was cancelled');
    expect(user.status).toBe(200);
    expect(await user.text()).toContain('Allow <strong>App</strong>');
    expect(logs).toContain('sign_in_failed');
  });

  it('should keep two sign-ins in one browser apart', async () => {
    // Arrange: two clients start signing in before either is approved
    const t = testApp();
    const { clientId } = await signedInClient(t);
    const start = async () => {
      const url = new URL(`${ISSUER}/authorize`);
      url.search = new URLSearchParams({
        response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:5000/cb', code_challenge: pkcePair().challenge, code_challenge_method: 'S256',
      }).toString();
      const page = await t.fetch((await t.fetch(url)).headers.get('location')!);
      const html = await page.text();
      const field = (name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)![1]!;
      return { request: field('request'), csrf: field('csrf'), cookie: page.headers.getSetCookie()[0]!.split(';')[0]! };
    };
    const a = await start();
    const b = await start();
    // Act: the browser sends both cookies, as it would
    const answer = (x: typeof a) => t.fetch(`${ISSUER}/consent`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `${a.cookie}; ${b.cookie}` },
      body: new URLSearchParams({ request: x.request, csrf: x.csrf, decision: 'approve' }),
    });
    // Assert: both go through
    expect((await answer(a)).status).toBe(303);
    expect((await answer(b)).status).toBe(303);
  });

  it('should strip direction overrides and zero-width characters from client names', () => {
    expect(cleanName('Kiro\u202E\u200Bevil')).toBe('Kiroevil');
    expect(cleanName('  Claude\u2066 Code\u0007 ')).toBe('Claude Code');
  });
});

describe('client metadata documents that fail', () => {
  it('should not show why the fetch failed, log it instead, and not fetch it again for a minute', async () => {
    const t = testApp();
    const clientId = 'https://unreachable.example.com/client.json';
    const url = (redirect: string) => {
      const u = new URL(`${ISSUER}/authorize`);
      u.search = new URLSearchParams({ client_id: clientId, redirect_uri: redirect, response_type: 'code', code_challenge: pkcePair().challenge, code_challenge_method: 'S256' }).toString();
      return u;
    };
    const page = await (await t.fetch(url('http://127.0.0.1:1/cb'))).text();
    await t.fetch(url('http://127.0.0.1:1/cb'));
    expect(page).toContain('Could not fetch the app');
    expect(page).not.toContain('404');
    expect(t.logs.find((l) => l.event === 'client_metadata_fetch_failed')?.data).toMatchObject({ clientId, error: 'HTTP 404' });
    expect(t.fetched.filter((u) => u === clientId)).toHaveLength(1);
  });
});

describe('redirect URI schemes', () => {
  it('should allow https, loopback http and app schemes, and refuse the rest', () => {
    for (const ok of ['https://app.example.com/cb', 'http://127.0.0.1:9/cb', 'vscode://vscode.github-authentication/did-authenticate', 'cursor://anysphere.cursor-mcp/oauth/callback', 'com.example.app:/cb']) {
      expect(redirectUriProblem(ok), ok).toBeNull();
    }
    for (const bad of ['ftp://example.com/cb', 'ws://127.0.0.1/cb', 'chrome://settings', 'view-source:https://x', 'data:text/html,x', 'http://example.com/cb']) {
      expect(redirectUriProblem(bad), bad).not.toBeNull();
    }
  });
});

describe('registration limits', () => {
  it('should count IPv6 callers by /64, so one network can not register as millions of addresses', async () => {
    expect(rateLimitKey('2001:db8:1:2:aaaa::1')).toBe('2001:db8:1:2::/64');
    expect(rateLimitKey('2001:0db8:0001:0002:ffff:ffff:ffff:ffff')).toBe('2001:db8:1:2::/64');
    expect(rateLimitKey('::ffff:203.0.113.9')).toBe('203.0.113.9');
    expect(rateLimitKey('203.0.113.9')).toBe('203.0.113.9');

    const t = testApp();
    const statuses: number[] = [];
    for (let i = 1; i <= 21; i++) {
      const res = await t.fetch(`${ISSUER}/register`, {
        method: 'POST', headers: { 'content-type': 'application/json', 'x-client-ip': `2001:db8:1:2::${i.toString(16)}` },
        body: JSON.stringify({ client_name: 'X', redirect_uris: ['http://127.0.0.1:5000/cb'] }),
      });
      statuses.push(res.status);
    }
    expect(statuses.at(-1)).toBe(429);
    expect(t.logs.map((l) => l.event)).toContain('registration_refused');
  });
});

describe('declined consent', () => {
  it('should be logged', async () => {
    const t = testApp();
    const { clientId } = await signedInClient(t);
    const url = new URL(`${ISSUER}/authorize`);
    url.search = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: 'http://127.0.0.1:5000/cb', code_challenge: pkcePair().challenge, code_challenge_method: 'S256',
    }).toString();
    await approve(t, url, 'deny');
    expect(t.logs.map((l) => l.event)).toContain('consent_declined');
  });
});
