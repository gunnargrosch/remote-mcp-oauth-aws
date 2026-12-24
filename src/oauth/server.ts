import { randomUUID } from 'node:crypto';
import { LIMITS, SCOPES, type Config } from '../config.js';
import type { SignIn } from '../signin/types.js';
import { SignInDenied } from '../signin/types.js';
import type { Signer } from '../signer/types.js';
import type { AuthRequest, ClientRecord, GrantRecord, Store } from '../store/types.js';
import { ClientError, cleanName, registrationRequest } from './clients.js';
import { pkceMatches, randomToken, safeEqual, sha256 } from './crypto.js';
import { consentPage, errorPage, PAGE_HEADERS } from './pages.js';
import { redirectMatches } from './redirect.js';

export interface AuthServerDeps {
  config: Config;
  store: Store;
  signer: Signer;
  signIn: SignIn;
  resolveClient: (clientId: string) => Promise<ClientRecord>;
  now: () => number;
  log?: (event: string, data?: Record<string, unknown>) => void;
}

/** One cookie per authorization request, so two sign-ins in the same browser (say, two agents at once) don't overwrite each other. */
const consentCookie = (requestId: string) => `mcp_consent_${requestId}`;

/**
 * The address a rate limit counts by. IPv6 callers are grouped by their /64: one network gets that many addresses, so counting
 * each address on its own would let one machine look like millions.
 */
export function rateLimitKey(address: string): string {
  if (!address.includes(':')) return address;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address)?.[1];
  if (mapped) return mapped;
  const [head = '', tail = ''] = address.toLowerCase().split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const groups = address.includes('::') ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right] : left;
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':')}::/64`;
}
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  Response.json(body, { status, headers: { 'cache-control': 'no-store', ...headers } });
const html = (body: string, status = 200, headers: Record<string, string> = {}) => new Response(body, { status, headers: { ...PAGE_HEADERS, ...headers } });
/** RFC 6749 5.2 error body. */
const oauthError = (error: string, description: string, status = 400) => json({ error, error_description: description }, status);

/**
 * Resource identifiers compare without case in scheme and host and without a trailing slash (MCP authorization, Canonical Server URI).
 * `new URL` already lowercases the scheme and host; the path keeps its case, because paths are case-sensitive (RFC 3986).
 */
function sameResource(a: string, b: string): boolean {
  try {
    const norm = (v: string) => { const u = new URL(v); return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}${u.search}`; };
    return norm(a) === norm(b);
  } catch {
    return false;
  }
}

function readCookie(request: Request, name: string): string | null {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

async function formBody(request: Request): Promise<URLSearchParams | null> {
  if (!(request.headers.get('content-type') ?? '').toLowerCase().startsWith('application/x-www-form-urlencoded')) return null;
  return new URLSearchParams(await request.text());
}

export function authorizationServer(deps: AuthServerDeps) {
  const { config, store, signer, signIn, resolveClient, now } = deps;
  const log = deps.log ?? (() => undefined);
  const callbackUrl = `${config.issuer}/callback`;
  const supported = Object.keys(SCOPES);

  /**
   * Sends the user back to the client with an error, plus `iss` (RFC 9207) so the client can tell which server answered. Only after
   * sign-in and the consent page, which shows where the user is sent: anyone can register a client with any redirect URI, so a
   * redirect before that would make this server's address a way to send people to a phishing page (RFC 9700 section 4.11.2).
   */
  const redirectError = (redirectUri: string, state: string | null, error: string, description: string, status = 302) => {
    const url = new URL(redirectUri);
    url.searchParams.set('error', error);
    url.searchParams.set('error_description', description);
    if (state !== null) url.searchParams.set('state', state);
    url.searchParams.set('iss', config.issuer);
    return new Response(null, { status, headers: { location: url.href, 'cache-control': 'no-store' } });
  };

  /**
   * `scopes` go into the access token. The refresh token always keeps the grant's scopes (RFC 6749 section 6): a client that asks
   * for less on one refresh can ask for the rest on the next. Neither outlives the grant.
   */
  async function issueTokens(grant: GrantRecord, clientId: string, scopes: string[], resource: string) {
    const iat = now();
    const accessToken = await signer.sign({
      iss: config.issuer, sub: grant.userId, aud: resource, client_id: clientId, scope: scopes.join(' '), gid: grant.grantId,
      jti: randomUUID(), iat, exp: Math.min(iat + LIMITS.accessTokenSeconds, grant.expiresAt),
    });
    const refreshToken = randomToken();
    await store.putRefreshToken({
      tokenHash: sha256(refreshToken), grantId: grant.grantId, clientId, userId: grant.userId, scopes: grant.scopes, resource,
      expiresAt: Math.min(iat + LIMITS.refreshTokenSeconds, grant.expiresAt),
    });
    return json({
      access_token: accessToken, token_type: 'Bearer', expires_in: Math.min(LIMITS.accessTokenSeconds, grant.expiresAt - iat),
      refresh_token: refreshToken, scope: scopes.join(' '),
    });
  }

  /** The grant behind a code or refresh token, when it's still in force for this client. */
  async function activeGrant(grantId: string, clientId: string) {
    const grant = await store.getGrant(grantId);
    return grant && grant.revokedAt === undefined && grant.clientId === clientId ? grant : null;
  }

  /**
   * The consent page, with the cookie that proves the answer comes from this browser. `Path=/` because both `/consent` (the answer)
   * and `/callback` (a reload of the page) must see it; there's no narrower path that covers both.
   */
  const consentResponse = (signedIn: AuthRequest & { userId: string; csrf: string }) =>
    html(consentPage(signedIn, new URL(signedIn.redirectUri).host || signedIn.redirectUri), 200, {
      'set-cookie': `${consentCookie(signedIn.id)}=${signedIn.csrf}; Path=/; Max-Age=${LIMITS.authRequestSeconds}; HttpOnly; Secure; SameSite=Lax`,
    });

  return {
    /** RFC 8414. `iss` support (RFC 9207) and CIMD support are advertised so clients use them. */
    metadata: () => json({
      issuer: config.issuer,
      authorization_endpoint: `${config.issuer}/authorize`,
      token_endpoint: `${config.issuer}/token`,
      registration_endpoint: `${config.issuer}/register`,
      jwks_uri: `${config.issuer}/jwks.json`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: [...supported, 'offline_access'],
      client_id_metadata_document_supported: true,
      authorization_response_iss_parameter_supported: true,
    }, 200, { 'cache-control': 'max-age=300' }),

    jwks: async () => json({ keys: [await signer.publicJwk()] }, 200, { 'cache-control': 'max-age=300' }),

    /** RFC 7591 Dynamic Client Registration. Deprecated in MCP 2026-07-28 in favor of metadata documents, but most clients still use it. */
    async register(request: Request) {
      const caller = rateLimitKey(request.headers.get('x-client-ip') ?? 'unknown');
      if ((await store.hit(`register-ip#${caller}`, 3600)) > LIMITS.registrationsPerIpPerHour || (await store.hit('register', 3600)) > LIMITS.registrationsPerHour) {
        log('registration_refused', { reason: 'rate_limit', caller });
        return json({ error: 'slow_down', error_description: 'Too many registrations. Try again later.' }, 429, { 'retry-after': '600' });
      }
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return oauthError('invalid_client_metadata', 'The body must be JSON');
      }
      const parsed = registrationRequest.safeParse(body);
      if (!parsed.success) log('registration_refused', { reason: parsed.error.issues[0]?.message ?? 'invalid metadata', caller });
      if (!parsed.success) return oauthError(parsed.error.issues.some((i) => i.path[0] === 'redirect_uris') ? 'invalid_redirect_uri' : 'invalid_client_metadata', parsed.error.issues[0]?.message ?? 'Invalid metadata');
      const client: ClientRecord = {
        clientId: `mcp_${randomToken(16)}`,
        clientName: cleanName(parsed.data.client_name ?? '') || 'Unnamed MCP client',
        redirectUris: parsed.data.redirect_uris,
        source: 'dcr',
        createdAt: now(),
      };
      // Removed after a day unless someone approves it: some clients register again on every connection.
      await store.putClient(client, now() + LIMITS.unusedClientSeconds);
      log('client_registered', { clientId: client.clientId, name: client.clientName });
      return json({
        client_id: client.clientId, client_id_issued_at: client.createdAt, client_name: client.clientName, redirect_uris: client.redirectUris,
        grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none',
      }, 201);
    },

    async authorize(request: Request) {
      const q = new URL(request.url).searchParams;
      const clientId = q.get('client_id');
      const redirectUri = q.get('redirect_uri');
      if (!clientId || !redirectUri) return html(errorPage('The request is missing client_id or redirect_uri.'), 400);
      let client: ClientRecord;
      try {
        client = await resolveClient(clientId);
      } catch (error) {
        return html(errorPage(error instanceof ClientError ? error.message : 'Unknown client.'), 400);
      }
      if (!redirectMatches(client.redirectUris, redirectUri)) return html(errorPage('This redirect_uri is not registered for the app.'), 400);

      // Every error here stays on this page, even with a registered redirect URI. The user hasn't signed in, and the redirect URI is
      // whatever the registrant chose, so redirecting would let anyone send a link on this server's address to their own page
      // (RFC 9700 section 4.11.2: sign the user in before any redirect). A working client never sends these requests.
      const refuse = (error: string, description: string) => {
        log('authorize_refused', { clientId: client.clientId, error });
        return html(errorPage(`The app sent a sign-in request this server can't accept: ${description}.`), 400);
      };
      if (q.get('response_type') !== 'code') return refuse('unsupported_response_type', 'only response_type=code is supported');
      if (q.get('code_challenge_method') !== 'S256') return refuse('invalid_request', 'PKCE with S256 is required');
      const codeChallenge = q.get('code_challenge') ?? '';
      if (!/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return refuse('invalid_request', 'a valid code_challenge is required');
      const resource = q.get('resource') ?? config.resource;
      if (!sameResource(resource, config.resource)) return refuse('invalid_target', 'it asks for a different resource');
      const state = q.get('state');
      // Scopes this server doesn't have (`openid`, `profile`, other servers' scopes) are left out instead of refused: OAuth lets the
      // server grant less than asked, and the token response says what was granted. Some clients ask for `openid email profile`
      // by default. Nothing left means the client didn't say, so it gets the scopes the tools use.
      const asked = [...new Set((q.get('scope') ?? '').split(' ').filter((s) => supported.includes(s)))];
      const scopes = asked.length ? asked : supported;

      const id = randomToken();
      const { redirectTo, keep } = await signIn.start({ requestId: id, callbackUrl });
      await store.putAuthRequest({
        id, clientId: client.clientId, clientName: client.clientName, source: client.source, redirectUri, scopes, state, codeChallenge,
        resource: config.resource, signIn: keep ?? {}, expiresAt: now() + LIMITS.authRequestSeconds,
      });
      return new Response(null, { status: 302, headers: { location: redirectTo, 'cache-control': 'no-store' } });
    },

    /** Where the sign-in step returns. Shows the consent page, and sets a cookie so only this browser can answer it. */
    async callback(request: Request) {
      const q = new URL(request.url).searchParams;
      const id = signIn.requestIdFrom(q);
      const pending = id ? await store.getAuthRequest(id) : null;
      if (!pending) return html(errorPage('This sign-in has expired.'), 400);
      // Already signed in: a reload of the consent page. Show it again only to the browser that signed in, which holds the cookie.
      // Anyone else who knows the request id (it's the `state` in the sign-in URL, so whoever started the request knows it) would
      // otherwise get the page with its CSRF value and a fresh cookie, and could approve on the signed-in user's behalf. The request
      // is kept, so the user's own browser can still answer.
      if (pending.userId && pending.csrf) {
        if (!safeEqual(readCookie(request, consentCookie(pending.id)) ?? '', pending.csrf)) {
          log('consent_reload_refused', { clientId: pending.clientId });
          return html(errorPage('This sign-in was started in another browser.'), 400);
        }
        return consentResponse({ ...pending, userId: pending.userId, csrf: pending.csrf });
      }
      let user;
      try {
        user = await signIn.finish({ query: q, callbackUrl, kept: pending.signIn });
      } catch (error) {
        // The request is kept. Anyone who knows its id can make this call fail (a callback without the identity provider's code), and
        // taking the request here would cancel the user's sign-in. Kept, it's harmless: it can't be approved without a signed-in user,
        // and it expires on its own. A failure that isn't a refusal (a timeout, say) can then be retried with a reload.
        // The answer is a page, not a redirect to the client: nobody has signed in, so the redirect URI isn't trusted yet (see
        // `redirectError`). The client isn't told and waits until it gives up.
        if (error instanceof SignInDenied) {
          log('sign_in_failed', { clientId: pending.clientId });
          return html(errorPage('Sign-in was cancelled or didn\'t work.'), 400);
        }
        throw error;
      }
      const signedIn = { ...pending, userId: user.userId, csrf: randomToken(), signIn: {}, ...(user.name ? { userName: user.name } : {}) };
      await store.putAuthRequest(signedIn);
      return consentResponse(signedIn);
    },

    async consent(request: Request) {
      const form = await formBody(request);
      const id = form?.get('request');
      const csrf = form?.get('csrf') ?? '';
      const cookie = id && /^[A-Za-z0-9_-]+$/.test(id) ? readCookie(request, consentCookie(id)) ?? '' : '';
      // Checked before the request is taken, so someone who only knows the request id can't use up the user's one answer and
      // cancel their sign-in. Then taken, so of two answers from the user's own browser only the first counts.
      const found: AuthRequest | null = id ? await store.getAuthRequest(id) : null;
      const valid = (r: AuthRequest | null): r is AuthRequest & { userId: string; csrf: string } =>
        Boolean(r?.userId && r.csrf && safeEqual(csrf, r.csrf) && safeEqual(cookie, r.csrf));
      const pending = valid(found) ? await store.takeAuthRequest(found.id) : null;
      if (!valid(pending)) return html(errorPage('This sign-in has expired or was opened in another browser.'), 400);
      const clear = { 'set-cookie': `${consentCookie(pending.id)}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` };
      if (form?.get('decision') !== 'approve') {
        log('consent_declined', { clientId: pending.clientId });
        const res = redirectError(pending.redirectUri, pending.state, 'access_denied', 'The user declined', 303); // 303: answers a form POST
        res.headers.set('set-cookie', clear['set-cookie']);
        return res;
      }
      const grant: GrantRecord = {
        grantId: randomUUID(), userId: pending.userId, clientId: pending.clientId, scopes: pending.scopes, createdAt: now(), expiresAt: now() + config.grantSeconds,
      };
      await store.putGrant(grant);
      await store.keepClient(pending.clientId);
      const code = randomToken();
      await store.putCode({
        codeHash: sha256(code), clientId: pending.clientId, userId: pending.userId, grantId: grant.grantId, redirectUri: pending.redirectUri,
        codeChallenge: pending.codeChallenge, scopes: pending.scopes, resource: pending.resource, expiresAt: now() + LIMITS.codeSeconds,
      });
      log('grant_created', { grantId: grant.grantId, clientId: grant.clientId, scopes: grant.scopes });
      const to = new URL(pending.redirectUri);
      to.searchParams.set('code', code);
      if (pending.state !== null) to.searchParams.set('state', pending.state);
      to.searchParams.set('iss', config.issuer);
      return new Response(null, { status: 303, headers: { location: to.href, 'cache-control': 'no-store', ...clear } });
    },

    async token(request: Request) {
      const p = await formBody(request);
      const grantType = p?.get('grant_type') ?? null;
      const clientId = p?.get('client_id') ?? null;
      /** Every refusal is logged with its reason, never with the code or token. */
      const refuse = (error: string, description: string, status = 400) => {
        log('token_refused', { grantType, clientId, error, reason: description });
        return oauthError(error, description, status);
      };
      if (!p) return refuse('invalid_request', 'Use application/x-www-form-urlencoded');
      if (!clientId) return refuse('invalid_client', 'client_id is required', 401);
      const resource = p.get('resource');
      if (resource && !sameResource(resource, config.resource)) return refuse('invalid_target', 'Unknown resource');

      if (grantType === 'authorization_code') {
        const code = p.get('code');
        const codeHash = code ? sha256(code) : null;
        // Checked before it's used. PKCE assumes the code itself can leak (that's why the verifier exists), so a request with only the
        // code must change nothing: not use the code up, and not set off the reuse check below, which would end the user's grant.
        // A wrong verifier doesn't spend the code; guessing a verifier of 43 or more random characters in five minutes isn't possible.
        const found = codeHash ? await store.getCode(codeHash) : null;
        if (!codeHash || !found || found.clientId !== clientId) return refuse('invalid_grant', 'Invalid or expired code');
        if (p.get('redirect_uri') !== found.redirectUri) return refuse('invalid_grant', 'redirect_uri does not match');
        if (!pkceMatches(p.get('code_verifier') ?? '', found.codeChallenge)) return refuse('invalid_grant', 'PKCE verification failed');
        const result = await store.useCode(codeHash);
        if (result.kind === 'reused') {
          // OAuth 2.1 section 4.1.3: a code redeemed twice may have been intercepted, so the tokens from the first redemption end too.
          // Only a request with the right verifier gets here, so this is someone who has both the code and the verifier.
          await store.revokeGrant(result.record.grantId);
          log('code_reused', { grantId: result.record.grantId, clientId });
          return refuse('invalid_grant', 'Invalid or expired code');
        }
        if (result.kind === 'unknown') return refuse('invalid_grant', 'Invalid or expired code');
        const record = result.record;
        const grant = await activeGrant(record.grantId, clientId);
        if (!grant) return refuse('invalid_grant', 'The grant was revoked');
        return issueTokens(grant, clientId, record.scopes, record.resource);
      }

      if (grantType === 'refresh_token') {
        const presented = p.get('refresh_token');
        if (!presented) return refuse('invalid_request', 'refresh_token is required');
        const tokenHash = sha256(presented);
        // Checked before it's spent, like a code: a refresh request that fails a check changes nothing. Here that's for consistency
        // more than safety, because whoever has the refresh token can also send the right client_id, which is public.
        const found = await store.getRefreshToken(tokenHash);
        if (!found) return refuse('invalid_grant', 'Invalid or expired refresh token');
        if (found.clientId !== clientId) return refuse('invalid_grant', 'Refresh token was issued to another client');
        const result = await store.rotateRefreshToken(tokenHash);
        if (result.kind === 'unknown') return refuse('invalid_grant', 'Invalid or expired refresh token');
        if (result.kind === 'reused') {
          // OAuth 2.1 reuse detection: a used refresh token coming back means it may have been copied, so the whole grant ends.
          // Except within a few seconds of its first use: that's a client retrying after a lost response, not a thief.
          const sinceUse = now() - (result.record.rotatedAt ?? 0);
          if (sinceUse > LIMITS.refreshReuseGraceSeconds) {
            await store.revokeGrant(result.record.grantId);
            log('refresh_token_reused', { grantId: result.record.grantId, secondsSinceUse: sinceUse });
          }
          return refuse('invalid_grant', 'Refresh token already used');
        }
        const record = result.record;
        const grant = await activeGrant(record.grantId, clientId);
        if (!grant) return refuse('invalid_grant', 'The grant was revoked or has expired');
        // The user may have been disabled or deleted since they signed in. Checked here, so it costs one call per refresh.
        if (signIn.isActive && !(await signIn.isActive(grant.userId))) {
          await store.revokeGrant(grant.grantId);
          log('user_inactive', { grantId: grant.grantId });
          return refuse('invalid_grant', 'The user can no longer sign in');
        }
        // Like /authorize, scopes this server doesn't have are left out. Asking for more than the grant is still refused.
        const asked = [...new Set((p.get('scope') ?? '').split(' ').filter((s) => supported.includes(s)))];
        if (asked.some((s) => !grant.scopes.includes(s))) return refuse('invalid_scope', 'A refresh cannot add scopes');
        return issueTokens(grant, clientId, asked.length ? asked : grant.scopes, record.resource);
      }

      return refuse('unsupported_grant_type', 'Use authorization_code or refresh_token');
    },
  };
}
