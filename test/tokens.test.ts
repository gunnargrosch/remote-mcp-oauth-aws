import { SignJWT, generateKeyPair } from 'jose';
import { describe, expect, it } from 'vitest';
import { pkcePair } from '../src/oauth/crypto.js';
import { freshCode, ISSUER, mcpCall, signedInClient, testApp } from './helpers.js';

const toolCall = (name: string, args: Record<string, unknown> = {}) => ['tools/call', { name, arguments: args }] as const;

describe('authorization codes', () => {
  it('should work once', async () => {
    const t = testApp();
    const { code, verifier, token } = await signedInClient(t);
    const again = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: verifier });
    expect(again.status).toBe(400);
    expect(await again.json()).toMatchObject({ error: 'invalid_grant' });
  });

  it('should need the right PKCE verifier, and not be spent by a wrong one', async () => {
    // Arrange: a second code for the same client, not redeemed yet
    const t = testApp();
    const { clientId, token } = await signedInClient(t);
    const { code, verifier } = await freshCode(t, clientId);
    // Act
    const wrong = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: pkcePair().verifier });
    const right = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: verifier });
    // Assert: an attacker with the code but not the verifier gets nothing, and can't spoil the code for the client that has the verifier
    expect(await wrong.json()).toMatchObject({ error: 'invalid_grant', error_description: 'PKCE verification failed' });
    expect(right.status).toBe(200);
  });

  it('should need the redirect URI the code was issued for', async () => {
    const t = testApp();
    const { clientId, token } = await signedInClient(t);
    const { code, verifier } = await freshCode(t, clientId);
    const res = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:6000/cb', code_verifier: verifier });
    expect(await res.json()).toMatchObject({ error: 'invalid_grant', error_description: 'redirect_uri does not match' });
  });

  it('should expire after five minutes', async () => {
    const t = testApp();
    const { clientId, token } = await signedInClient(t);
    const { code, verifier } = await freshCode(t, clientId);
    t.clock.now += 301;
    const res = await token({ grant_type: 'authorization_code', code, redirect_uri: 'http://127.0.0.1:5000/cb', code_verifier: verifier });
    expect(await res.json()).toMatchObject({ error: 'invalid_grant' });
  });
});

describe('refresh tokens', () => {
  it('should rotate: each refresh token works once and comes back with a new one', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    const first = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
    const next = (await first.json()) as { refresh_token: string; access_token: string };
    expect(first.status).toBe(200);
    expect(next.refresh_token).not.toBe(tokens.refresh_token);
    expect((await mcpCall(t, next.access_token, ...toolCall('list_notes'))).status).toBe(200);
  });

  it('should end the whole grant when a used refresh token comes back later', async () => {
    // Arrange: the client refreshed, so the first refresh token is spent
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    const next = (await (await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token })).json()) as { refresh_token: string; access_token: string };
    // Act: a minute later someone presents the spent token
    t.clock.now += 60;
    const replay = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token });
    // Assert: refused, and every token from that grant stops working, including the new pair
    expect(await replay.json()).toMatchObject({ error: 'invalid_grant' });
    expect(await (await token({ grant_type: 'refresh_token', refresh_token: next.refresh_token })).json()).toMatchObject({ error: 'invalid_grant', error_description: 'The grant was revoked or has expired' });
    const mcp = await mcpCall(t, next.access_token, ...toolCall('list_notes'));
    expect(mcp.status).toBe(401);
    expect(t.logs.map((l) => l.event)).toContain('refresh_token_reused');
  });

  it('should not end the grant when the same refresh token comes back within seconds, as a retry after a lost response does', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    const [a, b] = await Promise.all([
      token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token }),
      token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token }),
    ]);
    const statuses = [a.status, b.status].sort();
    expect(statuses).toEqual([200, 400]);
    const winner = (await (a.status === 200 ? a : b).json()) as { access_token: string };
    expect((await mcpCall(t, winner.access_token, ...toolCall('list_notes'))).status).toBe(200);
  });

  it('should not let a refresh add scopes', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t, 'notes:read');
    const res = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, scope: 'notes:read notes:write' });
    expect(await res.json()).toMatchObject({ error: 'invalid_scope' });
  });
});

describe('the MCP endpoint', () => {
  it('should answer without a token with 401 and a challenge naming the resource metadata', async () => {
    const t = testApp();
    const res = await mcpCall(t, null, 'tools/list');
    expect(res.status).toBe(401);
    expect(res.headers.get('www-authenticate')).toContain(`resource_metadata="${ISSUER}/.well-known/oauth-protected-resource/mcp"`);
  });

  it('should refuse a token signed by someone else', async () => {
    const t = testApp();
    const { tokens } = await signedInClient(t);
    const claims = JSON.parse(Buffer.from(tokens.access_token.split('.')[1]!, 'base64url').toString());
    const { privateKey } = await generateKeyPair('RS256');
    const forged = await new SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid: 'local', typ: 'at+jwt' }).sign(privateKey);
    expect((await mcpCall(t, forged, 'tools/list')).status).toBe(401);
  });

  it('should refuse a token this server signed for another MCP server (RFC 8707 audience)', async () => {
    const t = testApp();
    const { tokens } = await signedInClient(t);
    const claims = JSON.parse(Buffer.from(tokens.access_token.split('.')[1]!, 'base64url').toString());
    const elsewhere = await t.signer.sign({ ...claims, aud: 'https://other.example.com/mcp' });
    expect((await mcpCall(t, elsewhere, 'tools/list')).status).toBe(401);
    expect((await mcpCall(t, tokens.access_token, 'tools/list')).status).toBe(200);
  });

  it('should not issue tokens for another resource', async () => {
    const t = testApp();
    const { tokens, token } = await signedInClient(t);
    const res = await token({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, resource: 'https://other.example.com/mcp' });
    expect(await res.json()).toMatchObject({ error: 'invalid_target' });
  });

  it('should answer a tool call without its scope with 403 insufficient_scope and the scope it needs', async () => {
    // Arrange: the user approved read only
    const t = testApp();
    const { tokens } = await signedInClient(t, 'notes:read');
    // Act
    const read = await mcpCall(t, tokens.access_token, ...toolCall('list_notes'));
    const write = await mcpCall(t, tokens.access_token, ...toolCall('add_note', { text: 'hi' }));
    // Assert
    expect(read.status).toBe(200);
    expect(write.status).toBe(403);
    const challenge = write.headers.get('www-authenticate')!;
    expect(challenge).toContain('error="insufficient_scope"');
    expect(challenge).toContain('scope="notes:write"');
    expect(challenge).toContain('resource_metadata=');
  });

  it('should refuse any request from a browser origin', async () => {
    const t = testApp();
    const { tokens } = await signedInClient(t);
    const res = await t.fetch(`${ISSUER}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', origin: 'https://evil.example', authorization: `Bearer ${tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
    });
    expect(res.status).toBe(403);
  });
});
