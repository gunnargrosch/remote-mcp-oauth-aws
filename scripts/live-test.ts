import { randomBytes } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { AdminCreateUserCommand, AdminDeleteUserCommand, AdminDisableUserCommand, AdminSetUserPasswordCommand, CognitoIdentityProviderClient } from '@aws-sdk/client-cognito-identity-provider';
import {
  Client, StreamableHTTPClientTransport, UnauthorizedError,
  type OAuthClientInformationMixed, type OAuthClientMetadata, type OAuthClientProvider, type OAuthDiscoveryState, type OAuthTokens,
} from '@modelcontextprotocol/client';
import { chromium, type Browser } from 'playwright';
import { stackOutputs } from './outputs.js';

/**
 * Runs the whole flow against the deployed stack with the official MCP client SDK and a real browser: Cognito's managed login,
 * the consent page, tokens, tools, refresh, refresh token reuse, and a scope step-up. It creates a throwaway Cognito user and
 * deletes it at the end. Every request and answer is written to `.live-test/` with tokens shortened.
 *
 *   npm run test:live
 */
const out = '.live-test';
mkdirSync(out, { recursive: true });
const log: string[] = [];
const note = (line: string) => { console.log(line); log.push(line); };
const short = (s: string) => (s.length > 24 ? `${s.slice(0, 12)}…${s.slice(-6)}` : s);
const redactTokens = (body: string) => body.replace(/("(?:access_token|refresh_token)":")([^"]+)"/g, (_, k: string, v: string) => `${k}${short(v)}"`);

const outputs = await stackOutputs();
const mcpUrl = new URL(outputs.McpUrl);
const cognito = new CognitoIdentityProviderClient({});
const email = `live-test-${randomBytes(4).toString('hex')}@example.com`;
const password = `${randomBytes(12).toString('base64url')}aA1!`;

/** Every HTTP exchange the SDK makes, for the post and for debugging. */
const exchanges: string[] = [];
const recordingFetch = async (url: string | URL, init?: RequestInit) => {
  const res = await fetch(url, init);
  const method = init?.method ?? 'GET';
  const challenge = res.headers.get('www-authenticate');
  const type = res.headers.get('content-type') ?? '';
  const body = type.includes('json') ? redactTokens(await res.clone().text()).slice(0, 600) : '';
  exchanges.push(`${method} ${String(url).replace(outputs.Issuer, '')} -> ${res.status}${challenge ? `\n  WWW-Authenticate: ${challenge}` : ''}${body ? `\n  ${body}` : ''}`);
  return res;
};

/** Listens on 127.0.0.1 for the redirect, as a desktop MCP client does. */
async function loopback() {
  let resolve!: (params: URLSearchParams) => void;
  const received = new Promise<URLSearchParams>((r) => { resolve = r; });
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (url.pathname !== '/callback') return void res.writeHead(404).end();
    res.writeHead(200, { 'content-type': 'text/plain' }).end('Signed in. You can close this tab.');
    resolve(url.searchParams);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  return { redirectUrl: `http://127.0.0.1:${port}/callback`, received, close: () => server.close() };
}

class Provider implements OAuthClientProvider {
  info?: OAuthClientInformationMixed;
  saved?: OAuthTokens;
  verifier = '';
  authorizationUrl?: URL;
  discovery?: OAuthDiscoveryState;
  clientMetadataUrl?: string;
  constructor(readonly redirectUrl: string, options: { cimd?: string; scope?: string } = {}) {
    if (options.cimd) this.clientMetadataUrl = options.cimd;
    this.scope = options.scope;
  }
  private scope: string | undefined;
  get clientMetadata(): OAuthClientMetadata {
    return {
      client_name: 'remote-mcp-oauth-aws live test', redirect_uris: [this.redirectUrl], grant_types: ['authorization_code', 'refresh_token'],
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
  saveDiscoveryState(state: OAuthDiscoveryState) { this.discovery = state; }
  discoveryState() { return this.discovery; }
}

/** What the person does: sign in on Cognito's page, then press Allow. Returns the redirect's query. */
async function signInInBrowser(browser: Browser, authorizationUrl: URL, received: Promise<URLSearchParams>, shot: string) {
  const page = await browser.newPage();
  await page.goto(authorizationUrl.href);
  await page.waitForURL(/amazoncognito\.com/);
  await page.screenshot({ path: `${out}/${shot}-1-login.png` });
  await page.fill('input[name="username"]', email);
  await page.fill('input[name="password"]', password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.waitForURL(/\/callback\?/);
  await page.screenshot({ path: `${out}/${shot}-2-consent.png`, fullPage: true });
  writeFileSync(`${out}/${shot}-consent.txt`, await page.locator('body').innerText());
  await page.getByRole('button', { name: 'Allow' }).click();
  const params = await received;
  await page.close();
  return params;
}

async function connect(browser: Browser, options: { cimd?: string; scope?: string }, label: string) {
  const cb = await loopback();
  const provider = new Provider(cb.redirectUrl, options);
  const transport = () => new StreamableHTTPClientTransport(mcpUrl, { authProvider: provider, fetch: recordingFetch });
  const first = new Client({ name: 'live-test', version: '1.0.0' });
  try {
    await first.connect(transport());
    throw new Error('Expected the first connection to need sign-in');
  } catch (error) {
    if (!(error instanceof UnauthorizedError)) throw error;
  }
  // The SDK asks for the scopes in the server's metadata; a client that wants less narrows the authorization URL.
  if (options.scope) provider.authorizationUrl!.searchParams.set('scope', options.scope);
  const started = Date.now();
  const params = await signInInBrowser(browser, provider.authorizationUrl!, cb.received, label);
  note(`${label}: redirect back with code, state and iss=${params.get('iss')} after ${Date.now() - started} ms in the browser`);
  await transport().finishAuth(params);
  cb.close();
  const client = new Client({ name: 'live-test', version: '1.0.0' });
  await client.connect(transport());
  return { client, provider };
}

const text = (result: unknown) => (result as { content: { text: string }[] }).content[0]!.text;
const tokenRequest = (body: Record<string, string>) => fetch(`${outputs.Issuer}/token`, {
  method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(body),
});

await cognito.send(new AdminCreateUserCommand({
  UserPoolId: outputs.UserPoolId, Username: email, MessageAction: 'SUPPRESS',
  UserAttributes: [{ Name: 'email', Value: email }, { Name: 'email_verified', Value: 'true' }],
}));
await cognito.send(new AdminSetUserPasswordCommand({ UserPoolId: outputs.UserPoolId, Username: email, Password: password, Permanent: true }));
const browser = await chromium.launch();
let failed = false;
try {
  // 1. As Claude Code does: its real Client ID Metadata Document as client_id, a loopback redirect on any port.
  const claude = await connect(browser, { cimd: 'https://claude.ai/oauth/claude-code-client-metadata' }, 'cimd');
  note(`cimd: client_id ${claude.provider.info?.client_id}`);
  note(`cimd: tools ${(await claude.client.listTools()).tools.map((t) => t.name).join(', ')}`);
  note(`cimd: add_note -> ${text(await claude.client.callTool({ name: 'add_note', arguments: { text: 'Book the train to Lisbon' } }))}`);
  note(`cimd: list_notes ->\n${text(await claude.client.callTool({ name: 'list_notes', arguments: {} }))}`);
  writeFileSync(`${out}/cimd-exchanges.txt`, exchanges.splice(0).join('\n\n'));

  // 2. Dynamic Client Registration, as clients without a metadata document do.
  const dcr = await connect(browser, {}, 'dcr');
  note(`dcr: registered client_id ${dcr.provider.info?.client_id}`);
  note(`dcr: list_notes ->\n${text(await dcr.client.callTool({ name: 'list_notes', arguments: {} }))}`);
  writeFileSync(`${out}/dcr-exchanges.txt`, exchanges.splice(0).join('\n\n'));

  // 3. Refresh, then reuse of the spent refresh token after the grace period: the grant ends.
  const clientId = String(dcr.provider.info!.client_id);
  const spent = dcr.provider.saved!.refresh_token!;
  const refreshed = await tokenRequest({ grant_type: 'refresh_token', client_id: clientId, refresh_token: spent });
  const next = (await refreshed.json()) as { access_token: string; refresh_token: string };
  note(`refresh: ${refreshed.status}, new refresh token ${next.refresh_token !== spent ? 'differs' : 'IS THE SAME'}`);
  const retry = await tokenRequest({ grant_type: 'refresh_token', client_id: clientId, refresh_token: spent });
  note(`refresh: same token again at once -> ${retry.status} ${await retry.text()}`);
  const stillOk = await fetch(mcpUrl, { method: 'POST', headers: { authorization: `Bearer ${next.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }) });
  note(`refresh: new access token still works within the grace period -> ${stillOk.status}`);
  await new Promise((r) => setTimeout(r, 11_000));
  const replay = await tokenRequest({ grant_type: 'refresh_token', client_id: clientId, refresh_token: spent });
  note(`reuse: spent refresh token 11 s later -> ${replay.status} ${await replay.text()}`);
  const after = await fetch(mcpUrl, { method: 'POST', headers: { authorization: `Bearer ${next.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }) });
  note(`reuse: the newest access token from that grant -> ${after.status}\n  WWW-Authenticate: ${after.headers.get('www-authenticate')}`);

  // 4. Read-only approval, then a write: 403 insufficient_scope naming the scope to ask for.
  const readOnly = await connect(browser, { scope: 'notes:read' }, 'readonly');
  note(`readonly: granted scope ${readOnly.provider.saved?.scope}`);
  const write = await fetch(mcpUrl, { method: 'POST', headers: { authorization: `Bearer ${readOnly.provider.saved!.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'add_note', arguments: { text: 'hi' } } }) });
  note(`readonly: add_note -> ${write.status}\n  WWW-Authenticate: ${write.headers.get('www-authenticate')}`);
  writeFileSync(`${out}/readonly-exchanges.txt`, exchanges.splice(0).join('\n\n'));

  // 5. The user is disabled in Cognito: the next refresh is refused and the grant ends.
  const readOnlyClient = String(readOnly.provider.info!.client_id);
  const beforeDisable = await tokenRequest({ grant_type: 'refresh_token', client_id: readOnlyClient, refresh_token: readOnly.provider.saved!.refresh_token! });
  const active = (await beforeDisable.json()) as { refresh_token: string };
  note(`disable: refresh while the user is enabled -> ${beforeDisable.status}`);
  await cognito.send(new AdminDisableUserCommand({ UserPoolId: outputs.UserPoolId, Username: email }));
  const disabled = await tokenRequest({ grant_type: 'refresh_token', client_id: readOnlyClient, refresh_token: active.refresh_token });
  note(`disable: refresh after AdminDisableUser -> ${disabled.status} ${await disabled.text()}`);
} catch (error) {
  failed = true;
  note(`FAILED: ${error instanceof Error ? error.stack : String(error)}`);
} finally {
  await browser.close();
  await cognito.send(new AdminDeleteUserCommand({ UserPoolId: outputs.UserPoolId, Username: email }));
  writeFileSync(`${out}/summary.txt`, log.join('\n'));
}
process.exit(failed ? 1 : 0);
