import { Client, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';
import { describe, expect, it } from 'vitest';
import { approve, ISSUER, TestClientProvider, testApp, type TestApp } from './helpers.js';

const text = (result: unknown) => ((result as { content: { text: string }[] }).content[0]!.text);

/** Connects the official MCP client SDK to the app, running the browser part with `approve`. */
async function connectedClient(t: TestApp, provider: TestClientProvider) {
  const transport = () => new StreamableHTTPClientTransport(new URL(`${ISSUER}/mcp`), { authProvider: provider, fetch: t.fetch });
  const first = new Client({ name: 'flow-test', version: '1.0.0' });
  await expect(first.connect(transport())).rejects.toThrow(UnauthorizedError);
  expect(provider.authorizationUrl).toBeDefined();
  const { params } = await approve(t, provider.authorizationUrl!);
  const finishing = transport();
  await finishing.finishAuth(params);
  const client = new Client({ name: 'flow-test', version: '1.0.0' });
  await client.connect(transport());
  return client;
}

describe('the MCP client SDK against the server', () => {
  it('should discover the server, register, sign in, and call both tools', async () => {
    // Arrange
    const t = testApp();
    const provider = new TestClientProvider();
    // Act
    const client = await connectedClient(t, provider);
    const tools = await client.listTools();
    const added = await client.callTool({ name: 'add_note', arguments: { text: 'Book the train to Lisbon' } });
    const listed = await client.callTool({ name: 'list_notes', arguments: {} });
    // Assert
    expect(tools.tools.map((tool) => tool.name).sort()).toEqual(['add_note', 'list_notes']);
    expect(text(added)).toMatch(/^Saved note /);
    expect(text(listed)).toContain('Book the train to Lisbon');
    expect(provider.info?.client_id).toMatch(/^mcp_/);
    expect(provider.saved?.refresh_token).toBeTruthy();
    expect(provider.saved?.scope).toBe('notes:read notes:write');
  });

  it('should refresh the access token when it expires and keep working', async () => {
    const t = testApp();
    const provider = new TestClientProvider();
    const client = await connectedClient(t, provider);
    const firstAccess = provider.saved!.access_token;
    // Sixteen minutes later the access token (15 minutes) is expired.
    t.clock.now += 16 * 60;
    const listed = await client.callTool({ name: 'list_notes', arguments: {} });
    expect(text(listed)).toBe('No notes yet.');
    expect(provider.saved!.access_token).not.toBe(firstAccess);
  });

  it("should keep one user's notes from another", async () => {
    const t = testApp();
    t.signInAs('ada');
    const ada = await connectedClient(t, new TestClientProvider());
    await ada.callTool({ name: 'add_note', arguments: { text: 'Ada only' } });
    t.signInAs('bo');
    const bo = await connectedClient(t, new TestClientProvider());
    expect(text(await bo.callTool({ name: 'list_notes', arguments: {} }))).toBe('No notes yet.');
    expect(text(await ada.callTool({ name: 'list_notes', arguments: {} }))).toContain('Ada only');
  });
});
