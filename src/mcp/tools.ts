import { McpServer, requireScopes } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { Store } from '../store/types.js';
import type { McpUser } from './verifier.js';

/**
 * The sample tools: a small notes store per user. Swap them for your own. Each tool names the scope it needs; a token without it
 * gets a 403 `insufficient_scope` challenge from the SDK, and the client can ask the user for more (step-up authorization).
 */
export function buildMcpServer(store: Store, user: McpUser): McpServer {
  const server = new McpServer({ name: 'remote-mcp-oauth-aws', version: '1.0.0' });

  server.registerTool('list_notes', {
    title: 'List notes',
    description: 'Lists your most recent notes, newest first.',
    inputSchema: z.object({ limit: z.number().int().min(1).max(50).default(10).describe('How many notes to return') }),
    annotations: { readOnlyHint: true },
    scopeChallenge: requireScopes('notes:read'),
  }, async ({ limit }) => {
    const notes = await store.listNotes(user.userId, limit);
    const text = notes.length
      ? notes.map((n) => `- ${new Date(n.createdAt * 1000).toISOString().slice(0, 16).replace('T', ' ')}: ${n.text}`).join('\n')
      : 'No notes yet.';
    return { content: [{ type: 'text', text }] };
  });

  server.registerTool('add_note', {
    title: 'Add a note',
    description: 'Saves a short note for you.',
    inputSchema: z.object({ text: z.string().min(1).max(2000).describe('The note') }),
    scopeChallenge: requireScopes('notes:write'),
  }, async ({ text }) => {
    const note = await store.addNote(user.userId, text);
    return { content: [{ type: 'text', text: `Saved note ${note.id}.` }] };
  });

  return server;
}
