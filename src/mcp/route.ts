import { createMcpHandler, originValidationResponse, requireBearerAuth } from '@modelcontextprotocol/server';
import { SCOPES, type Config } from '../config.js';
import type { Signer } from '../signer/types.js';
import type { Store } from '../store/types.js';
import { buildMcpServer } from './tools.js';
import { tokenVerifier, type McpUser } from './verifier.js';

/** RFC 9728, path-aware: the MCP endpoint `/mcp` has its metadata at `/.well-known/oauth-protected-resource/mcp`. */
export const protectedResourceMetadataUrl = (config: Config) => `${config.issuer}/.well-known/oauth-protected-resource/mcp`;

/**
 * The MCP endpoint. API Gateway's JWT authorizer can't sit in front of it: a refused request has to come back with the
 * `WWW-Authenticate` challenge that tells the client where to sign in, and the authorizer answers a bare 401. So the token is
 * checked here, with the SDK's `requireBearerAuth`, which writes those challenges.
 */
export function mcpRoute(config: Config, signer: Signer, store: Store, now: () => number) {
  const handler = createMcpHandler((ctx) => {
    const user = (ctx.authInfo?.extra as { user?: McpUser } | undefined)?.user;
    if (!user) throw new Error('MCP request without a verified user');
    return buildMcpServer(store, user);
  });

  const gate = requireBearerAuth({
    verifier: tokenVerifier(config, signer, store, now),
    resourceMetadataUrl: protectedResourceMetadataUrl(config),
    expectedResource: new URL(config.resource),
  });

  // Tells clients which authorization server to use and which scopes to ask for.
  const metadata = {
    resource: config.resource,
    authorization_servers: [config.issuer],
    scopes_supported: Object.keys(SCOPES),
    bearer_methods_supported: ['header'],
    resource_name: 'remote-mcp-oauth-aws',
  };

  return {
    metadata: () => Response.json(metadata, { headers: { 'cache-control': 'max-age=300' } }),

    async handle(request: Request): Promise<Response> {
      // Desktop and CLI clients send no Origin header; browsers always do. With no origins allowed, every browser request is
      // refused, which also stops DNS rebinding attacks from a web page. Browser clients aren't supported: they'd need CORS too.
      const rejected = originValidationResponse(request, []);
      if (rejected) return rejected;
      const auth = await gate(request);
      if (auth instanceof Response) return auth;
      return handler.fetch(request, { authInfo: auth });
    },
  };
}
