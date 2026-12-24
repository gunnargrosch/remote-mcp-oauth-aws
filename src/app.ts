import type { Config } from './config.js';
import { mcpRoute } from './mcp/route.js';
import { clientResolver } from './oauth/clients.js';
import { errorPage, PAGE_HEADERS } from './oauth/pages.js';
import type { DocumentFetcher } from './oauth/safeFetch.js';
import { authorizationServer } from './oauth/server.js';
import type { SignIn } from './signin/types.js';
import type { Signer } from './signer/types.js';
import type { Store } from './store/types.js';

export interface AppDeps {
  config: Config;
  store: Store;
  signer: Signer;
  signIn: SignIn;
  fetchDocument: DocumentFetcher;
  now?: () => number;
  log?: (event: string, data?: Record<string, unknown>) => void;
}

/**
 * The longest string a log event keeps. Some logged values come from the caller as sent (the `client_id` of a refused token request,
 * a metadata document URL), a request body can be megabytes, and CloudWatch charges for every byte it takes in.
 */
export const LOG_VALUE_MAX = 200;

function capLogValues(data: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(data).map(([key, value]) =>
    [key, typeof value === 'string' && value.length > LOG_VALUE_MAX ? `${value.slice(0, LOG_VALUE_MAX)}… (${value.length} characters)` : value]));
}

/**
 * The whole server as one web-standard handler: `Request` in, `Response` out. The Lambda function wraps it (src/lambda.ts) and the
 * tests call it directly, so the same code runs in both.
 */
export function createApp(deps: AppDeps) {
  const now = deps.now ?? (() => Math.floor(Date.now() / 1000));
  const write = deps.log ?? ((event, data) => console.log(JSON.stringify({ event, ...data })));
  const log = (event: string, data?: Record<string, unknown>) => write(event, data && capLogValues(data));
  const auth = authorizationServer({ ...deps, now, log, resolveClient: clientResolver(deps.store, deps.fetchDocument, now, log) });
  const mcp = mcpRoute(deps.config, deps.signer, deps.store, now);

  const routes: Record<string, (request: Request) => Promise<Response> | Response> = {
    'GET /.well-known/oauth-protected-resource/mcp': mcp.metadata,
    'GET /.well-known/oauth-protected-resource': mcp.metadata,
    'GET /.well-known/oauth-authorization-server': auth.metadata,
    'GET /jwks.json': auth.jwks,
    'POST /register': auth.register,
    'GET /authorize': auth.authorize,
    'GET /callback': auth.callback,
    'POST /consent': auth.consent,
    'POST /token': auth.token,
    'POST /mcp': mcp.handle,
    'GET /mcp': mcp.handle,
    'DELETE /mcp': mcp.handle,
  };

  return {
    async fetch(request: Request): Promise<Response> {
      const { pathname } = new URL(request.url);
      const route = routes[`${request.method} ${pathname.replace(/\/+$/, '') || '/'}`];
      if (!route) return Response.json({ error: 'not_found' }, { status: 404 });
      try {
        return await route(request);
      } catch (error) {
        log('unhandled_error', { path: pathname, error: error instanceof Error ? error.message : String(error) });
        return pathname === '/callback' || pathname === '/authorize' || pathname === '/consent'
          ? new Response(errorPage('Something went wrong on the server.'), { status: 500, headers: PAGE_HEADERS })
          : Response.json({ error: 'server_error' }, { status: 500 });
      }
    },
  };
}
