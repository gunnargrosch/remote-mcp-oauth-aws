import { z } from 'zod';
import { LIMITS } from '../config.js';
import type { DocumentFetcher } from './safeFetch.js';
import { redirectUriProblem } from './redirect.js';
import type { ClientRecord, Store } from '../store/types.js';

/**
 * A client name is chosen by whoever registers it, so it's cleaned up and shown as self-asserted. Control characters and Unicode
 * format characters go: zero-width characters and direction overrides could make a name look like another one on the consent page.
 */
export const cleanName = (name: string) => name.replace(/[\p{Cc}\p{Cf}]/gu, '').trim().slice(0, 100);

const redirectUris = z.array(z.string().max(2000)).min(1).max(10).superRefine((uris, ctx) => {
  for (const uri of uris) {
    const problem = redirectUriProblem(uri);
    if (problem) ctx.addIssue({ code: 'custom', message: `redirect_uri ${problem}: ${uri}` });
  }
});

const metadataDocument = z.object({
  client_id: z.string(),
  client_name: z.string().min(1),
  redirect_uris: redirectUris,
  token_endpoint_auth_method: z.literal('none').optional(),
  grant_types: z.array(z.string()).optional(),
  response_types: z.array(z.string()).optional(),
}).loose();

export class ClientError extends Error {}

/** A `client_id` is a metadata document URL when it is https with a path (MCP authorization, Client Registration). */
export function metadataDocumentUrl(clientId: string): URL | null {
  if (!clientId.startsWith('https://')) return null;
  try {
    const url = new URL(clientId);
    if (url.pathname === '/' || url.hash || url.username || url.password) return null;
    return url;
  } catch {
    return null;
  }
}

/** How long a fetched document may be reused: the document's `max-age`, between one minute and one hour, else five minutes. */
function cacheSeconds(cacheControl: string | null): number {
  if (cacheControl && /no-store|no-cache/i.test(cacheControl)) return 60;
  const maxAge = Number(/max-age=(\d+)/i.exec(cacheControl ?? '')?.[1]);
  return Number.isFinite(maxAge) ? Math.min(Math.max(maxAge, 60), 3600) : 300;
}

/**
 * Finds the client for a `client_id`. A URL is resolved as a Client ID Metadata Document: fetched (through the SSRF-safe fetcher),
 * checked (its `client_id` must equal the URL exactly), and cached per Lambda container. Anything else is a client registered
 * through Dynamic Client Registration.
 */
export function clientResolver(
  store: Store, fetchDocument: DocumentFetcher, now: () => number, log: (event: string, data?: Record<string, unknown>) => void = () => undefined,
) {
  const cache = new Map<string, { client: ClientRecord; until: number }>();
  const failed = new Map<string, number>();

  return async function resolveClient(clientId: string): Promise<ClientRecord> {
    const url = metadataDocumentUrl(clientId);
    if (!url) {
      const client = await store.getClient(clientId);
      if (!client) throw new ClientError('Unknown client_id');
      return client;
    }
    const cached = cache.get(clientId);
    if (cached && cached.until > now()) return cached.client;
    // The error page doesn't say why a fetch failed: that would let anyone use this server to probe which hosts and ports answer.
    const unreachable = new ClientError("Could not fetch the app's client metadata document.");
    if ((failed.get(clientId) ?? 0) > now()) throw unreachable;

    let doc;
    try {
      doc = await fetchDocument(url);
    } catch (error) {
      log('client_metadata_fetch_failed', { clientId, error: error instanceof Error ? error.message : String(error) });
      failed.set(clientId, now() + LIMITS.failedDocumentSeconds);
      if (failed.size > 500) failed.delete(failed.keys().next().value!);
      throw unreachable;
    }
    let parsed;
    try {
      parsed = metadataDocument.parse(JSON.parse(doc.body));
    } catch {
      throw new ClientError('The client metadata document is not valid');
    }
    if (parsed.client_id !== clientId) throw new ClientError('The client metadata document has a different client_id');
    const client: ClientRecord = { clientId, clientName: cleanName(parsed.client_name), redirectUris: parsed.redirect_uris, source: 'cimd', createdAt: now() };
    cache.set(clientId, { client, until: now() + cacheSeconds(doc.cacheControl) });
    if (cache.size > 500) cache.delete(cache.keys().next().value!);
    return client;
  };
}

/** RFC 7591 request body. Public clients only: the server always answers `token_endpoint_auth_method: none`. */
export const registrationRequest = z.object({
  redirect_uris: redirectUris,
  client_name: z.string().max(500).optional(),
  grant_types: z.array(z.enum(['authorization_code', 'refresh_token'])).optional(),
  response_types: z.array(z.literal('code')).optional(),
  token_endpoint_auth_method: z.string().optional(),
  scope: z.string().optional(),
}).loose();
