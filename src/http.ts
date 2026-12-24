import { timingSafeEqual } from 'node:crypto';
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';

/** Headers CloudFront adds. They're read here and never passed on, so the app can't mistake a caller's copy for CloudFront's. */
const ORIGIN_SECRET_HEADER = 'x-origin-verify';
const VIEWER_IP_HEADER = 'x-viewer-ip';

const sameSecret = (a: string, b: string) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

/**
 * API Gateway HTTP API (payload format 2.0) to a web `Request`, or null when the request didn't come through CloudFront: only
 * CloudFront knows `originSecret`, so a call to the execute-api URL directly is refused.
 */
export function toRequest(event: APIGatewayProxyEventV2, issuer: string, originSecret: string): Request | null {
  const headers = new Headers();
  for (const [k, v] of Object.entries(event.headers ?? {})) if (v !== undefined) headers.set(k, v);
  if (event.cookies?.length) headers.set('cookie', event.cookies.join('; '));

  if (!sameSecret(headers.get(ORIGIN_SECRET_HEADER) ?? '', originSecret)) return null;
  // The caller's address, for the registration rate limit. Set by the CloudFront function, which replaces any copy the caller sent.
  const viewerIp = headers.get(VIEWER_IP_HEADER) ?? event.requestContext.http.sourceIp;
  headers.delete(ORIGIN_SECRET_HEADER);
  headers.delete(VIEWER_IP_HEADER);
  headers.set('x-client-ip', viewerIp);

  const method = event.requestContext.http.method;
  const body = method === 'GET' || method === 'HEAD' || !event.body ? undefined : event.isBase64Encoded ? Buffer.from(event.body, 'base64') : event.body;
  // The issuer is the public (CloudFront) address; the path and query are as the caller sent them.
  return new Request(`${issuer}${event.rawPath}${event.rawQueryString ? `?${event.rawQueryString}` : ''}`, { method, headers, body });
}

/** A web `Response` back to API Gateway. Set-Cookie goes in `cookies`: payload 2.0 drops repeated headers otherwise. */
export async function toResult(response: Response): Promise<APIGatewayProxyStructuredResultV2> {
  const headers: Record<string, string> = {};
  response.headers.forEach((value, key) => { if (key !== 'set-cookie') headers[key] = value; });
  const cookies = response.headers.getSetCookie();
  return { statusCode: response.status, headers, body: await response.text(), ...(cookies.length ? { cookies } : {}) };
}

/** What a direct call to the execute-api URL gets. */
export const notThroughCloudFront: APIGatewayProxyStructuredResultV2 = {
  statusCode: 403,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  body: JSON.stringify({ error: 'forbidden', error_description: 'Use the CloudFront address' }),
};
