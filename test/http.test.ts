import type { APIGatewayProxyEventV2 } from 'aws-lambda';
import { describe, expect, it } from 'vitest';
import { toRequest, toResult } from '../src/http.js';

const ISSUER = 'https://d111111abcdef8.cloudfront.net';
const SECRET = 'origin-secret-from-cloudfront';

const event = (headers: Record<string, string | undefined> = {}): APIGatewayProxyEventV2 => ({
  version: '2.0', routeKey: 'POST /consent', rawPath: '/consent', rawQueryString: 'a=1&scope=notes%3Aread%20notes%3Awrite',
  headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-origin-verify': SECRET, 'x-viewer-ip': '198.51.100.7', 'x-client-ip': '1.2.3.4', ...headers },
  cookies: ['mcp_consent=abc', 'other=1'],
  requestContext: { domainName: 'abc123.execute-api.eu-west-1.amazonaws.com', http: { method: 'POST', sourceIp: '130.176.0.1', path: '/consent', protocol: 'HTTP/1.1', userAgent: 'x' } } as never,
  body: Buffer.from('request=r1&decision=approve').toString('base64'), isBase64Encoded: true,
});

describe('the API Gateway adapter', () => {
  it('should rebuild the request on the public address with its cookies, query and body', async () => {
    const req = toRequest(event(), ISSUER, SECRET)!;
    expect(req.url).toBe(`${ISSUER}/consent?a=1&scope=notes%3Aread%20notes%3Awrite`);
    expect(new URL(req.url).searchParams.get('scope')).toBe('notes:read notes:write');
    expect(req.headers.get('cookie')).toBe('mcp_consent=abc; other=1');
    expect(await req.text()).toBe('request=r1&decision=approve');
  });

  it('should take the caller address from the CloudFront header only, and not pass CloudFront headers on', () => {
    const req = toRequest(event(), ISSUER, SECRET)!;
    expect(req.headers.get('x-client-ip')).toBe('198.51.100.7');
    expect(req.headers.get('x-origin-verify')).toBeNull();
    expect(req.headers.get('x-viewer-ip')).toBeNull();
  });

  it('should refuse a request without the origin secret, so the execute-api URL is no way around CloudFront', () => {
    expect(toRequest(event({ 'x-origin-verify': undefined }), ISSUER, SECRET)).toBeNull();
    expect(toRequest(event({ 'x-origin-verify': 'wrong' }), ISSUER, SECRET)).toBeNull();
  });

  it('should return every Set-Cookie in cookies', async () => {
    const res = new Response('ok', { status: 303, headers: [['location', '/x'], ['set-cookie', 'a=1'], ['set-cookie', 'b=2']] });
    expect(await toResult(res)).toEqual({ statusCode: 303, headers: { 'content-type': 'text/plain;charset=UTF-8', location: '/x' }, body: 'ok', cookies: ['a=1', 'b=2'] });
  });
});
