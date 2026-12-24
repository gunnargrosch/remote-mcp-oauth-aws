import { lookup as dnsLookup, type LookupAddress } from 'node:dns';
import { request } from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';

/**
 * Ranges a fetch on a client's behalf must never reach: private networks, loopback, link-local (the EC2 metadata service), multicast,
 * and the IPv6 transition ranges (6to4 `2002::/16` and its relay `192.88.99.0/24`, Teredo `2001::/32`), which carry an IPv4 address
 * inside an IPv6 one and are no place for a client's metadata document.
 */
const blocked = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) blocked.addSubnet(net, prefix, 'ipv4');
for (const [net, prefix] of [
  ['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['64:ff9b::', 96], ['2001::', 32], ['2001:db8::', 32], ['2002::', 16],
] as const) {
  blocked.addSubnet(net, prefix, 'ipv6');
}

export function isPublicAddress(address: string): boolean {
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address)?.[1];
  if (mapped) return isPublicAddress(mapped);
  const family = isIP(address);
  if (family === 0) return false;
  return !blocked.check(address, family === 4 ? 'ipv4' : 'ipv6');
}

/**
 * DNS lookup that refuses non-public addresses. It runs at connect time, inside the HTTPS request, so the address checked is the
 * address connected to: a name that resolves to a public address once and to 127.0.0.1 the next time (DNS rebinding) gets nowhere.
 */
const publicOnlyLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (error, addresses: LookupAddress[]) => {
    if (error) return callback(error, '', 0);
    const bad = addresses.find((a) => !isPublicAddress(a.address));
    if (bad || addresses.length === 0) return callback(new Error(`${hostname} resolves to a non-public address`), '', 0);
    if (options.all) return (callback as unknown as (e: null, a: LookupAddress[]) => void)(null, addresses);
    callback(null, addresses[0]!.address, addresses[0]!.family);
  });
};

/** Some hosts refuse requests without a User-Agent: kiro.dev answers 403 to one, which breaks sign-in for Kiro. */
const USER_AGENT = 'remote-mcp-oauth-aws/1.0 (OAuth client metadata fetch)';

export interface FetchedDocument {
  body: string;
  cacheControl: string | null;
}
export type DocumentFetcher = (url: URL) => Promise<FetchedDocument>;

/**
 * GET over https to a public address, no redirects, at most `maxBytes`, finished within `timeoutMs` in total. The socket timeout
 * alone isn't enough: it only fires when the connection goes quiet, so a server sending a byte every few seconds would hold the
 * Lambda function until its own timeout.
 */
export function safeGet({ maxBytes = 5 * 1024, timeoutMs = 3000 } = {}): DocumentFetcher {
  return (url) => new Promise((resolve, reject) => {
    if (url.protocol !== 'https:') return reject(new Error('Only https'));
    if (isIP(url.hostname.replace(/^\[|\]$/g, '')) && !isPublicAddress(url.hostname.replace(/^\[|\]$/g, ''))) return reject(new Error('Non-public address'));
    const req = request(url, { method: 'GET', lookup: publicOnlyLookup, timeout: timeoutMs, headers: { accept: 'application/json', 'user-agent': USER_AGENT } }, (res) => {
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode}`));
      }
      let size = 0;
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > maxBytes) return req.destroy(new Error(`Larger than ${maxBytes} bytes`));
        chunks.push(chunk);
      });
      res.on('end', () => resolve({ body: Buffer.concat(chunks).toString('utf8'), cacheControl: res.headers['cache-control'] ?? null }));
      res.on('error', reject);
    });
    const deadline = setTimeout(() => req.destroy(new Error('Timed out')), timeoutMs);
    req.on('close', () => clearTimeout(deadline));
    req.on('timeout', () => req.destroy(new Error('Timed out')));
    req.on('error', reject);
    req.end();
  });
}
