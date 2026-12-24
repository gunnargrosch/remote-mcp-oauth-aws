/**
 * Schemes a redirect may never use, even though they parse like an app's own scheme. This list is the check: any other scheme is
 * accepted as an app's, because `new URL` already refuses anything that isn't valid scheme syntax.
 */
const FORBIDDEN_SCHEMES = new Set(['javascript:', 'data:', 'file:', 'vbscript:', 'about:', 'blob:', 'ftp:', 'ws:', 'wss:', 'chrome:', 'view-source:']);

export const isLoopbackHost = (host: string) => host === '127.0.0.1' || host === '[::1]' || host === 'localhost';

/**
 * Which redirect URIs a client may register (MCP authorization, Communication Security): `https`, `http` on a loopback address only
 * (for desktop and CLI clients), or an app's own scheme (`cursor://`, `vscode://`). Never a fragment. App schemes don't need a dot
 * (RFC 8252 section 7.1 recommends one), because MCP clients use dotless ones; the consent page names the app either way.
 */
export function redirectUriProblem(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'is not a URL';
  }
  if (url.hash) return 'has a fragment';
  if (url.protocol === 'http:') {
    if (!isLoopbackHost(url.hostname)) return 'uses http on a host that is not loopback';
  } else if (url.protocol !== 'https:' && FORBIDDEN_SCHEMES.has(url.protocol)) {
    return `uses ${url.protocol}`;
  }
  if (url.username || url.password) return 'has credentials';
  return null;
}

/**
 * Exact match, as OAuth 2.1 requires, with one exception from RFC 8252 7.3: for `http` loopback redirects the port may differ,
 * because native clients listen on whatever port is free when they start.
 */
export function redirectMatches(registered: string[], presented: string): boolean {
  if (registered.includes(presented)) return true;
  let p: URL;
  try {
    p = new URL(presented);
  } catch {
    return false;
  }
  if (p.protocol !== 'http:' || !isLoopbackHost(p.hostname)) return false;
  return registered.some((r) => {
    const u = new URL(r);
    return u.protocol === 'http:' && u.hostname === p.hostname && u.pathname === p.pathname && u.search === p.search;
  });
}

/** True when every redirect URI is on the user's own machine, which any app there could claim. The consent page warns then. */
export const onlyLoopback = (uris: string[]) =>
  uris.length > 0 && uris.every((u) => { const url = new URL(u); return url.protocol === 'http:' && isLoopbackHost(url.hostname); });
