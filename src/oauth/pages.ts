import { SCOPES } from '../config.js';
import type { AuthRequest } from '../store/types.js';
import { onlyLoopback } from './redirect.js';

const escape = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

/** No scripts, nothing from elsewhere, and no framing: a consent page inside someone else's frame is a clickjacking target. */
export const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
};

const layout = (title: string, body: string) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#1f2225}
h1{font-size:1.4rem}ul{padding-left:1.2rem}.muted{color:#5c6369}.warn{border-left:4px solid #c4314b;padding:.5rem .8rem;background:#fbeef0}
form{display:flex;gap:.75rem;margin-top:1.5rem}button{font:inherit;padding:.6rem 1.2rem;border-radius:6px;border:1px solid #1f2225;background:#fff;cursor:pointer}
button[value=approve]{background:#1f2225;color:#fff}code{font-size:.9em}
</style></head><body>${body}</body></html>`;

export function consentPage(request: AuthRequest & { userId: string; csrf: string }, redirectHost: string): string {
  const scopes = request.scopes.map((s) => `<li>${escape(SCOPES[s as keyof typeof SCOPES] ?? s)} <span class="muted">(<code>${escape(s)}</code>)</span></li>`).join('');
  // MCP security considerations: always show where the code goes, and warn when that is only "this computer".
  const loopback = onlyLoopback([request.redirectUri])
    ? `<p class="warn">This app receives the sign-in on your own computer (<code>${escape(redirectHost)}</code>). Only continue if you just started it.</p>`
    : '';
  const who = request.source === 'cimd'
    ? `<p class="muted">Identified by <code>${escape(new URL(request.clientId).host)}</code>.</p>`
    : `<p class="muted">The app named itself. It sends you back to <code>${escape(redirectHost)}</code>.</p>`;
  return layout('Allow access?', `
<h1>Allow <strong>${escape(request.clientName)}</strong> to use your account?</h1>
${who}
${loopback}
<p>Signed in as ${escape(request.userName ?? request.userId)}. It will be able to:</p>
<ul>${scopes}</ul>
<form method="post" action="/consent">
<input type="hidden" name="request" value="${escape(request.id)}">
<input type="hidden" name="csrf" value="${escape(request.csrf)}">
<button type="submit" name="decision" value="approve">Allow</button>
<button type="submit" name="decision" value="deny">Cancel</button>
</form>`);
}

export function errorPage(message: string): string {
  return layout('Sign-in failed', `<h1>That didn't work</h1><p>${escape(message)}</p><p class="muted">Close this tab and try connecting again from your app.</p>`);
}
