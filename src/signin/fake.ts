import type { SignIn } from './types.js';

/**
 * Signs everyone in as `user` without asking. Tests and local runs only: `src/lambda.ts` never uses it, so it can't reach a deployed
 * stack. It shows the smallest working `SignIn`.
 */
export function fakeSignIn(user = { userId: 'user-1', name: 'Test User' }): SignIn {
  return {
    async start({ requestId, callbackUrl }) {
      const url = new URL(callbackUrl);
      url.searchParams.set('state', requestId);
      return { redirectTo: url.href };
    },
    requestIdFrom: (query) => query.get('state'),
    async finish() {
      return user;
    },
  };
}
