import { AdminGetUserCommand, CognitoIdentityProviderClient, UserNotFoundException } from '@aws-sdk/client-cognito-identity-provider';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { pkcePair } from '../oauth/crypto.js';
import { SignInDenied, type SignIn } from './types.js';

export interface CognitoSignInOptions {
  region: string;
  userPoolId: string;
  /** A public app client (no secret) with the authorization code grant, PKCE and `${issuer}/callback` as its callback URL. */
  clientId: string;
  /** The user pool domain, such as `https://my-prefix.auth.eu-west-1.amazoncognito.com`. */
  domain: string;
}

/**
 * Amazon Cognito's managed login as the sign-in step. The template is an OAuth client of Cognito here (authorization code with PKCE),
 * and only takes the user's `sub` from the ID token. Cognito can't be the MCP authorization server itself: it has no Client ID
 * Metadata Documents, no Dynamic Client Registration and no resource indicators.
 */
export function cognitoSignIn(options: CognitoSignInOptions, cognito = new CognitoIdentityProviderClient({ region: options.region })): SignIn {
  const issuer = `https://cognito-idp.${options.region}.amazonaws.com/${options.userPoolId}`;
  const jwks = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`));

  return {
    async start({ requestId, callbackUrl }) {
      const { verifier, challenge } = pkcePair();
      const url = new URL('/oauth2/authorize', options.domain);
      url.search = new URLSearchParams({
        response_type: 'code', client_id: options.clientId, redirect_uri: callbackUrl, scope: 'openid email',
        state: requestId, code_challenge: challenge, code_challenge_method: 'S256',
      }).toString();
      return { redirectTo: url.href, keep: { cognitoVerifier: verifier } };
    },

    requestIdFrom: (query) => query.get('state'),

    async finish({ query, callbackUrl, kept }) {
      if (query.get('error')) throw new SignInDenied(query.get('error_description') ?? query.get('error') ?? 'Sign-in failed');
      const code = query.get('code');
      if (!code || !kept['cognitoVerifier']) throw new SignInDenied('Sign-in did not return a code');
      const res = await fetch(new URL('/oauth2/token', options.domain), {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code', client_id: options.clientId, code, redirect_uri: callbackUrl, code_verifier: kept['cognitoVerifier'],
        }),
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) throw new SignInDenied(`Cognito token request failed (${res.status})`);
      const { id_token: idToken } = (await res.json()) as { id_token?: string };
      if (!idToken) throw new SignInDenied('Cognito returned no ID token');
      const { payload } = await jwtVerify(idToken, jwks, { issuer, audience: options.clientId, algorithms: ['RS256'] }); // Cognito signs with RS256
      if (payload['token_use'] !== 'id' || typeof payload.sub !== 'string') throw new SignInDenied('Not a Cognito ID token');
      const email = typeof payload['email'] === 'string' ? payload['email'] : undefined;
      return email ? { userId: payload.sub, name: email } : { userId: payload.sub };
    },

    /** Disabled, deleted, or waiting for a password reset: no more tokens. The `sub` works as the username in a user pool. */
    async isActive(userId) {
      try {
        const user = await cognito.send(new AdminGetUserCommand({ UserPoolId: options.userPoolId, Username: userId }));
        return user.Enabled === true && user.UserStatus !== 'RESET_REQUIRED';
      } catch (error) {
        if (error instanceof UserNotFoundException) return false;
        throw error;
      }
    },
  };
}
