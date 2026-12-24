import { randomBytes } from 'node:crypto';
import { AdminCreateUserCommand, AdminSetUserPasswordCommand, CognitoIdentityProviderClient } from '@aws-sdk/client-cognito-identity-provider';
import { stackOutputs } from './outputs.js';

/**
 * Adds a user with a temporary password. The managed login asks them to choose their own at first sign-in, so the printed password
 * stops working as soon as they've used it.
 *
 *   npm run add-user -- you@example.com
 */
const email = process.argv[2];
if (!email || !email.includes('@')) {
  console.error('Usage: npm run add-user -- you@example.com');
  process.exit(1);
}

const { UserPoolId } = await stackOutputs();
const cognito = new CognitoIdentityProviderClient({});
// Cognito's default policy wants upper and lower case, a number and a symbol.
const password = `${randomBytes(12).toString('base64url')}aA1!`;

await cognito.send(new AdminCreateUserCommand({
  UserPoolId, Username: email, MessageAction: 'SUPPRESS',
  UserAttributes: [{ Name: 'email', Value: email }, { Name: 'email_verified', Value: 'true' }],
}));
await cognito.send(new AdminSetUserPasswordCommand({ UserPoolId, Username: email, Password: password, Permanent: false }));

console.log(`Added ${email}`);
console.log(`Temporary password: ${password}`);
console.log('Sign in with it once; Cognito then asks for a new password.');
