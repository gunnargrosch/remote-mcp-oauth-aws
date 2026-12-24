import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda';
import { createApp } from './app.js';
import { notThroughCloudFront, toRequest, toResult } from './http.js';
import { configFrom } from './config.js';
import { safeGet } from './oauth/safeFetch.js';
import { cognitoSignIn } from './signin/cognito.js';
import { KmsSigner } from './signer/kms.js';
import { DynamoStore } from './store/dynamo.js';

const env = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable ${name}`);
  return value;
};

const config = configFrom(env('ISSUER'), Number(env('GRANT_DAYS')));
const originSecret = env('ORIGIN_SECRET');

const app = createApp({
  config,
  store: new DynamoStore(env('TABLE_NAME')),
  signer: new KmsSigner(env('SIGNING_KEY_ID')),
  // Replace this to use your own users (src/signin/types.ts).
  signIn: cognitoSignIn({
    region: env('AWS_REGION'), userPoolId: env('USER_POOL_ID'), clientId: env('USER_POOL_CLIENT_ID'), domain: env('USER_POOL_DOMAIN'),
  }),
  fetchDocument: safeGet(),
});

export async function handler(event: APIGatewayProxyEventV2): Promise<APIGatewayProxyStructuredResultV2> {
  const request = toRequest(event, config.issuer, originSecret);
  if (!request) return notThroughCloudFront;
  return toResult(await app.fetch(request));
}
