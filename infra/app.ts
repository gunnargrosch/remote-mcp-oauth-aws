import { App } from 'aws-cdk-lib';
import { RemoteMcpStack } from './stack.js';
import { WafStack } from './waf.js';

const app = new App();
const account = process.env['CDK_DEFAULT_ACCOUNT'];
const region = process.env['CDK_DEFAULT_REGION'];

// The Cognito login domain prefix must be unique in the region. The account id keeps it unique without you choosing one;
// pass `-c domainPrefix=my-name` to pick your own.
const domainPrefix = app.node.tryGetContext('domainPrefix') ?? `mcp-oauth-${account ?? 'local'}`;
const flag = (name: string) => String(app.node.tryGetContext(name) ?? 'false') === 'true';
const number = (name: string, fallback?: number) => {
  const value = app.node.tryGetContext(name);
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) throw new Error(`-c ${name} must be a positive number, not ${value}`);
  return n;
};
// How long one sign-in lasts at most: `-c grantDays=30`. Require an authenticator app at sign-in: `-c mfa=true`.
// Reserve Lambda concurrency for the server: `-c reservedConcurrency=20` (the account needs at least 10 left unreserved).
const grantDays = number('grantDays', 90)!;
const reservedConcurrency = number('reservedConcurrency');

// AWS WAF is off by default because a web ACL costs money every month, used or not. Turn it on with `-c waf=true`, and set the
// limit per caller address on the sign-in endpoints with `-c wafLimit=100` (requests per five minutes, at least 10). The web ACL
// lives in us-east-1, so that Region must be bootstrapped too: `npx cdk bootstrap aws://ACCOUNT/us-east-1`.
const wafOn = flag('waf');
const waf = wafOn
  ? new WafStack(app, 'RemoteMcpOauthWaf', {
    env: { ...(account ? { account } : {}), region: 'us-east-1' },
    crossRegionReferences: true,
    requestsPerFiveMinutes: number('wafLimit', 100)!,
    description: 'AWS WAF for the remote MCP server (github.com/gunnargrosch/remote-mcp-oauth-aws)',
  })
  : undefined;

new RemoteMcpStack(app, 'RemoteMcpOauth', {
  ...(account && region ? { env: { account, region } } : {}),
  ...(waf ? { crossRegionReferences: true, webAclArn: waf.webAclArn } : {}),
  domainPrefix,
  grantDays,
  mfa: flag('mfa'),
  ...(reservedConcurrency ? { reservedConcurrency } : {}),
  description: 'Remote MCP server on AWS with OAuth 2.1 (github.com/gunnargrosch/remote-mcp-oauth-aws)',
});
