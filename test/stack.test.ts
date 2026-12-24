import { App } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { describe, expect, it } from 'vitest';
import { RemoteMcpStack, type RemoteMcpStackProps } from '../infra/stack.js';
import { WafStack } from '../infra/waf.js';

const env = { account: '111111111111', region: 'eu-west-1' };
const synth = (props: Partial<RemoteMcpStackProps> = {}) => {
  const app = new App();
  return Template.fromStack(new RemoteMcpStack(app, 'Test', { env, domainPrefix: 'mcp-oauth-test', grantDays: 90, ...props }));
};
// One synth for the default stack: bundling the function takes a moment.
const template = synth();

describe('the default stack', () => {
  it('should forward Authorization through CloudFront with caching off, add the origin secret, and send HSTS', () => {
    const [dist] = Object.values(template.findResources('AWS::CloudFront::Distribution')) as { Properties: { DistributionConfig: Record<string, any> } }[];
    const config = dist!.Properties.DistributionConfig;
    // Managed policies: CachingDisabled and AllViewerExceptHostHeader
    expect(config['DefaultCacheBehavior'].CachePolicyId).toBe('4135ea2d-6df8-44a3-9df3-4b5a84be39ad');
    expect(config['DefaultCacheBehavior'].OriginRequestPolicyId).toBe('b689b0a8-53d0-40ab-baf2-68738e2966ac');
    expect(config['Origins'][0].OriginCustomHeaders.map((h: { HeaderName: string }) => h.HeaderName)).toEqual(['x-origin-verify']);
    expect(config['WebACLId']).toBeUndefined();
    template.hasResourceProperties('AWS::CloudFront::ResponseHeadersPolicy', {
      ResponseHeadersPolicyConfig: { SecurityHeadersConfig: { StrictTransportSecurity: Match.objectLike({ AccessControlMaxAgeSec: 31536000 }) } },
    });
  });

  it('should hide the origin secret from the custom resource logs', () => {
    const [resource] = Object.values(template.findResources('Custom::AWS')) as { Properties: Record<string, unknown> }[];
    expect(JSON.stringify(resource!.Properties)).toContain('logApiResponseData');
  });

  it('should throttle the sign-in routes', () => {
    template.hasResourceProperties('AWS::ApiGatewayV2::Stage', {
      RouteSettings: Match.objectLike({ 'POST /register': { ThrottlingRateLimit: 2, ThrottlingBurstLimit: 5 }, 'POST /token': { ThrottlingRateLimit: 25, ThrottlingBurstLimit: 50 } }),
      AccessLogSettings: Match.objectLike({ Format: Match.stringLikeRegexp('requestId') }),
    });
  });

  it('should let Cognito sign users in only through the managed login, with MFA off and no reserved concurrency', () => {
    template.hasResourceProperties('AWS::Cognito::UserPoolClient', { ExplicitAuthFlows: ['ALLOW_REFRESH_TOKEN_AUTH'] });
    template.hasResourceProperties('AWS::Cognito::UserPool', { MfaConfiguration: Match.absent() });
    template.hasResourceProperties('AWS::Lambda::Function', { FunctionName: 'Test-server', ReservedConcurrentExecutions: Match.absent() });
  });

  it('should give the function only the DynamoDB actions the store uses', () => {
    const policies = Object.values(template.findResources('AWS::IAM::Policy')) as { Properties: { PolicyDocument: { Statement: { Action: string | string[] }[] } } }[];
    const actions = policies.flatMap((p) => p.Properties.PolicyDocument.Statement.flatMap((s) => [s.Action].flat())).filter((a) => a.startsWith('dynamodb:'));
    expect(new Set(actions)).toEqual(new Set(['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:UpdateItem', 'dynamodb:DeleteItem', 'dynamodb:Query']));
  });
});

describe('the options', () => {
  it('should turn on TOTP MFA, reserve concurrency and set the grant lifetime', () => {
    const t = synth({ mfa: true, reservedConcurrency: 20, grantDays: 30 });
    t.hasResourceProperties('AWS::Cognito::UserPool', { MfaConfiguration: 'ON', EnabledMfas: ['SOFTWARE_TOKEN_MFA'] });
    t.hasResourceProperties('AWS::Lambda::Function', {
      FunctionName: 'Test-server', ReservedConcurrentExecutions: 20, Environment: { Variables: Match.objectLike({ GRANT_DAYS: '30' }) },
    });
  });

  it('should put a rate limit per address on the sign-in paths in a us-east-1 web ACL', () => {
    const app = new App();
    const waf = new WafStack(app, 'Waf', { env: { account: env.account, region: 'us-east-1' }, requestsPerFiveMinutes: 100 });
    Template.fromStack(waf).hasResourceProperties('AWS::WAFv2::WebACL', {
      Scope: 'CLOUDFRONT',
      Rules: [Match.objectLike({ Statement: { RateBasedStatement: Match.objectLike({ Limit: 100, AggregateKeyType: 'IP' }) } })],
    });
  });
});
