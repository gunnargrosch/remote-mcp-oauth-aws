import { Stack, type StackProps } from 'aws-cdk-lib';
import { CfnWebACL } from 'aws-cdk-lib/aws-wafv2';
import type { Construct } from 'constructs';

export interface WafStackProps extends StackProps {
  /** Requests per address per five minutes on the sign-in endpoints before AWS WAF blocks that address. At least 10. */
  requestsPerFiveMinutes: number;
}

/** Paths that run the OAuth flow. `/mcp` isn't limited here: an agent at work calls it often, and every call needs a valid token. */
const SIGN_IN_PATHS = ['/register', '/authorize', '/callback', '/consent', '/token'];

/**
 * Optional (`-c waf=true`): an AWS WAF web ACL for the CloudFront distribution, with a rate limit per caller address on the sign-in
 * endpoints. A CloudFront web ACL must be created in us-east-1, so this is its own stack there. It's off by default because a web ACL
 * costs money every month whether or not anyone uses the server.
 */
export class WafStack extends Stack {
  readonly webAclArn: string;

  constructor(scope: Construct, id: string, props: WafStackProps) {
    super(scope, id, props);

    const acl = new CfnWebACL(this, 'WebAcl', {
      scope: 'CLOUDFRONT',
      defaultAction: { allow: {} },
      visibilityConfig: { cloudWatchMetricsEnabled: true, metricName: `${this.stackName}`, sampledRequestsEnabled: true },
      rules: [{
        name: 'sign-in-rate-per-address',
        priority: 0,
        action: { block: {} },
        visibilityConfig: { cloudWatchMetricsEnabled: true, metricName: 'sign-in-rate-per-address', sampledRequestsEnabled: true },
        statement: {
          rateBasedStatement: {
            limit: props.requestsPerFiveMinutes,
            evaluationWindowSec: 300,
            aggregateKeyType: 'IP', // CloudFront sees the caller's own address
            scopeDownStatement: {
              orStatement: {
                statements: SIGN_IN_PATHS.map((path) => ({
                  byteMatchStatement: { fieldToMatch: { uriPath: {} }, positionalConstraint: 'EXACTLY', searchString: path, textTransformations: [{ priority: 0, type: 'NONE' }] },
                })),
              },
            },
          },
        },
      }],
    });
    this.webAclArn = acl.attrArn;
  }
}
