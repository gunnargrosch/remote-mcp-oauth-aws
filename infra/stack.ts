import { fileURLToPath } from 'node:url';
import { ArnFormat, CfnOutput, Duration, Fn, RemovalPolicy, Stack, type StackProps } from 'aws-cdk-lib';
import { AccessLogFormat } from 'aws-cdk-lib/aws-apigateway';
import { CfnStage, HttpApi, HttpMethod, HttpStage, LogGroupLogDestination } from 'aws-cdk-lib/aws-apigatewayv2';
import { HttpLambdaIntegration } from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import {
  AllowedMethods, CachePolicy, Distribution, Function as CloudFrontFunction, FunctionCode, FunctionEventType, FunctionRuntime,
  HeadersFrameOption, HeadersReferrerPolicy, OriginProtocolPolicy, OriginRequestPolicy, PriceClass, ResponseHeadersPolicy, ViewerProtocolPolicy,
} from 'aws-cdk-lib/aws-cloudfront';
import { HttpOrigin } from 'aws-cdk-lib/aws-cloudfront-origins';
import { CfnManagedLoginBranding, FeaturePlan, ManagedLoginVersion, Mfa, OAuthScope, UserPool, UserPoolClientIdentityProvider } from 'aws-cdk-lib/aws-cognito';
import { AttributeType, BillingMode, Table } from 'aws-cdk-lib/aws-dynamodb';
import { PolicyStatement } from 'aws-cdk-lib/aws-iam';
import { Key, KeySpec, KeyUsage } from 'aws-cdk-lib/aws-kms';
import { Architecture, CfnPermission, Function as LambdaFunction, Runtime } from 'aws-cdk-lib/aws-lambda';
import { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';
import { LogGroup, RetentionDays } from 'aws-cdk-lib/aws-logs';
import { AwsCustomResource, AwsCustomResourcePolicy, Logging, PhysicalResourceId } from 'aws-cdk-lib/custom-resources';
import type { Construct } from 'constructs';

export interface RemoteMcpStackProps extends StackProps {
  /** Prefix for the Cognito managed login domain: `<prefix>.auth.<region>.amazoncognito.com`. Must be unique in the region. */
  domainPrefix: string;
  /** How long one sign-in lasts at most, in days, however often the client refreshes. */
  grantDays: number;
  /** Require multi-factor authentication (TOTP, an authenticator app) at sign-in. Off by default. */
  mfa?: boolean;
  /** Reserve this much Lambda concurrency for the server, so a flood can't use the whole account's. None by default. */
  reservedConcurrency?: number;
  /** ARN of a CloudFront-scope AWS WAF web ACL (from `WafStack`, in us-east-1). None by default. */
  webAclArn?: string;
}

/**
 * CloudFront in front of an HTTP API in front of one Lambda function that is both the MCP server and its OAuth authorization
 * server, a DynamoDB table for everything it keeps, a KMS key that signs access tokens, and a Cognito user pool for signing users in.
 *
 * CloudFront gives the server one address whether AWS WAF is on or off (a CloudFront web ACL can be added later without changing
 * the issuer), and it's where WAF attaches: an HTTP API can't take a web ACL itself.
 */
export class RemoteMcpStack extends Stack {
  constructor(scope: Construct, id: string, props: RemoteMcpStackProps) {
    super(scope, id, props);

    // DESTROY makes `cdk destroy` clean up after a try-out. For real users, use RETAIN and point-in-time recovery.
    const table = new Table(this, 'Table', {
      partitionKey: { name: 'pk', type: AttributeType.STRING },
      sortKey: { name: 'sk', type: AttributeType.STRING },
      billingMode: BillingMode.PAY_PER_REQUEST,
      timeToLiveAttribute: 'ttl',
      removalPolicy: RemovalPolicy.DESTROY,
    });

    // RSA_2048 SIGN_VERIFY is RS256. The private key never leaves KMS.
    const signingKey = new Key(this, 'SigningKey', {
      keySpec: KeySpec.RSA_2048,
      keyUsage: KeyUsage.SIGN_VERIFY,
      description: 'Signs MCP access tokens',
      removalPolicy: RemovalPolicy.DESTROY,
      pendingWindow: Duration.days(7),
    });

    const userPool = new UserPool(this, 'Users', {
      selfSignUpEnabled: false, // add users with `npm run add-user`; turn this on if anyone may sign up
      signInAliases: { email: true },
      standardAttributes: { email: { required: true, mutable: true } },
      featurePlan: FeaturePlan.ESSENTIALS, // the newer managed login needs Essentials or Plus
      // TOTP only: SMS would need an SNS setup and costs money per message.
      ...(props.mfa ? { mfa: Mfa.REQUIRED, mfaSecondFactor: { otp: true, sms: false } } : {}),
      removalPolicy: RemovalPolicy.DESTROY,
    });
    const domain = userPool.addDomain('LoginDomain', {
      cognitoDomain: { domainPrefix: props.domainPrefix },
      managedLoginVersion: ManagedLoginVersion.NEWER_MANAGED_LOGIN,
    });

    // A random value CloudFront adds to every request it sends to the API. The function refuses requests without it, so nobody can
    // skip CloudFront (and WAF) by calling the execute-api URL. GetRandomPassword keeps nothing in Secrets Manager and costs nothing;
    // onCreate only, so the value stays the same on later deploys. Rename the construct to get a new value.
    // Logging.withDataHidden() matters: by default the custom resource writes the API response, the secret, to CloudWatch Logs.
    const originSecret = new AwsCustomResource(this, 'OriginSecretV2', {
      logGroup: new LogGroup(this, 'OriginSecretLogs', { retention: RetentionDays.ONE_DAY, removalPolicy: RemovalPolicy.DESTROY }),
      onCreate: {
        service: 'SecretsManager', action: 'getRandomPassword',
        parameters: { PasswordLength: 40, ExcludePunctuation: true },
        physicalResourceId: PhysicalResourceId.of('origin-secret'),
        logging: Logging.withDataHidden(),
      },
      policy: AwsCustomResourcePolicy.fromSdkCalls({ resources: AwsCustomResourcePolicy.ANY_RESOURCE }),
      installLatestAwsSdk: false,
    }).getResponseField('RandomPassword');

    // The function is named, and the API points at it by ARN. That keeps the API from depending on the function, which depends on
    // the CloudFront address (its issuer), which depends on the API.
    const functionName = `${this.stackName}-server`;
    const functionRef = LambdaFunction.fromFunctionAttributes(this, 'ServerRef', {
      functionArn: this.formatArn({ service: 'lambda', resource: 'function', resourceName: functionName, arnFormat: ArnFormat.COLON_RESOURCE_NAME }),
      sameEnvironment: true,
    });
    const integration = new HttpLambdaIntegration('Server', functionRef);

    const api = new HttpApi(this, 'Api', { createDefaultStage: false, description: 'Remote MCP server with OAuth' });
    // Throttles apply to all callers together. They cap what a flood can cost, not who it slows down; per-address limits need WAF.
    // Access logs without query strings: /authorize queries carry the client's state and PKCE challenge.
    const accessLogs = new LogGroup(this, 'AccessLogs', { retention: RetentionDays.ONE_MONTH, removalPolicy: RemovalPolicy.DESTROY });
    const stage = new HttpStage(this, 'Stage', {
      httpApi: api, stageName: '$default', autoDeploy: true, throttle: { rateLimit: 50, burstLimit: 100 },
      accessLogSettings: {
        destination: new LogGroupLogDestination(accessLogs),
        format: AccessLogFormat.custom(JSON.stringify({
          requestId: '$context.requestId', time: '$context.requestTime', method: '$context.httpMethod', path: '$context.path',
          status: '$context.status', latencyMs: '$context.responseLatency', integrationError: '$context.integrationErrorMessage',
        })),
      },
    });
    const signInRoutes: [HttpMethod, string, number, number][] = [
      [HttpMethod.POST, '/register', 2, 5],
      [HttpMethod.GET, '/authorize', 5, 10],
      [HttpMethod.GET, '/callback', 5, 10],
      [HttpMethod.POST, '/consent', 5, 10],
      [HttpMethod.POST, '/token', 25, 50],
    ];
    const routes = signInRoutes.flatMap(([method, path]) => api.addRoutes({ path, methods: [method], integration }));
    routes.push(...api.addRoutes({ path: '/{proxy+}', methods: [HttpMethod.ANY], integration }));
    // Route throttles name routes by key, so the stage must be created after them. `routeSettings` is plain JSON to CloudFormation,
    // so the keys are in its PascalCase.
    const cfnStage = stage.node.defaultChild as CfnStage;
    cfnStage.routeSettings = Object.fromEntries(signInRoutes.map(([method, path, rate, burst]) => [`${method} ${path}`, { ThrottlingRateLimit: rate, ThrottlingBurstLimit: burst }]));
    for (const route of routes) cfnStage.node.addDependency(route);

    // Puts the caller's address in a header, replacing any copy the caller sent. API Gateway only sees CloudFront's address.
    const viewerAddress = new CloudFrontFunction(this, 'ViewerAddress', {
      runtime: FunctionRuntime.JS_2_0,
      code: FunctionCode.fromInline(`function handler(event) {
  event.request.headers['x-viewer-ip'] = { value: event.viewer.ip };
  return event.request;
}`),
    });

    // TLS: with the default *.cloudfront.net certificate, CloudFront's security policy can't be raised (it also accepts TLS 1.0), and
    // CDK ignores `minimumProtocolVersion` without a certificate. With your own domain and certificate, the
    // `@aws-cdk/aws-cloudfront:defaultSecurityPolicyTLSv1.2_2021` flag in cdk.json makes TLSv1.2_2021 the default; without the flag,
    // CDK would pick TLSv1.2_2019.
    const distribution = new Distribution(this, 'Cdn', {
      comment: 'Remote MCP server with OAuth',
      priceClass: PriceClass.PRICE_CLASS_100,
      ...(props.webAclArn ? { webAclId: props.webAclArn } : {}),
      defaultBehavior: {
        origin: new HttpOrigin(Fn.select(2, Fn.split('/', api.apiEndpoint)), {
          protocolPolicy: OriginProtocolPolicy.HTTPS_ONLY,
          customHeaders: { 'x-origin-verify': originSecret },
        }),
        viewerProtocolPolicy: ViewerProtocolPolicy.HTTPS_ONLY,
        allowedMethods: AllowedMethods.ALLOW_ALL,
        // Managed policies, because they're known to forward the Authorization header with caching off. A custom origin request
        // policy can't allow-list Authorization.
        cachePolicy: CachePolicy.CACHING_DISABLED,
        originRequestPolicy: OriginRequestPolicy.ALL_VIEWER_EXCEPT_HOST_HEADER,
        functionAssociations: [{ function: viewerAddress, eventType: FunctionEventType.VIEWER_REQUEST }],
        responseHeadersPolicy: new ResponseHeadersPolicy(this, 'SecurityHeaders', {
          securityHeadersBehavior: {
            strictTransportSecurity: { accessControlMaxAge: Duration.days(365), includeSubdomains: false, override: true },
            contentTypeOptions: { override: true },
            frameOptions: { frameOption: HeadersFrameOption.DENY, override: false },
            referrerPolicy: { referrerPolicy: HeadersReferrerPolicy.NO_REFERRER, override: false },
          },
        }),
      },
      // CloudFront caches error responses for 10 seconds by default. A 400 from /token must not be served to the next caller.
      errorResponses: [400, 403, 404, 405, 414, 416, 500, 501, 502, 503, 504].map((httpStatus) => ({ httpStatus, ttl: Duration.seconds(0) })),
    });
    const issuer = `https://${distribution.distributionDomainName}`;

    // Cognito is an upstream identity provider here: a public client (no secret) using the authorization code grant with PKCE.
    const loginClient = userPool.addClient('LoginClient', {
      generateSecret: false,
      // Only the managed login signs users in. Any key here makes CDK write ExplicitAuthFlows, which then holds only
      // ALLOW_REFRESH_TOKEN_AUTH. With none, Cognito allows SRP and custom auth, so passwords could be tried through InitiateAuth.
      authFlows: { userSrp: false },
      oAuth: { flows: { authorizationCodeGrant: true }, scopes: [OAuthScope.OPENID, OAuthScope.EMAIL], callbackUrls: [`${issuer}/callback`] },
      supportedIdentityProviders: [UserPoolClientIdentityProvider.COGNITO],
      preventUserExistenceErrors: true,
    });
    new CfnManagedLoginBranding(this, 'LoginBranding', { userPoolId: userPool.userPoolId, clientId: loginClient.userPoolClientId, useCognitoProvidedValues: true });

    const fn = new NodejsFunction(this, 'Server', {
      functionName,
      entry: fileURLToPath(new URL('../src/lambda.ts', import.meta.url)),
      handler: 'handler',
      runtime: Runtime.NODEJS_22_X,
      architecture: Architecture.ARM_64,
      memorySize: 1024,
      timeout: Duration.seconds(15),
      ...(props.reservedConcurrency ? { reservedConcurrentExecutions: props.reservedConcurrency } : {}),
      logGroup: new LogGroup(this, 'ServerLogs', { retention: RetentionDays.ONE_MONTH, removalPolicy: RemovalPolicy.DESTROY }),
      environment: {
        ISSUER: issuer,
        ORIGIN_SECRET: originSecret,
        TABLE_NAME: table.tableName,
        SIGNING_KEY_ID: signingKey.keyArn,
        USER_POOL_ID: userPool.userPoolId,
        USER_POOL_CLIENT_ID: loginClient.userPoolClientId,
        USER_POOL_DOMAIN: domain.baseUrl(),
        GRANT_DAYS: String(props.grantDays),
        NODE_OPTIONS: '--enable-source-maps',
      },
      bundling: { minify: true, sourceMap: true, target: 'node22' },
    });
    // Only what src/store/dynamo.ts calls. grantReadWriteData would add Scan, the batch calls and the stream reads.
    fn.addToRolePolicy(new PolicyStatement({
      actions: ['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:UpdateItem', 'dynamodb:DeleteItem', 'dynamodb:Query'],
      resources: [table.tableArn],
    }));
    // The sign-in checks on each refresh that the user is still enabled (src/signin/cognito.ts, isActive).
    fn.addToRolePolicy(new PolicyStatement({ actions: ['cognito-idp:AdminGetUser'], resources: [userPool.userPoolArn] }));
    signingKey.grant(fn, 'kms:Sign', 'kms:GetPublicKey');
    // The integration's invoke permissions name the function by ARN, so they must wait for it to exist.
    for (const permission of api.node.findAll().filter((c): c is CfnPermission => c instanceof CfnPermission)) permission.node.addDependency(fn);

    new CfnOutput(this, 'McpUrl', { value: `${issuer}/mcp`, description: 'Add this URL to your MCP client' });
    new CfnOutput(this, 'Issuer', { value: issuer });
    new CfnOutput(this, 'UserPoolId', { value: userPool.userPoolId });
    new CfnOutput(this, 'LoginDomain', { value: domain.baseUrl() });
    new CfnOutput(this, 'TableName', { value: table.tableName });
  }
}
