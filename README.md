# remote-mcp-oauth-aws

A remote MCP server on AWS that agents sign in to through the browser with OAuth 2.1. No API keys. Clone it, deploy it with one command, connect Kiro or Claude Code, then replace the two sample tools and the sign-in with your own.

It implements the authorization part of the [MCP specification (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization): the MCP server is an OAuth resource server, and the same Lambda function is its authorization server.

## What's in it

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.png">
  <img alt="Architecture: the MCP client calls Amazon CloudFront, which forwards to an API Gateway HTTP API and one Lambda function that uses DynamoDB and AWS KMS. The browser goes through CloudFront for /authorize and /callback and signs in at Amazon Cognito's managed login, and the code goes back to the client on localhost. AWS WAF is optional, in front of CloudFront." src="docs/architecture-light.png">
</picture>

```
 MCP client (Kiro, Claude Code, ...)
   │  POST /mcp ──────────────► 401 + WWW-Authenticate: resource_metadata=...
   │  GET /.well-known/oauth-protected-resource/mcp
   │  GET /.well-known/oauth-authorization-server
   │  POST /register  (or a Client ID Metadata Document URL as client_id)
   │  browser: GET /authorize ─► Cognito managed login ─► GET /callback ─► consent page ─► POST /consent
   │  ◄── redirect with code, state and iss
   │  POST /token  (code + PKCE verifier + resource)
   │  POST /mcp with Authorization: Bearer <access token>
```

- **Amazon CloudFront** in front, so the server has one address whether AWS WAF is on or off. A CloudFront Function passes the caller's address on, and CloudFront adds a secret header that the Lambda function checks, so the API Gateway URL can't be called directly.
- **API Gateway HTTP API** in front of **one Lambda function** (Node.js 22, arm64) that serves both the MCP endpoint and the OAuth endpoints. Sign-in routes have their own throttles. (A REST API won't do here: it renames the Lambda function's `WWW-Authenticate` header to `X-Amzn-Remapped-WWW-Authenticate`, and MCP clients need that header to find the sign-in.)
- **DynamoDB**, one table, for clients, authorization requests, codes, grants, refresh tokens, rate-limit counters and the sample notes. DynamoDB TTL removes expired items.
- **AWS KMS** asymmetric key (RSA 2048) signs the access tokens. The private key never leaves KMS. The public key is served at `/jwks.json`.
- **Amazon Cognito** user pool with managed login for signing users in. Cognito is only the sign-in step: the template stays the MCP authorization server, because Cognito has no Client ID Metadata Documents, Dynamic Client Registration or resource indicators.

The OAuth side:

- Authorization code flow with PKCE (`S256` only), public clients, `iss` in the authorization response (RFC 9207).
- Client ID Metadata Documents (the preferred way in MCP 2026-07-28), fetched through an SSRF guard, and Dynamic Client Registration (deprecated in 2026-07-28 but used by most clients), rate limited per address and in total.
- Access tokens bound to the MCP server (RFC 8707 `resource` and `aud`), 15 minutes, RS256 JWTs.
- Refresh tokens stored hashed, rotated on every use, with reuse detection: a spent refresh token presented again ends the whole grant. A retry within 10 seconds fails but doesn't end the grant. An authorization code redeemed twice ends its grant too.
- A sign-in lasts 90 days at most, however often the client refreshes. Each refresh also checks that the user is still enabled in Cognito, so disabling or deleting a user ends their access within 15 minutes.
- Scopes per tool, with a `403 insufficient_scope` challenge naming the missing scope (step-up authorization).
- A consent page that names the app, shows where the sign-in goes, and warns when that's only `localhost`.

The resource-server half uses the MCP TypeScript SDK 2.6: `requireBearerAuth` for the bearer check and its 401 and 403 challenges, `requireScopes` for each tool's scope, and `createMcpHandler` for the protocol.

## Deploy

You need an AWS account with the [CDK bootstrapped](https://docs.aws.amazon.com/cdk/v2/guide/bootstrapping.html) and Node.js 22.

```bash
git clone https://github.com/gunnargrosch/remote-mcp-oauth-aws.git
cd remote-mcp-oauth-aws
npm ci
npm test
npm run deploy
```

The deploy prints the MCP URL:

```
Outputs:
RemoteMcpOauth.McpUrl = https://d1234abcdef8.cloudfront.net/mcp
```

Self sign-up is off, so add yourself as a user. The script prints a temporary password, and the sign-in page asks you to choose your own the first time:

```bash
npm run add-user -- you@example.com
```

## Connect an agent

Give the agent the MCP URL from the stack outputs. Nothing else goes in its config: no client ID, secret or token. Any client that implements [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) works, which means it:

- Finds the sign-in from the `401` challenge (or the `/.well-known/oauth-protected-resource/mcp` metadata),
- Identifies itself with a Client ID Metadata Document, or registers with Dynamic Client Registration,
- Signs in with PKCE and sends `resource`,
- Gets the code back on a loopback port or an `https` redirect.

| Client | Add the server | Sign in | Identifies itself with |
|---|---|---|---|
| Kiro CLI | `url` in `.kiro/settings/mcp.json` (below) | `Ctrl+Y` when it says `notes requires OAuth` | Metadata document `https://kiro.dev/oauth/client-metadata.json` |
| Claude Code | `claude mcp add --transport http notes YOUR_MCP_URL` | `/mcp`, then choose the server | Metadata document `https://claude.ai/oauth/claude-code-client-metadata` |
| OpenCode | `opencode mcp add notes --url YOUR_MCP_URL` | `/mcps`, or `opencode mcp auth notes` | Metadata document `https://opencode.ai/oauth/opencode/client.json`, else registration |
| Codex | `codex mcp add notes --url YOUR_MCP_URL` | `codex mcp login notes` (`add` also starts it) | Metadata document `https://chatgpt.com/oauth/codex/client.json` |
| Gemini CLI | `gemini mcp add --transport http notes YOUR_MCP_URL` | `/mcp auth notes` | Dynamic Client Registration |
| Antigravity | Add a custom server, or `serverUrl` in `~/.gemini/config/mcp_config.json` (below) | Authenticate in the app, or `/mcp` in the CLI, then paste the code | Metadata document or registration |

`YOUR_MCP_URL` is the `McpUrl` output, such as `https://d1234abcdef8.cloudfront.net/mcp`.

**Kiro.** In `.kiro/settings/mcp.json` (workspace) or `~/.kiro/settings/mcp.json` (all workspaces):

```json
{
  "mcpServers": {
    "notes": {
      "url": "https://d1234abcdef8.cloudfront.net/mcp"
    }
  }
}
```

A workspace config loads after you choose to trust the workspace. When Kiro CLI says `notes requires OAuth`, press `Ctrl+Y`, open the URL it prints (it's also on your clipboard), and sign in. The consent page says "Identified by kiro.dev".

**Antigravity.** In `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "notes": {
      "serverUrl": "https://d1234abcdef8.cloudfront.net/mcp"
    }
  }
}
```

Antigravity sends the sign-in back to a page on `antigravity.google` instead of a port on your computer, and you paste the code it shows into the app or CLI.

A client that isn't listed here and follows the spec should work the same way. If you test one, a pull request with its row is welcome.

## Make it yours

- **Tools:** `src/mcp/tools.ts`. Each tool names the scope it needs with `scopeChallenge: requireScopes('...')`. Add the scope and its description to `SCOPES` in `src/config.ts`; it then appears in the metadata and on the consent page.
- **Users:** `src/signin/types.ts` is the interface: `start` sends the browser to sign in, `finish` returns the user's id. `src/signin/cognito.ts` is the default and `src/signin/fake.ts` the smallest one. Replace the `signIn` line in `src/lambda.ts` to use an existing session, another identity provider, or something else. Nothing else changes.
- **Storage:** `src/store/types.ts`. `DynamoStore` and the in-memory `MemoryStore` (tests) implement it.
- **Options at deploy time:** `-c grantDays=30` changes how long a sign-in lasts (default 90). `-c mfa=true` requires an authenticator app (TOTP) at sign-in. `-c reservedConcurrency=20` reserves Lambda concurrency for the server, so a flood can't use the whole account's; Lambda needs at least 10 left unreserved in the account. `-c waf=true` adds AWS WAF (below). Pass the same options on every deploy, for example `npm run deploy -- -c mfa=true`.
- **Users without Cognito:** a replacement sign-in file can implement the optional `isActive(userId)` to keep the check on refresh. Without it, a removed user keeps access until their sign-in runs out or you revoke their grants.
- **Domain:** to use your own domain, add it to the CloudFront distribution (with an ACM certificate in us-east-1) and build `issuer` in `infra/stack.ts` from it. The Cognito callback URL and the function's `ISSUER` both come from `issuer`. Use the `TLSv1.2_2021` security policy: with the default `*.cloudfront.net` certificate, CloudFront also accepts TLS 1.0.

## Test

```bash
npm test           # 67 tests: the MCP client SDK runs the whole flow against the app in memory, plus checks on the synthesized stack
npm run test:live  # the deployed stack, with a real browser through Cognito and the consent page
```

`npm run test:live` creates a throwaway Cognito user, signs in with Playwright (run `npx playwright install chromium` once), and checks: Claude Code's real Client ID Metadata Document as client ID, Dynamic Client Registration, both tools, refresh token rotation and reuse, the `insufficient_scope` step-up, and that a disabled user's refresh is refused. It writes every exchange to `.live-test/` with tokens shortened, and deletes the user at the end.

## AWS WAF (optional)

WAF is off by default, because a web ACL costs money every month whether anyone uses the server or not. Turn it on to block addresses that hit the sign-in endpoints (`/register`, `/authorize`, `/callback`, `/consent`, `/token`) more than 100 times in five minutes:

```bash
# once: a CloudFront web ACL lives in us-east-1
npx cdk bootstrap aws://$(aws sts get-caller-identity --query Account --output text)/us-east-1
npm run deploy -- -c waf=true                        # add -c wafLimit=50 to change the limit
```

This adds a second stack, `RemoteMcpOauthWaf`, in us-east-1. The MCP URL stays the same. To turn WAF off again, deploy without the flag, which takes the web ACL off CloudFront, then delete the WAF stack, which stops its monthly charge:

```bash
npm run deploy
npx cdk destroy RemoteMcpOauthWaf -c waf=true --exclusively
```

Keep `--exclusively`. With `-c waf=true` the main stack depends on the WAF stack, and without the flag `cdk destroy` deletes the main stack too.

WAF counts requests in the background, so a burst gets through before the block starts: With `-c wafLimit=10` and one request a second, the 23rd request, at 35 seconds, was the first one blocked.

Without WAF, the server still limits registrations per address and in total, and API Gateway throttles the sign-in routes for all callers together.

## Costs

At the time of writing (December 2026), an idle stack costs about $1 a month: the KMS key. Everything else is charged by use. CloudFront, API Gateway, Lambda and on-demand DynamoDB cost cents at a few thousand requests, and Cognito Essentials is free for the first 10,000 monthly active users.

With WAF on, add $5 a month for the web ACL and $1 for its rule, plus $0.60 per million requests. From February 1, 2027, AWS charges $0.01 an hour per protected resource instead (about $7.30 a month), plus the same request fee. Run `npm run destroy` to remove the stack (add `-c waf=true` if the WAF stack is deployed); KMS deletes the key after a seven-day waiting period.

`npm run destroy` can leave a few empty log groups behind. The Lambda functions behind CDK's custom resources write a last log line after CloudFormation has deleted their log group, and Lambda creates the group again, without an expiry. They hold nothing you need and cost close to nothing, but they stay. Once the stack is gone, delete them in the Region you deployed to, and in us-east-1 if you used WAF:

```bash
for region in YOUR_REGION us-east-1; do
  aws logs describe-log-groups --region "$region" --query "logGroups[?contains(logGroupName, 'RemoteMcpOauth')].logGroupName" --output text | tr '\t' '\n' |
    while read -r group; do [ -n "$group" ] && aws logs delete-log-group --region "$region" --log-group-name "$group" && echo "deleted $group"; done
done
```

Run it only after `npm run destroy`. While the stack exists, the same filter matches the stack's own log groups.

## Before production

- Use your own domain on the CloudFront distribution, so the issuer and the MCP URL don't change if you replace the distribution.
- Turn on AWS WAF (see above) before you share the URL beyond people you trust. Without it, one caller can use up the shared sign-in throttles and registration limit and slow sign-in for everyone. Consider the AWS managed rule groups for known bad inputs and IP reputation too.
- Consider `-c mfa=true` and `-c reservedConcurrency`. The second matters because any `client_id` that's a URL makes the function fetch that address for up to 3 seconds, so a flood of sign-in requests could otherwise use up the account's Lambda concurrency.
- Set the table and the user pool to `RemovalPolicy.RETAIN`, and turn on point-in-time recovery.
- Give users a page to see and revoke their grants (`store.revokeGrant`). Revoking ends every token from that grant at once, because `/mcp` checks the grant on each request.

## License

MIT
