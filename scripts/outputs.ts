import { CloudFormationClient, DescribeStacksCommand } from '@aws-sdk/client-cloudformation';

export interface StackOutputs {
  McpUrl: string;
  Issuer: string;
  UserPoolId: string;
  LoginDomain: string;
  TableName: string;
}

/** The deployed stack's outputs, for the scripts. Uses your usual AWS profile and region. */
export async function stackOutputs(stackName = process.env['STACK_NAME'] ?? 'RemoteMcpOauth'): Promise<StackOutputs> {
  const { Stacks } = await new CloudFormationClient({}).send(new DescribeStacksCommand({ StackName: stackName }));
  const outputs = Object.fromEntries((Stacks?.[0]?.Outputs ?? []).map((o) => [o.OutputKey, o.OutputValue]));
  for (const key of ['McpUrl', 'Issuer', 'UserPoolId', 'LoginDomain', 'TableName']) {
    if (!outputs[key]) throw new Error(`Stack ${stackName} has no ${key} output. Deploy it first with npm run deploy.`);
  }
  return outputs as unknown as StackOutputs;
}
