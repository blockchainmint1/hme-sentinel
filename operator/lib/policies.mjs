// Pure policy construction. No AWS calls and no secret values.
export const ROLE_NAME = 'tsd-signer-runtime';
export const FUNCTION_NAME = 'tsd-signer-runtime';
export const TABLE_NAME = 'tsd-signer-ledger';
export const SECRET_NAME = 'tsd-signer/rpc';
export const TOPIC_NAME = 'signer-alerts';
export const SCHEDULE_NAME = 'tsd-signer-runtime-schedule';
export const PAUSE_GLOBAL = '/signer/pause/global';
export const PAUSE_APPLICATION = '/signer/pause/tsd';

const doc = (Statement) => ({ Version: '2012-10-17', Statement });
const arn = (partition, service, region, account, resource) => `arn:${partition}:${service}:${region}:${account}:${resource}`;

export function lambdaTrust(account, functionArn) {
  return doc({
    Effect: 'Allow', Principal: { Service: 'lambda.amazonaws.com' }, Action: 'sts:AssumeRole',
    Condition: { StringEquals: { 'aws:SourceAccount': account, 'aws:SourceArn': functionArn } },
  });
}

export function identityKeyPolicy(account, adminRoleArn, runtimeRoleArn) {
  return doc([
    { Sid: 'AccountRootDelegatesOnlyToReviewedIam', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${account}:root` }, Action: 'kms:*', Resource: '*' },
    {
      Sid: 'AdministratorInspectionAndLockoutRecovery', Effect: 'Allow', Principal: { AWS: adminRoleArn },
      Action: ['kms:DescribeKey', 'kms:GetKeyPolicy', 'kms:GetKeyRotationStatus', 'kms:ListResourceTags', 'kms:GetPublicKey', 'kms:ScheduleKeyDeletion', 'kms:CancelKeyDeletion', 'kms:PutKeyPolicy', 'kms:TagResource', 'kms:UntagResource', 'kms:EnableKey', 'kms:DisableKey'], Resource: '*',
    },
    {
      Sid: 'SignerRuntimeRequestsOnly', Effect: 'Allow', Principal: { AWS: runtimeRoleArn }, Action: 'kms:Sign', Resource: '*',
      Condition: { StringEquals: { 'kms:SigningAlgorithm': 'ECDSA_SHA_256', 'kms:MessageType': 'DIGEST' } },
    },
  ]);
}

export function runtimePolicy(state, mode) {
  const { account, region, identity, operating, tableArn, secretArn, logGroupArn } = state;
  const Statement = [
    {
      Sid: 'IdentityRequestsOnly', Effect: 'Allow', Action: 'kms:Sign', Resource: identity.keyArn,
      Condition: { StringEquals: { 'kms:SigningAlgorithm': 'ECDSA_SHA_256', 'kms:MessageType': 'DIGEST' } },
    },
    {
      Sid: 'AppendOnlySignerLedger', Effect: 'Allow',
      Action: ['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:Query', 'dynamodb:TransactWriteItems', 'dynamodb:ConditionCheckItem'],
      Resource: tableArn,
    },
    { Sid: 'ReadTwoPauseSettings', Effect: 'Allow', Action: 'ssm:GetParameters', Resource: [arn('aws', 'ssm', region, account, 'parameter/signer/pause/global'), arn('aws', 'ssm', region, account, 'parameter/signer/pause/tsd')] },
    { Sid: 'ReadOnlyTheSignerRpcSecret', Effect: 'Allow', Action: 'secretsmanager:GetSecretValue', Resource: secretArn },
    { Sid: 'WriteOnlyTheSignerLogGroup', Effect: 'Allow', Action: ['logs:CreateLogGroup', 'logs:CreateLogStream', 'logs:PutLogEvents'], Resource: [logGroupArn, `${logGroupArn}:*`] },
  ];
  if (mode === 'live') Statement.push({
    Sid: 'LiveOperatingKeysOnly', Effect: 'Allow', Action: 'kms:Sign', Resource: Object.values(operating).map(key => key.keyArn).sort(),
    Condition: { StringEquals: { 'kms:SigningAlgorithm': 'ECDSA_SHA_256', 'kms:MessageType': 'DIGEST' } },
  });
  return doc(Statement);
}

const READS = ['dynamodb:GetItem', 'dynamodb:BatchGetItem', 'dynamodb:Query', 'dynamodb:Scan', 'dynamodb:TransactGetItems', 'dynamodb:PartiQLSelect'];
export function ledgerResourcePolicy(state) {
  const runtime = state.runtimeRoleArn, admin = state.adminRoleArn;
  return doc([
    { Sid: 'RuntimeAppendAndRead', Effect: 'Allow', Principal: { AWS: runtime }, Action: ['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:Query', 'dynamodb:TransactWriteItems', 'dynamodb:ConditionCheckItem'], Resource: state.tableArn },
    { Sid: 'AdministratorRead', Effect: 'Allow', Principal: { AWS: admin }, Action: READS, Resource: state.tableArn },
    { Sid: 'NoOtherReaderOfBroadcastableTransactions', Effect: 'Deny', NotPrincipal: { AWS: [runtime, admin] }, Action: READS, Resource: state.tableArn },
  ]);
}

export function rpcSecretResourcePolicy(state) {
  const runtime = state.runtimeRoleArn, admin = state.adminRoleArn;
  return doc([
    { Sid: 'RuntimeRead', Effect: 'Allow', Principal: { AWS: runtime }, Action: 'secretsmanager:GetSecretValue', Resource: '*' },
    { Sid: 'AdministratorRead', Effect: 'Allow', Principal: { AWS: admin }, Action: ['secretsmanager:GetSecretValue', 'secretsmanager:DescribeSecret'], Resource: '*' },
    { Sid: 'NoOtherReader', Effect: 'Deny', NotPrincipal: { AWS: [runtime, admin] }, Action: 'secretsmanager:GetSecretValue', Resource: '*' },
  ]);
}

export function alertEventPattern(kind, state) {
  const base = { 'detail-type': ['AWS API Call via CloudTrail'] };
  const event = (source, eventNames, extra = {}) => ({ ...base, detail: { eventSource: [source], eventName: eventNames, ...extra } });
  if (kind === 'function') return event('lambda.amazonaws.com', ['CreateFunction20150331', 'DeleteFunction20150331', 'UpdateFunctionCode20150331', 'UpdateFunctionConfiguration20150331', 'PublishVersion20150331', 'CreateAlias20150331', 'UpdateAlias20150331', 'DeleteAlias20150331', 'AddPermission20150331', 'RemovePermission20150331', 'CreateFunctionUrlConfig', 'UpdateFunctionUrlConfig', 'DeleteFunctionUrlConfig', 'PutFunctionConcurrency', 'DeleteFunctionConcurrency'], { functionName: [FUNCTION_NAME] });
  if (kind === 'pass-role') return event('lambda.amazonaws.com', ['CreateFunction20150331', 'UpdateFunctionConfiguration20150331'], { role: [state.runtimeRoleArn] });
  if (kind === 'schedule') return event('events.amazonaws.com', ['PutRule', 'DeleteRule', 'EnableRule', 'DisableRule', 'PutTargets', 'RemoveTargets', 'PutPermission', 'RemovePermission']);
  if (kind === 'identity-key') return event('kms.amazonaws.com', ['CreateKey', 'ScheduleKeyDeletion', 'CancelKeyDeletion', 'PutKeyPolicy', 'DisableKey', 'EnableKey', 'CreateAlias', 'UpdateAlias', 'DeleteAlias', 'TagResource', 'UntagResource']);
  if (kind === 'rpc-secret') return event('secretsmanager.amazonaws.com', ['PutSecretValue', 'UpdateSecret', 'DeleteSecret', 'RestoreSecret', 'RotateSecret', 'PutResourcePolicy', 'DeleteResourcePolicy', 'TagResource', 'UntagResource']);
  if (kind === 'pause') return event('ssm.amazonaws.com', ['PutParameter', 'DeleteParameter', 'DeleteParameters', 'AddTagsToResource', 'RemoveTagsFromResource']);
  if (kind === 'ledger') return event('dynamodb.amazonaws.com', ['CreateTable', 'DeleteTable', 'UpdateTable', 'PutResourcePolicy', 'DeleteResourcePolicy', 'UpdateContinuousBackups', 'UpdateTimeToLive', 'TagResource', 'UntagResource']);
  throw new Error(`Unknown alert kind ${kind}`);
}

export const ALERT_KINDS = Object.freeze(['function', 'pass-role', 'schedule', 'identity-key', 'rpc-secret', 'pause', 'ledger']);
export const alertRuleName = kind => `tsd-signer-${kind}-change-alert`;
