#!/usr/bin/env node
// Owner-run Stage 4 operator. Preparation in this repository never executes it.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { knownAccount, aws, awsOptional, awsWrite, identityFor, loadState, publicScan, readJson, safeDirectory, saveJson, saveState, writeNew } from './lib/aws.mjs';
import { ALERT_KINDS, FUNCTION_NAME, PAUSE_APPLICATION, PAUSE_GLOBAL, ROLE_NAME, SCHEDULE_NAME, SECRET_NAME, TABLE_NAME, TOPIC_NAME, alertEventPattern, alertRuleName, identityKeyPolicy, lambdaTrust, ledgerResourcePolicy, rpcSecretResourcePolicy, runtimePolicy } from './lib/policies.mjs';
import { deployment } from './lib/deployment.mjs';
import { deploymentFor, functionDirectory, importOperatingKeys, saveIdentityPublic } from './lib/manifests.mjs';
import { writeFunctionZip } from './lib/zip.mjs';

const [environment, blockText, directory, g1Source, confirmation] = process.argv.slice(2);
if (!environment || !/^[0-4]$/.test(blockText ?? '') || !directory) throw new Error('Usage: node operator.mjs <staging|production> <0-4> <workdir> [G1-workdir|-] [confirmation]');
const block = Number(blockText), identity = identityFor(environment), workdir = safeDirectory(directory);
if (!knownAccount(identity.account)) throw new Error('Wrong account');
const functionArn = `arn:aws:lambda:${identity.region}:${identity.account}:function:${FUNCTION_NAME}`;
const runtimeRoleArn = `arn:aws:iam::${identity.account}:role/${ROLE_NAME}`;
const logGroupName = `/aws/lambda/${FUNCTION_NAME}`;
const logGroupArn = `arn:aws:logs:${identity.region}:${identity.account}:log-group:${logGroupName}`;
const base = { kind: 'TSD_SIGNER_OPERATOR_STATE', version: 1, environment, ...identity, functionArn, runtimeRoleArn, logGroupArn, mode: null };
const json = value => JSON.stringify(value);
const hash = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const print = value => console.log(JSON.stringify(value, null, 2));

function stateOrBase() {
  const file = path.join(workdir, 'state.json');
  if (!fs.existsSync(file)) return null;
  const state = loadState(workdir);
  for (const key of ['environment', 'account', 'region', 'stem', 'adminRoleArn', 'functionArn', 'runtimeRoleArn', 'logGroupArn']) if (state[key] !== base[key]) throw new Error(`State ${key} does not match this account`);
  return state;
}
function saveReadback(name, value) { saveJson(path.join(workdir, name), value); print(value); }
function tags(extra = {}) { return JSON.stringify({ Application: 'tsd', ManagedBy: 'tsd-signer-operator-v1', ...extra }); }

function ensureTopic() {
  let result = awsOptional(['sns', 'get-topic-attributes', '--topic-arn', `arn:aws:sns:${identity.region}:${identity.account}:${TOPIC_NAME}`], identity.region, ['NotFoundException']);
  let topicArn = `arn:aws:sns:${identity.region}:${identity.account}:${TOPIC_NAME}`;
  if (!result) {
    const created = aws(['sns', 'create-topic', '--name', TOPIC_NAME, '--tags', JSON.stringify([{ Key: 'ManagedBy', Value: 'tsd-signer-operator-v1' }])], identity.region);
    if (created.TopicArn !== topicArn) throw new Error('Unexpected alert topic ARN');
  }
  const policy = { Version: '2012-10-17', Statement: [
    { Sid: 'AccountAdministration', Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${identity.account}:root` }, Action: 'SNS:*', Resource: topicArn },
    { Sid: 'EventBridgeSecurityAlerts', Effect: 'Allow', Principal: { Service: 'events.amazonaws.com' }, Action: 'sns:Publish', Resource: topicArn, Condition: { StringEquals: { 'aws:SourceAccount': identity.account } } },
  ] };
  awsWrite(['sns', 'set-topic-attributes', '--topic-arn', topicArn, '--attribute-name', 'Policy', '--attribute-value', json(policy)], identity.region);
  const subscriptions = aws(['sns', 'list-subscriptions-by-topic', '--topic-arn', topicArn], identity.region).Subscriptions ?? [];
  const email = subscriptions.find(sub => sub.Protocol === 'email' && sub.Endpoint === deployment().alertEmail);
  return { topicArn, emailSubscription: email?.SubscriptionArn ?? 'MISSING', emailConfirmed: Boolean(email && /^arn:/.test(email.SubscriptionArn)) };
}

function blockZero() {
  const existing = stateOrBase();
  const operating = importOperatingKeys(workdir, g1Source, identity);
  const state = { ...base, ...(existing ?? {}), operating };
  if (existing && json(existing.operating) !== json(operating)) throw new Error('G1 keys differ from the saved operator state');
  saveState(workdir, state);
  const readback = { account: identity.account, region: identity.region, administrator: identity.adminRoleArn, operating: Object.fromEntries(Object.entries(operating).map(([role, key]) => [role, { keyArn: key.keyArn, alias: key.alias, publicKeySpkiSha256: key.publicKeySpkiSha256, compressedPublicKeySha256: createHash('sha256').update(key.compressedPublicKey).digest('hex') }])), note: 'Public read-back only. No AWS resource was changed by block 0.' };
  saveReadback('readback-0.json', readback);
  console.log('Next: review identity-public files after block 1. Do not pin a bridge public key until the auditor derives it independently.');
}

function ensureIdentity(state) {
  if (state.identity) {
    const metadata = aws(['kms', 'describe-key', '--key-id', state.identity.keyArn], identity.region).KeyMetadata;
    if (!metadata || metadata.ARN !== state.identity.keyArn || metadata.KeySpec !== 'ECC_NIST_P256' || metadata.KeyUsage !== 'SIGN_VERIFY') throw new Error('Saved identity key failed its read-back');
    const aliases = aws(['kms', 'list-aliases', '--key-id', state.identity.keyArn, '--no-paginate'], identity.region);
    if (!(aliases.Aliases ?? []).some(item => item.AliasName === state.identity.alias)) awsWrite(['kms', 'create-alias', '--alias-name', state.identity.alias, '--target-key-id', state.identity.keyArn], identity.region);
    if (!state.identity.public) {
      state.identity.public = saveIdentityPublic(workdir, state.identity.keyArn, aws(['kms', 'get-public-key', '--key-id', state.identity.keyArn], identity.region));
      saveState(workdir, state);
    }
    return;
  }
  const aliases = aws(['kms', 'list-aliases', '--no-paginate'], identity.region);
  if (aliases.NextToken) throw new Error('Alias listing was truncated; refusing to guess');
  const alias = `alias/${identity.stem}-signer-identity`;
  if ((aliases.Aliases ?? []).some(item => item.AliasName === alias)) throw new Error(`STOP: ${alias} already exists without operator state; inspect it, never adopt it`);
  const keyId = `${identity.stem}-signer-identity`;
  const policy = identityKeyPolicy(identity.account, identity.adminRoleArn, runtimeRoleArn);
  const created = aws(['kms', 'create-key', '--description', `TSD ${environment} pull-request identity; no transaction signing`, '--key-usage', 'SIGN_VERIFY', '--key-spec', 'ECC_NIST_P256', '--origin', 'AWS_KMS', '--policy', json(policy), '--no-multi-region', '--tags', JSON.stringify([{ TagKey: 'Application', TagValue: 'tsd' }, { TagKey: 'Environment', TagValue: environment }, { TagKey: 'Role', TagValue: 'signer-identity' }, { TagKey: 'ManagedBy', TagValue: 'tsd-signer-operator-v1' }])], identity.region);
  const metadata = created?.KeyMetadata;
  if (!metadata || metadata.KeySpec !== 'ECC_NIST_P256' || metadata.KeyUsage !== 'SIGN_VERIFY' || metadata.AWSAccountId !== identity.account || metadata.MultiRegion !== false) throw new Error('Identity key creation returned the wrong key type');
  state.identity = { keyId, keyArn: metadata.ARN, alias };
  saveState(workdir, state); // Save the created key before any later call can fail.
  awsWrite(['kms', 'create-alias', '--alias-name', alias, '--target-key-id', metadata.KeyId], identity.region);
  const remote = aws(['kms', 'get-public-key', '--key-id', metadata.ARN], identity.region);
  state.identity.public = saveIdentityPublic(workdir, metadata.ARN, remote);
  saveState(workdir, state);
}

function ensureRole(state, mode) {
  const existing = aws(['iam', 'get-role', '--role-name', ROLE_NAME], identity.region).Role;
  if (!existing || existing.Arn !== runtimeRoleArn) throw new Error('The reviewed placeholder runtime role is missing');
  awsWrite(['iam', 'update-assume-role-policy', '--role-name', ROLE_NAME, '--policy-document', json(lambdaTrust(identity.account, functionArn))], identity.region);
  const name = 'tsd-signer-runtime';
  const inline = aws(['iam', 'list-role-policies', '--role-name', ROLE_NAME], identity.region).PolicyNames ?? [];
  const attached = aws(['iam', 'list-attached-role-policies', '--role-name', ROLE_NAME], identity.region).AttachedPolicies ?? [];
  if (inline.some(policy => policy !== name) || attached.length) throw new Error('Runtime role has an unexpected existing policy; refusing to change it');
  awsWrite(['iam', 'put-role-policy', '--role-name', ROLE_NAME, '--policy-name', name, '--policy-document', json(runtimePolicy(state, mode))], identity.region);
  const readback = aws(['iam', 'get-role-policy', '--role-name', ROLE_NAME, '--policy-name', name], identity.region);
  const finalNames = aws(['iam', 'list-role-policies', '--role-name', ROLE_NAME], identity.region).PolicyNames ?? [];
  if (finalNames.length !== 1 || finalNames[0] !== name) throw new Error('Runtime role policy read-back is not exactly the reviewed inline policy');
  return { roleArn: existing.Arn, trust: lambdaTrust(identity.account, functionArn), policyName: name, mode, policy: readback.PolicyDocument };
}

function ensureTable(state) {
  let table = awsOptional(['dynamodb', 'describe-table', '--table-name', TABLE_NAME], identity.region, ['ResourceNotFoundException']);
  if (!table) {
    table = aws(['dynamodb', 'create-table', '--table-name', TABLE_NAME, '--attribute-definitions', 'AttributeName=pk,AttributeType=S', 'AttributeName=sk,AttributeType=S', '--key-schema', 'AttributeName=pk,KeyType=HASH', 'AttributeName=sk,KeyType=RANGE', '--billing-mode', 'PAY_PER_REQUEST', '--deletion-protection-enabled', '--tags', JSON.stringify([{ Key: 'Application', Value: 'tsd' }, { Key: 'Environment', Value: environment }, { Key: 'ManagedBy', Value: 'tsd-signer-operator-v1' }])], identity.region);
  }
  const description = table.TableDescription ?? table.Table;
  if (!description || description.TableName !== TABLE_NAME || description.KeySchema?.length !== 2 || description.BillingModeSummary?.BillingMode && description.BillingModeSummary.BillingMode !== 'PAY_PER_REQUEST') throw new Error('Unexpected ledger table shape');
  state.tableArn = description.TableArn ?? `arn:aws:dynamodb:${identity.region}:${identity.account}:table/${TABLE_NAME}`;
  saveState(workdir, state);
  aws(['dynamodb', 'update-continuous-backups', '--table-name', TABLE_NAME, '--point-in-time-recovery-specification', 'PointInTimeRecoveryEnabled=true'], identity.region);
  aws(['dynamodb', 'put-resource-policy', '--resource-arn', state.tableArn, '--policy', json(ledgerResourcePolicy(state))], identity.region);
  return aws(['dynamodb', 'describe-table', '--table-name', TABLE_NAME], identity.region).Table;
}

function ensurePause(name) {
  let parameter = awsOptional(['ssm', 'get-parameter', '--name', name], identity.region, ['ParameterNotFound']);
  if (!parameter) {
    parameter = aws(['ssm', 'put-parameter', '--name', name, '--value', 'run', '--type', 'String', '--tier', 'Standard', '--description', 'run or pause; only the administrator may change this signer stop switch', '--tags', JSON.stringify([{ Key: 'Application', Value: 'tsd' }, { Key: 'ManagedBy', Value: 'tsd-signer-operator-v1' }])], identity.region);
    parameter = aws(['ssm', 'get-parameter', '--name', name], identity.region);
  }
  if (!['run', 'pause'].includes(parameter.Parameter?.Value) || parameter.Parameter?.Type !== 'String' || parameter.Parameter?.Tier && parameter.Parameter.Tier !== 'Standard') throw new Error(`Unexpected pause setting ${name}; it was not changed`);
  return { name: parameter.Parameter.Name, value: parameter.Parameter.Value, version: parameter.Parameter.Version, tier: parameter.Parameter.Tier ?? 'Standard' };
}

function ensureSecret(state) {
  let secret = awsOptional(['secretsmanager', 'describe-secret', '--secret-id', SECRET_NAME], identity.region, ['ResourceNotFoundException']);
  if (!secret) secret = aws(['secretsmanager', 'create-secret', '--name', SECRET_NAME, '--description', 'TSD signer-only TXC/Ethereum/Base RPC endpoints. The administrator enters the value in the AWS console.', '--tags', JSON.stringify([{ Key: 'Application', Value: 'tsd' }, { Key: 'Environment', Value: environment }, { Key: 'ManagedBy', Value: 'tsd-signer-operator-v1' }])], identity.region);
  state.secretArn = secret.ARN;
  saveState(workdir, state);
  aws(['secretsmanager', 'put-resource-policy', '--secret-id', state.secretArn, '--resource-policy', json(rpcSecretResourcePolicy(state))], identity.region);
  secret = aws(['secretsmanager', 'describe-secret', '--secret-id', state.secretArn], identity.region);
  return { arn: secret.ARN, name: secret.Name, hasCurrentValue: Boolean(secret.VersionIdsToStages && Object.values(secret.VersionIdsToStages).some(stages => stages.includes('AWSCURRENT'))) };
}

function blockOne() {
  const state = stateOrBase();
  if (!state) throw new Error('Run block 0 first');
  if (state.mode === 'live') throw new Error('This deployment is live; block 1 cannot downgrade it');
  ensureIdentity(state);
  const role = ensureRole(state, 'shadow');
  const table = ensureTable(state);
  const pause = [ensurePause(PAUSE_GLOBAL), ensurePause(PAUSE_APPLICATION)];
  const secret = ensureSecret(state);
  saveState(workdir, state);
  saveReadback('readback-1.json', { identity: { keyId: state.identity.keyId, keyArn: state.identity.keyArn, spkiSha256: state.identity.public.publicKeySpkiSha256 }, role, table: { arn: state.tableArn, deletionProtection: table.DeletionProtectionEnabled, keySchema: table.KeySchema, billing: table.BillingModeSummary?.BillingMode ?? 'PAY_PER_REQUEST' }, pause, secret, warning: 'The RPC secret has no value until the administrator enters it. Shadow schedule remains off.' });
}

function ensureLogGroup() {
  const groups = aws(['logs', 'describe-log-groups', '--log-group-name-prefix', logGroupName], identity.region).logGroups ?? [];
  if (!groups.some(group => group.logGroupName === logGroupName)) awsWrite(['logs', 'create-log-group', '--log-group-name', logGroupName], identity.region);
  awsWrite(['logs', 'put-retention-policy', '--log-group-name', logGroupName, '--retention-in-days', '30'], identity.region);
}

function makeZip(state, mode) {
  const directory = functionDirectory();
  publicScan(directory);
  const deployment = deploymentFor(state, mode), deploymentFile = path.join(workdir, `deployment-${mode}.json`);
  saveJson(deploymentFile, deployment);
  const zip = path.join(workdir, `function-${mode}.zip`);
  writeFunctionZip(zip, [{ name: 'index.mjs', source: path.join(directory, 'index.mjs') }, { name: 'policy.json', source: path.join(directory, 'policy.json') }, { name: 'deployment.json', source: deploymentFile }]);
  return { zip, sha256: hash(zip), codeSha256: createHash('sha256').update(fs.readFileSync(zip)).digest('base64'), deploymentSha256: hash(deploymentFile), policySha256: hash(path.join(directory, 'policy.json')), functionSha256: hash(path.join(directory, 'index.mjs')) };
}

function waitFunction() {
  for (let attempt = 0; attempt < 20; attempt++) {
    const config = aws(['lambda', 'get-function-configuration', '--function-name', FUNCTION_NAME], identity.region);
    if (config.State === 'Active' && (!config.LastUpdateStatus || config.LastUpdateStatus === 'Successful')) return config;
    if (config.State === 'Failed' || config.LastUpdateStatus === 'Failed') throw new Error('Lambda reports a failed state; schedule remains disabled');
    execFileSyncNoop();
  }
  throw new Error('Lambda did not become ready within the bounded read-back; rerun after inspecting it');
}
function execFileSyncNoop() { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000); }

function installFunction(state, artifact) {
  let config = awsOptional(['lambda', 'get-function-configuration', '--function-name', FUNCTION_NAME], identity.region, ['ResourceNotFoundException']);
  if (!config) {
    aws(['lambda', 'create-function', '--function-name', FUNCTION_NAME, '--runtime', 'nodejs22.x', '--role', runtimeRoleArn, '--handler', 'index.handler', '--zip-file', `fileb://${artifact.zip}`, '--timeout', '55', '--memory-size', '256', '--architectures', 'x86_64', '--no-publish', '--tags', tags({ Environment: environment })], identity.region);
  } else {
    if (config.FunctionArn !== functionArn || config.Role !== runtimeRoleArn) throw new Error('Existing function identity or role differs; refusing to adopt it');
    if (config.CodeSha256 !== artifact.codeSha256) {
      aws(['lambda', 'update-function-code', '--function-name', FUNCTION_NAME, '--zip-file', `fileb://${artifact.zip}`, '--no-publish'], identity.region);
      waitFunction();
    }
    aws(['lambda', 'update-function-configuration', '--function-name', FUNCTION_NAME, '--runtime', 'nodejs22.x', '--role', runtimeRoleArn, '--handler', 'index.handler', '--timeout', '55', '--memory-size', '256'], identity.region);
  }
  config = waitFunction();
  if (config.Timeout !== 55 || config.Runtime !== 'nodejs22.x' || config.CodeSha256 !== artifact.codeSha256) throw new Error('Function read-back differs from the reviewed artifact');
  aws(['lambda', 'put-function-concurrency', '--function-name', FUNCTION_NAME, '--reserved-concurrent-executions', '1'], identity.region);
  return config;
}

function ensureSchedule(state, enabled) {
  const rule = aws(['events', 'put-rule', '--name', SCHEDULE_NAME, '--schedule-expression', 'rate(1 minute)', '--state', enabled ? 'ENABLED' : 'DISABLED', '--description', 'Only invoker of the TSD pull signer; one run per minute'], identity.region);
  const targets = aws(['events', 'put-targets', '--rule', SCHEDULE_NAME, '--targets', `Id=${FUNCTION_NAME},Arn=${functionArn}`], identity.region);
  if (targets.FailedEntryCount !== 0 || (targets.FailedEntries ?? []).length !== 0) throw new Error('Schedule target was rejected');
  const policy = awsOptional(['lambda', 'get-policy', '--function-name', FUNCTION_NAME], identity.region, ['ResourceNotFoundException']);
  const statements = policy ? JSON.parse(policy.Policy).Statement ?? [] : [];
  const unexpected = statements.filter(statement => statement.Sid !== 'signer-schedule-only');
  if (unexpected.length) throw new Error('Function has an unexpected invoke permission; no permission was removed');
  if (!statements.length) aws(['lambda', 'add-permission', '--function-name', FUNCTION_NAME, '--statement-id', 'signer-schedule-only', '--action', 'lambda:InvokeFunction', '--principal', 'events.amazonaws.com', '--source-arn', rule.RuleArn, '--source-account', identity.account], identity.region);
  else {
    const statement = statements[0];
    if (statement.Effect !== 'Allow' || statement.Principal?.Service !== 'events.amazonaws.com' || statement.Action !== 'lambda:InvokeFunction' || statement.Condition?.ArnLike?.['AWS:SourceArn'] !== rule.RuleArn || statement.Condition?.StringEquals?.['AWS:SourceAccount'] !== identity.account) throw new Error('Existing schedule permission differs; refusing to replace it');
  }
  return { ruleArn: rule.RuleArn, state: enabled ? 'ENABLED' : 'DISABLED', target: functionArn };
}

function ensureAlerts(topicArn) {
  const rules = {};
  for (const kind of ALERT_KINDS) {
    const name = alertRuleName(kind);
    const rule = aws(['events', 'put-rule', '--name', name, '--event-pattern', json(alertEventPattern(kind, { runtimeRoleArn })), '--state', 'ENABLED', '--description', `Security alert: signer ${kind} change`], identity.region);
    const target = aws(['events', 'put-targets', '--rule', name, '--targets', `Id=signer-alerts,Arn=${topicArn}`], identity.region);
    if (target.FailedEntryCount !== 0 || (target.FailedEntries ?? []).length) throw new Error(`Alert target failed for ${kind}`);
    rules[kind] = rule.RuleArn;
  }
  awsWrite(['logs', 'put-metric-filter', '--log-group-name', logGroupName, '--filter-name', 'tsd-signer-failed-pull', '--filter-pattern', '{ $.signerAlert = true && $.kind = "pull-failed" }', '--metric-transformations', 'metricName=FailedPulls,metricNamespace=TSD/Signer,metricValue=1,defaultValue=0'], identity.region);
  awsWrite(['cloudwatch', 'put-metric-alarm', '--alarm-name', 'tsd-signer-pull-failed-five-minutes', '--alarm-description', 'Five consecutive one-minute periods with a failed pull, or no metric data', '--namespace', 'TSD/Signer', '--metric-name', 'FailedPulls', '--statistic', 'Sum', '--period', '60', '--evaluation-periods', '5', '--datapoints-to-alarm', '5', '--threshold', '1', '--comparison-operator', 'GreaterThanOrEqualToThreshold', '--treat-missing-data', 'breaching', '--actions-enabled', '--alarm-actions', topicArn], identity.region);
  // A decision that could not be handed back is retried by the bridge and is not a pull failure or a
  // function error, so it has its own signal: three one-minute periods in a row with an undelivered result.
  awsWrite(['logs', 'put-metric-filter', '--log-group-name', logGroupName, '--filter-name', 'tsd-signer-undelivered-result', '--filter-pattern', '{ $.signerAlert = true && ($.kind = "result-delivery-failed" || $.kind = "result-refused-by-bridge") }', '--metric-transformations', 'metricName=UndeliveredResults,metricNamespace=TSD/Signer,metricValue=1,defaultValue=0'], identity.region);
  awsWrite(['cloudwatch', 'put-metric-alarm', '--alarm-name', 'tsd-signer-results-undelivered-three-minutes', '--alarm-description', 'Three consecutive one-minute periods in which a decision was not accepted by the bridge', '--namespace', 'TSD/Signer', '--metric-name', 'UndeliveredResults', '--statistic', 'Sum', '--period', '60', '--evaluation-periods', '3', '--datapoints-to-alarm', '3', '--threshold', '1', '--comparison-operator', 'GreaterThanOrEqualToThreshold', '--treat-missing-data', 'notBreaching', '--actions-enabled', '--alarm-actions', topicArn], identity.region);
  awsWrite(['cloudwatch', 'put-metric-alarm', '--alarm-name', 'tsd-signer-function-errors', '--alarm-description', 'Any signer function error', '--namespace', 'AWS/Lambda', '--metric-name', 'Errors', '--dimensions', JSON.stringify([{ Name: 'FunctionName', Value: FUNCTION_NAME }]), '--statistic', 'Sum', '--period', '60', '--evaluation-periods', '1', '--threshold', '1', '--comparison-operator', 'GreaterThanOrEqualToThreshold', '--treat-missing-data', 'notBreaching', '--actions-enabled', '--alarm-actions', topicArn], identity.region);
  return rules;
}

function assertNoFunctionUrl() {
  const urls = aws(['lambda', 'list-function-url-configs', '--function-name', FUNCTION_NAME], identity.region).FunctionUrlConfigs ?? [];
  if (urls.length) throw new Error('STOP: a function URL exists; this package will not remove it or continue');
}

function blockTwo() {
  const state = stateOrBase();
  if (!state?.identity || !state.tableArn || !state.secretArn) throw new Error('Run block 1 first');
  if (state.mode === 'live') throw new Error('This deployment is live; block 2 cannot downgrade it');
  const existingRule = awsOptional(['events', 'describe-rule', '--name', SCHEDULE_NAME], identity.region, ['ResourceNotFoundException']);
  if (existingRule?.State === 'ENABLED') throw new Error('STOP: disable the schedule before changing the shadow function');
  ensureLogGroup();
  const topic = ensureTopic();
  const artifact = makeZip(state, 'shadow');
  const config = installFunction(state, artifact);
  const role = ensureRole(state, 'shadow');
  const schedule = ensureSchedule(state, false);
  const alertRules = ensureAlerts(topic.topicArn);
  assertNoFunctionUrl();
  state.mode = 'shadow'; state.artifact = artifact; saveState(workdir, state);
  saveReadback('readback-2.json', { mode: 'shadow', artifact, function: { arn: config.FunctionArn, runtime: config.Runtime, timeout: config.Timeout, memory: config.MemorySize, codeSha256: config.CodeSha256, reservedConcurrency: 1 }, role, schedule, alertRules, failedPullAlarm: { periods: 5, secondsPerPeriod: 60, missingData: 'breaching' }, undeliveredResultAlarm: { periods: 3, secondsPerPeriod: 60, missingData: 'notBreaching', counts: ['result-delivery-failed', 'result-refused-by-bridge'] }, functionErrorAlarm: { periods: 1, secondsPerPeriod: 60, missingData: 'notBreaching' }, functionUrls: [], alertEmail: topic, warning: topic.emailConfirmed ? 'Schedule is DISABLED. Enter the RPC secret, then run block 3.' : 'STOP: confirm the signer-alerts email subscription before block 3.' });
}

function blockThree() {
  const state = stateOrBase();
  if (!state || state.mode !== 'shadow') throw new Error('Run shadow deployment block 2 first');
  const topic = ensureTopic();
  if (!topic.emailConfirmed) throw new Error('STOP: the signer-alerts email subscription is absent or unconfirmed');
  const secret = ensureSecret(state);
  if (!secret.hasCurrentValue) throw new Error('STOP: enter the RPC secret in the AWS console first; no value was read or printed');
  assertNoFunctionUrl();
  const schedule = ensureSchedule(state, true);
  saveReadback('readback-3.json', { mode: 'shadow', schedule, secret, alertEmail: topic, note: 'Shadow pulls are enabled. The role has no operating-key signing permission and the bridge queue remains separately gated.' });
}

function blockFour() {
  if (environment !== 'production') throw new Error('Live mode exists only in production');
  const state = stateOrBase();
  if (!state || state.mode !== 'shadow') throw new Error('Production shadow must be installed first');
  const clearance = path.join(workdir, 'STAGE-5-CLEARANCE.txt');
  if (!fs.existsSync(clearance) || !fs.readFileSync(clearance, 'utf8').includes('Stage 5 live signing cleared by the auditor')) throw new Error('STOP: add the separate auditor Stage 5 clearance file first');
  if (confirmation !== 'I HAVE STAGE 5 CLEARANCE TO SIGN LIVE') throw new Error('STOP: exact live confirmation phrase required');
  // From this point any failure leaves the schedule disabled. There is no fallback send.
  ensureSchedule(state, false);
  const artifact = makeZip(state, 'live');
  const config = installFunction(state, artifact);
  const role = ensureRole(state, 'live');
  assertNoFunctionUrl();
  const schedule = ensureSchedule(state, true);
  state.mode = 'live'; state.artifact = artifact; saveState(workdir, state);
  saveReadback('readback-4.json', { mode: 'live', artifact, function: { arn: config.FunctionArn, timeout: config.Timeout, codeSha256: config.CodeSha256, reservedConcurrency: 1 }, role, schedule, functionUrls: [], clearanceSha256: hash(clearance), note: 'Live cutover completed by the administrator from the separately cleared package. This read-back is not a broadcast receipt.' });
}

if (block === 0) blockZero();
else if (block === 1) blockOne();
else if (block === 2) blockTwo();
else if (block === 3) blockThree();
else blockFour();
console.log('\nSTOP: send the complete non-secret output to the auditor and wait for the next exact block release.');
