// Local AWS CLI double for tests. It never opens a socket or uses credentials.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';

const dir = process.env.MOCK_AWS_DIR;
const account = process.env.MOCK_ACCOUNT, environment = process.env.MOCK_ENVIRONMENT;
if (!dir || !/^\d{12}$/.test(account ?? '') || !['staging', 'production'].includes(environment)) throw new Error('MOCK_AWS_DIR, MOCK_ACCOUNT and MOCK_ENVIRONMENT are required');
const region = 'us-east-1', stem = environment === 'staging' ? 'tsd-staging' : 'tsd-prod';
const stateFile = path.join(dir, 'mock-state.json'), callsFile = path.join(dir, 'calls.jsonl');
const args = process.argv.slice(2);
fs.mkdirSync(dir, { recursive: true });
fs.appendFileSync(callsFile, JSON.stringify({ service: args[0], operation: args[1], args }) + '\n');
if (process.env.MOCK_FAIL_ON === `${args[0]}:${args[1]}`) { process.stderr.write('An error occurred (InjectedFailure) in the offline double\n'); process.exit(1); }

function publicOnly(curve) {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
  return publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
}
function metadata(keyId, spec, description) {
  return { AWSAccountId: account, KeyId: keyId, ARN: `arn:aws:kms:${region}:${account}:key/${keyId}`, CreationDate: 1790000000, Enabled: true, Description: description, KeyUsage: 'SIGN_VERIFY', KeyState: 'Enabled', Origin: 'AWS_KMS', MultiRegion: false, KeyManager: 'CUSTOMER', CustomerMasterKeySpec: spec, KeySpec: spec, SigningAlgorithms: ['ECDSA_SHA_256'] };
}
function initial() {
  const keys = {};
  for (const role of ['txc-gas', 'ethereum-payout', 'base-payout']) {
    const id = randomUUID(), key = { metadata: metadata(id, 'ECC_SECG_P256K1', `offline ${role}`), publicKey: publicOnly('secp256k1'), aliases: [`alias/${stem}-${role}`], policy: null };
    keys[key.metadata.ARN] = key;
  }
  return { keys, roles: { 'tsd-signer-runtime': { RoleName: 'tsd-signer-runtime', Arn: `arn:aws:iam::${account}:role/tsd-signer-runtime`, AssumeRolePolicyDocument: {}, policies: {} } }, tables: {}, parameters: {}, secrets: {}, functions: {}, rules: {}, topics: {}, logGroups: {}, metricFilters: {}, alarms: {} };
}
const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : initial();
const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
const output = value => { save(); process.stdout.write(JSON.stringify(value ?? {}) + '\n'); };
const silent = () => { save(); };
function fail(code) { process.stderr.write(`An error occurred (${code}) when calling the offline double\n`); process.exit(1); }
const has = flag => args.includes(`--${flag}`);
const flag = (name, fallback) => { const index = args.indexOf(`--${name}`); return index < 0 ? fallback : args[index + 1]; };
const all = name => {
  const values = [];
  args.forEach((arg, i) => {
    if (arg !== `--${name}`) return;
    for (let j = i + 1; j < args.length && !args[j].startsWith('--'); j++) values.push(args[j]);
  });
  return values;
};
const jsonFlag = name => JSON.parse(flag(name));
const keyId = flag('key-id');
function key(id = keyId) { const found = state.keys[id] ?? Object.values(state.keys).find(item => item.metadata.KeyId === id || item.aliases.includes(id)); if (!found) fail('NotFoundException'); return found; }
function ruleName() { return flag('name', flag('rule')); }
function functionName() { return flag('function-name'); }
function fn() { const found = state.functions[functionName()]; if (!found) fail('ResourceNotFoundException'); return found; }
function topicArn() { return flag('topic-arn'); }
function topic() { const found = state.topics[topicArn()]; if (!found) fail('NotFoundException'); return found; }
function zipFile(value) { const file = value.replace(/^fileb:\/\//, ''); return createHash('sha256').update(fs.readFileSync(file)).digest('base64'); }

const [service, operation] = args;
if (service === 'sts' && operation === 'get-caller-identity') output({ UserId: 'OFFLINE', Account: account, Arn: process.env.MOCK_ADMIN_ARN });
else if (service === 'kms' && operation === 'list-aliases') output({ Aliases: Object.values(state.keys).filter(item => !keyId || item.metadata.ARN === keyId).flatMap(item => item.aliases.map(alias => ({ AliasName: alias, AliasArn: `arn:aws:kms:${region}:${account}:${alias}`, TargetKeyId: item.metadata.KeyId }))) });
else if (service === 'kms' && operation === 'describe-key') output({ KeyMetadata: key().metadata });
else if (service === 'kms' && operation === 'get-public-key') { const found = key(); output({ KeyId: found.metadata.ARN, PublicKey: found.publicKey, KeySpec: found.metadata.KeySpec, KeyUsage: 'SIGN_VERIFY', SigningAlgorithms: ['ECDSA_SHA_256'] }); }
else if (service === 'kms' && operation === 'create-key') {
  const id = randomUUID(), item = { metadata: metadata(id, flag('key-spec'), flag('description')), publicKey: publicOnly('secp256k1'), aliases: [], policy: jsonFlag('policy') };
  item.publicKey = publicOnly(flag('key-spec') === 'ECC_NIST_P256' ? 'prime256v1' : 'secp256k1');
  item.metadata.MultiRegion = has('multi-region');
  state.keys[item.metadata.ARN] = item; output({ KeyMetadata: item.metadata });
}
else if (service === 'kms' && operation === 'create-alias') { const found = key(flag('target-key-id')); found.aliases.push(flag('alias-name')); silent(); }
else if (service === 'iam' && operation === 'get-role') output({ Role: state.roles[flag('role-name')] ?? fail('NoSuchEntityException') });
else if (service === 'iam' && operation === 'update-assume-role-policy') { state.roles[flag('role-name')].AssumeRolePolicyDocument = jsonFlag('policy-document'); silent(); }
else if (service === 'iam' && operation === 'put-role-policy') { state.roles[flag('role-name')].policies[flag('policy-name')] = jsonFlag('policy-document'); silent(); }
else if (service === 'iam' && operation === 'get-role-policy') { const policy = state.roles[flag('role-name')].policies[flag('policy-name')]; if (!policy) fail('NoSuchEntityException'); output({ RoleName: flag('role-name'), PolicyName: flag('policy-name'), PolicyDocument: policy }); }
else if (service === 'iam' && operation === 'list-role-policies') output({ PolicyNames: Object.keys(state.roles[flag('role-name')].policies) });
else if (service === 'iam' && operation === 'list-attached-role-policies') output({ AttachedPolicies: [] });
else if (service === 'dynamodb' && operation === 'describe-table') { const table = state.tables[flag('table-name')]; if (!table) fail('ResourceNotFoundException'); output({ Table: table }); }
else if (service === 'dynamodb' && operation === 'create-table') {
  const name = flag('table-name'), table = { TableName: name, TableArn: `arn:aws:dynamodb:${region}:${account}:table/${name}`, TableStatus: 'ACTIVE', BillingModeSummary: { BillingMode: flag('billing-mode') }, DeletionProtectionEnabled: has('deletion-protection-enabled'), KeySchema: all('key-schema').map(value => { const [name, kind] = value.split(','); return { AttributeName: name.split('=')[1], KeyType: kind.split('=')[1] }; }), resourcePolicy: null, pitr: false };
  state.tables[name] = table; output({ TableDescription: table });
}
else if (service === 'dynamodb' && operation === 'update-continuous-backups') { const table = state.tables[flag('table-name')]; table.pitr = flag('point-in-time-recovery-specification') === 'PointInTimeRecoveryEnabled=true'; output({ ContinuousBackupsDescription: { ContinuousBackupsStatus: 'ENABLED', PointInTimeRecoveryDescription: { PointInTimeRecoveryStatus: table.pitr ? 'ENABLED' : 'DISABLED' } } }); }
else if (service === 'dynamodb' && operation === 'put-resource-policy') { const table = Object.values(state.tables).find(item => item.TableArn === flag('resource-arn')); if (!table) fail('ResourceNotFoundException'); table.resourcePolicy = jsonFlag('policy'); output({ RevisionId: 'offline-1' }); }
else if (service === 'ssm' && operation === 'get-parameter') { const parameter = state.parameters[flag('name')]; if (!parameter) fail('ParameterNotFound'); output({ Parameter: parameter }); }
else if (service === 'ssm' && operation === 'put-parameter') { const parameter = { Name: flag('name'), Type: flag('type'), Value: flag('value'), Version: 1, Tier: flag('tier') }; state.parameters[parameter.Name] = parameter; output({ Version: 1, Tier: parameter.Tier }); }
else if (service === 'secretsmanager' && operation === 'describe-secret') { const secret = state.secrets[flag('secret-id')] ?? Object.values(state.secrets).find(item => item.ARN === flag('secret-id')); if (!secret) fail('ResourceNotFoundException'); output(secret); }
else if (service === 'secretsmanager' && operation === 'create-secret') { const name = flag('name'), secret = { ARN: `arn:aws:secretsmanager:${region}:${account}:secret:${name.replaceAll('/', '-')}-offline`, Name: name, Description: flag('description'), VersionIdsToStages: {}, resourcePolicy: null }; state.secrets[name] = secret; output(secret); }
else if (service === 'secretsmanager' && operation === 'put-resource-policy') { const secret = state.secrets[flag('secret-id')] ?? Object.values(state.secrets).find(item => item.ARN === flag('secret-id')); secret.resourcePolicy = jsonFlag('resource-policy'); output({ ARN: secret.ARN, Name: secret.Name }); }
else if (service === 'sns' && operation === 'get-topic-attributes') { const found = topic(); output({ Attributes: { TopicArn: found.arn, Policy: JSON.stringify(found.policy) } }); }
else if (service === 'sns' && operation === 'create-topic') { const arn = `arn:aws:sns:${region}:${account}:${flag('name')}`; state.topics[arn] = { arn, policy: null, subscriptions: [] }; output({ TopicArn: arn }); }
else if (service === 'sns' && operation === 'set-topic-attributes') { topic().policy = JSON.parse(flag('attribute-value')); silent(); }
else if (service === 'sns' && operation === 'list-subscriptions-by-topic') output({ Subscriptions: topic().subscriptions });
else if (service === 'logs' && operation === 'describe-log-groups') output({ logGroups: Object.keys(state.logGroups).filter(name => name.startsWith(flag('log-group-name-prefix'))).map(name => ({ logGroupName: name })) });
else if (service === 'logs' && operation === 'create-log-group') { state.logGroups[flag('log-group-name')] = { retentionInDays: null }; silent(); }
else if (service === 'logs' && operation === 'put-retention-policy') { state.logGroups[flag('log-group-name')].retentionInDays = Number(flag('retention-in-days')); silent(); }
else if (service === 'logs' && operation === 'put-metric-filter') { state.metricFilters[flag('filter-name')] = { logGroupName: flag('log-group-name'), filterPattern: flag('filter-pattern'), metricTransformations: flag('metric-transformations') }; silent(); }
else if (service === 'lambda' && operation === 'get-function-configuration') output(fn().config);
else if (service === 'lambda' && operation === 'create-function') {
  const code = flag('zip-file'), config = { FunctionName: functionName(), FunctionArn: `arn:aws:lambda:${region}:${account}:function:${functionName()}`, Runtime: flag('runtime'), Role: flag('role'), Handler: flag('handler'), Timeout: Number(flag('timeout')), MemorySize: Number(flag('memory-size')), CodeSha256: zipFile(code), State: 'Active', LastUpdateStatus: 'Successful', ReservedConcurrentExecutions: null };
  state.functions[functionName()] = { config, policy: [], urls: [] }; output({ ...config });
}
else if (service === 'lambda' && operation === 'update-function-code') { const found = fn(); found.config.CodeSha256 = zipFile(flag('zip-file')); output(found.config); }
else if (service === 'lambda' && operation === 'update-function-configuration') { const found = fn(); for (const [flagName, key, number] of [['runtime', 'Runtime', false], ['role', 'Role', false], ['handler', 'Handler', false], ['timeout', 'Timeout', true], ['memory-size', 'MemorySize', true]]) if (flag(flagName)) found.config[key] = number ? Number(flag(flagName)) : flag(flagName); output(found.config); }
else if (service === 'lambda' && operation === 'put-function-concurrency') { const found = fn(); found.config.ReservedConcurrentExecutions = Number(flag('reserved-concurrent-executions')); output({ ReservedConcurrentExecutions: found.config.ReservedConcurrentExecutions }); }
else if (service === 'lambda' && operation === 'list-function-url-configs') output({ FunctionUrlConfigs: fn().urls });
else if (service === 'lambda' && operation === 'get-policy') { const found = fn(); if (!found.policy.length) fail('ResourceNotFoundException'); output({ Policy: JSON.stringify({ Version: '2012-10-17', Statement: found.policy }) }); }
else if (service === 'lambda' && operation === 'add-permission') {
  const statement = { Sid: flag('statement-id'), Effect: 'Allow', Principal: { Service: flag('principal') }, Action: flag('action'), Condition: { ArnLike: { 'AWS:SourceArn': flag('source-arn') }, StringEquals: { 'AWS:SourceAccount': flag('source-account') } } };
  fn().policy.push(statement); output({ Statement: JSON.stringify(statement) });
}
else if (service === 'events' && operation === 'describe-rule') { const rule = state.rules[ruleName()]; if (!rule) fail('ResourceNotFoundException'); output(rule); }
else if (service === 'events' && operation === 'put-rule') {
  const name = ruleName(), existing = state.rules[name] ?? {}, rule = { ...existing, Name: name, Arn: existing.Arn ?? `arn:aws:events:${region}:${account}:rule/${name}`, State: flag('state'), ScheduleExpression: flag('schedule-expression', existing.ScheduleExpression), EventPattern: flag('event-pattern', existing.EventPattern), Description: flag('description', existing.Description), Targets: existing.Targets ?? [] };
  state.rules[name] = rule; output({ RuleArn: rule.Arn });
}
else if (service === 'events' && operation === 'put-targets') { const rule = state.rules[ruleName()]; rule.Targets = all('targets').flatMap(value => value.split(',').map(pair => pair.split('='))).map(() => null); rule.Targets = all('targets').map(value => Object.fromEntries(value.split(',').map(pair => { const index = pair.indexOf('='); return [pair.slice(0, index), pair.slice(index + 1)]; }))); output({ FailedEntryCount: 0, FailedEntries: [] }); }
else if (service === 'cloudwatch' && operation === 'put-metric-alarm') { state.alarms[flag('alarm-name')] = Object.fromEntries(args.filter(arg => arg.startsWith('--')).map(arg => [arg, args[args.indexOf(arg) + 1]])); silent(); }
else fail('OfflineOperationNotImplemented');
