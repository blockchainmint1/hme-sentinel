import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { compressedFromSpki } from './lib/manifests.mjs';
import { runtimePolicy, alertEventPattern, ALERT_KINDS } from './lib/policies.mjs';
import { writeFunctionZip } from './lib/zip.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const EXAMPLE = JSON.parse(fs.readFileSync(path.join(here, 'example.deployment.json'), 'utf8'));
const adminArn = account => `arn:aws:sts::${account}:assumed-role/${EXAMPLE.administrator.ssoRoleName}/${EXAMPLE.administrator.sessionName}`;
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'signer-operator-test-'));
test.after(() => fs.rmSync(root, { recursive: true, force: true }));

let setupNumber = 0;
function setup(environment) {
  const dir = path.join(root, `${environment}-${++setupNumber}`); fs.mkdirSync(dir);
  const bin = path.join(dir, 'bin'); fs.mkdirSync(bin);
  const mock = path.join(dir, 'mock-aws.mjs'); fs.copyFileSync(path.join(here, 'mock-aws.mjs'), mock);
  fs.writeFileSync(path.join(bin, 'aws'), `#!/bin/bash\nexec "${process.execPath}" "${mock}" "$@"\n`, { mode: 0o700 });
  const account = EXAMPLE.environments[environment].account;
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, HOME: dir, MOCK_AWS_DIR: dir, MOCK_ACCOUNT: account, MOCK_ENVIRONMENT: environment, MOCK_ADMIN_ARN: adminArn(account), SIGNER_DEPLOYMENT_FILE: path.join(here, 'example.deployment.json'), SIGNER_FUNCTION_DIR: path.join(dir, 'function') };
  delete env.AWS_ACCESS_KEY_ID; delete env.AWS_SECRET_ACCESS_KEY; delete env.AWS_SESSION_TOKEN; delete env.MOCK_FAIL_ON;
  const functionDir = path.join(dir, 'function'); fs.mkdirSync(functionDir);
  fs.writeFileSync(path.join(functionDir, 'index.mjs'), '// offline reviewed-function stand-in\nexport async function handler() { return { offline: true }; }\n');
  fs.copyFileSync(path.join(here, '..', 'signer', 'config', 'example.policy.json'), path.join(functionDir, 'policy.json'));
  const invoke = (block, workdir, g1 = '-', confirmation, extraEnv = {}) => {
    const args = [path.join(here, 'operator.mjs'), environment, String(block), workdir, g1];
    if (confirmation !== undefined) args.push(confirmation);
    const result = spawnSync(process.execPath, args, { env: { ...env, ...extraEnv }, encoding: 'utf8', timeout: 120000 });
    return result;
  };
  const ok = (block, workdir, g1 = '-', confirmation, extraEnv = {}) => {
    const result = invoke(block, workdir, g1, confirmation, extraEnv);
    assert.equal(result.status, 0, `${environment} block ${block}: ${result.stderr}\n${result.stdout}`);
    return result;
  };
  // Initialize the three existing G1 public keys in the double, then build only their public manifests.
  const initial = spawnSync(path.join(bin, 'aws'), ['sts', 'get-caller-identity', '--region', 'us-east-1', '--output', 'json'], { env, encoding: 'utf8' });
  assert.equal(initial.status, 0, initial.stderr);
  const stateFile = path.join(dir, 'mock-state.json'), mockState = () => JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  const g1 = path.join(dir, 'g1'); fs.mkdirSync(g1);
  const stem = environment === 'staging' ? 'tsd-staging' : 'tsd-prod';
  for (const key of Object.values(mockState().keys)) {
    const role = key.aliases[0].replace(`alias/${stem}-`, '');
    const publicKey = Buffer.from(key.publicKey, 'base64');
    fs.writeFileSync(path.join(g1, `create-${role}.json`), JSON.stringify({ kind: 'TSD_REAL_KEY_CREATION', env: environment, role, alias: key.aliases[0], account, region: 'us-east-1', keyId: key.metadata.KeyId, keyArn: key.metadata.ARN }));
    fs.writeFileSync(path.join(g1, `public-${role}.json`), JSON.stringify({ kind: 'TSD_REAL_KEY_PUBLIC_ONLY', role, compressedPublicKey: compressedFromSpki(publicKey) }));
  }
  const work = path.join(dir, 'work');
  const readState = () => JSON.parse(fs.readFileSync(path.join(work, 'state.json'), 'utf8'));
  const permitShadow = () => {
    const current = mockState(), secret = Object.values(current.secrets)[0];
    secret.VersionIdsToStages = { 'offline-version': ['AWSCURRENT'] };
    const topic = Object.values(current.topics)[0];
    topic.subscriptions = [{ Protocol: 'email', Endpoint: EXAMPLE.alertEmail, SubscriptionArn: `${topic.arn}:offline-confirmed` }];
    fs.writeFileSync(stateFile, JSON.stringify(current));
  };
  return { dir, env, invoke, ok, g1, work, readState, mockState, stateFile, permitShadow, stem, account };
}

function installShadow(t) {
  t.ok(0, t.work, t.g1); t.ok(1, t.work); t.ok(2, t.work);
}

test('shadow deployment is complete, bounded, append-only and idempotent', () => {
  const t = setup('staging');
  installShadow(t);
  const state = t.readState(), mock = t.mockState();
  assert.equal(state.environment, 'staging'); assert.equal(state.mode, 'shadow');
  assert.equal(Object.keys(mock.keys).length, 4, 'exactly three operating keys plus one identity key');
  const identity = mock.keys[state.identity.keyArn];
  assert.equal(identity.metadata.KeySpec, 'ECC_NIST_P256'); assert.equal(identity.metadata.KeyUsage, 'SIGN_VERIFY');
  assert.equal(identity.metadata.MultiRegion, false);
  assert.ok(fs.readFileSync(path.join(t.work, 'identity-public.der')).length > 50);
  assert.match(fs.readFileSync(path.join(t.work, 'identity-public.json'), 'utf8'), /publicKeySpkiDerBase64/);
  const role = mock.roles['tsd-signer-runtime'];
  const shadow = role.policies['tsd-signer-runtime'];
  const sign = shadow.Statement.filter(item => item.Action === 'kms:Sign');
  assert.equal(sign.length, 1); assert.deepEqual(sign[0].Resource, state.identity.keyArn);
  assert.ok(!JSON.stringify(shadow).includes(state.operating['txc-gas'].keyArn));
  const ledger = shadow.Statement.find(item => item.Sid === 'AppendOnlySignerLedger');
  assert.deepEqual(ledger.Action, ['dynamodb:GetItem', 'dynamodb:PutItem', 'dynamodb:Query', 'dynamodb:TransactWriteItems', 'dynamodb:ConditionCheckItem']);
  assert.ok(!JSON.stringify(shadow).match(/UpdateItem|DeleteItem|GetPublicKey/));
  assert.equal(mock.functions['tsd-signer-runtime'].config.ReservedConcurrentExecutions, 1);
  assert.equal(mock.functions['tsd-signer-runtime'].config.Timeout, 55);
  assert.equal(mock.rules['tsd-signer-runtime-schedule'].State, 'DISABLED');
  assert.equal(mock.tables['tsd-signer-ledger'].DeletionProtectionEnabled, true);
  assert.equal(mock.tables['tsd-signer-ledger'].pitr, true);
  assert.equal(mock.tables['tsd-signer-ledger'].resourcePolicy.Statement.find(item => item.Sid === 'NoOtherReaderOfBroadcastableTransactions').Effect, 'Deny');
  assert.deepEqual(mock.functions['tsd-signer-runtime'].urls, []);
  assert.deepEqual(Object.keys(mock.alarms).sort(), ['tsd-signer-function-errors', 'tsd-signer-pull-failed-five-minutes', 'tsd-signer-results-undelivered-three-minutes']);
  assert.match(mock.metricFilters['tsd-signer-undelivered-result'].filterPattern, /result-delivery-failed.*result-refused-by-bridge/);
  assert.equal(mock.metricFilters['tsd-signer-failed-pull'].filterPattern.includes('pull-failed'), true);
  for (const kind of ALERT_KINDS) assert.ok(mock.rules[`tsd-signer-${kind}-change-alert`]);
  // Re-running creates no second key, function or table.
  t.ok(0, t.work, t.g1); t.ok(1, t.work); t.ok(2, t.work);
  assert.equal(Object.keys(t.mockState().keys).length, 4);
  assert.equal(t.readState().mode, 'shadow');
});

test('rerun never clears an existing pause', () => {
  const t = setup('staging'); t.ok(0, t.work, t.g1); t.ok(1, t.work);
  const current = t.mockState(); current.parameters['/signer/pause/tsd'].Value = 'pause'; fs.writeFileSync(t.stateFile, JSON.stringify(current));
  t.ok(1, t.work);
  assert.equal(t.mockState().parameters['/signer/pause/tsd'].Value, 'pause');
});

test('shadow start requires a secret value and confirmed alert email', () => {
  const t = setup('staging'); installShadow(t);
  let result = t.invoke(3, t.work); assert.notEqual(result.status, 0); assert.match(result.stderr, /signer-alerts email/);
  const current = t.mockState(), secret = Object.values(current.secrets)[0]; secret.VersionIdsToStages = { v: ['AWSCURRENT'] }; fs.writeFileSync(t.stateFile, JSON.stringify(current));
  result = t.invoke(3, t.work); assert.notEqual(result.status, 0); assert.match(result.stderr, /signer-alerts email/);
  t.permitShadow(); t.ok(3, t.work);
  assert.equal(t.mockState().rules['tsd-signer-runtime-schedule'].State, 'ENABLED');
  result = t.invoke(2, t.work); assert.notEqual(result.status, 0); assert.match(result.stderr, /disable the schedule/);
});

test('unexpected function URL stops shadow start', () => {
  const t = setup('staging'); installShadow(t); t.permitShadow();
  const current = t.mockState(); current.functions['tsd-signer-runtime'].urls.push({ FunctionUrl: 'https://offline.invalid/' }); fs.writeFileSync(t.stateFile, JSON.stringify(current));
  const result = t.invoke(3, t.work); assert.notEqual(result.status, 0); assert.match(result.stderr, /function URL exists/);
  assert.equal(t.mockState().rules['tsd-signer-runtime-schedule'].State, 'DISABLED');
});

test('wrong-environment G1 evidence is refused', () => {
  const staging = setup('staging'), production = setup('production');
  const result = production.invoke(0, production.work, staging.g1);
  assert.notEqual(result.status, 0); assert.match(result.stderr, /Wrong G1 creation manifest/);
  assert.equal(fs.existsSync(path.join(production.work, 'state.json')), false);
});

test('production live requires clearance and adds exactly three operating keys', () => {
  const t = setup('production'); installShadow(t); t.permitShadow(); t.ok(3, t.work);
  let result = t.invoke(4, t.work, '-', 'I HAVE STAGE 5 CLEARANCE TO SIGN LIVE');
  assert.notEqual(result.status, 0); assert.match(result.stderr, /Stage 5 clearance/);
  fs.writeFileSync(path.join(t.work, 'STAGE-5-CLEARANCE.txt'), 'Stage 5 live signing cleared by the auditor\nOffline fixture only.\n');
  result = t.invoke(4, t.work, '-', 'wrong'); assert.notEqual(result.status, 0); assert.match(result.stderr, /confirmation phrase/);
  t.ok(4, t.work, '-', 'I HAVE STAGE 5 CLEARANCE TO SIGN LIVE');
  const state = t.readState(); assert.equal(state.mode, 'live');
  const policy = t.mockState().roles['tsd-signer-runtime'].policies['tsd-signer-runtime'];
  const operating = policy.Statement.find(item => item.Sid === 'LiveOperatingKeysOnly');
  assert.deepEqual(operating.Resource, Object.values(state.operating).map(key => key.keyArn).sort());
  assert.equal(t.mockState().rules['tsd-signer-runtime-schedule'].State, 'ENABLED');
  assert.ok(!JSON.stringify(policy).match(/UpdateItem|DeleteItem|GetPublicKey/));
  t.ok(0, t.work, t.g1);
  assert.equal(t.readState().mode, 'live', 'a fresh G1 read-back must not forget live mode');
  result = t.invoke(1, t.work); assert.notEqual(result.status, 0); assert.match(result.stderr, /cannot downgrade/);
  result = t.invoke(2, t.work); assert.notEqual(result.status, 0); assert.match(result.stderr, /cannot downgrade/);
});

test('failed live code update leaves the schedule disabled and permits a safe rerun', () => {
  const t = setup('production'); installShadow(t); t.permitShadow(); t.ok(3, t.work);
  fs.writeFileSync(path.join(t.work, 'STAGE-5-CLEARANCE.txt'), 'Stage 5 live signing cleared by the auditor\nOffline fixture only.\n');
  const result = t.invoke(4, t.work, '-', 'I HAVE STAGE 5 CLEARANCE TO SIGN LIVE', { MOCK_FAIL_ON: 'lambda:update-function-code' });
  assert.notEqual(result.status, 0); assert.match(result.stderr, /InjectedFailure/);
  assert.equal(t.mockState().rules['tsd-signer-runtime-schedule'].State, 'DISABLED');
  assert.equal(t.readState().mode, 'shadow');
  t.ok(4, t.work, '-', 'I HAVE STAGE 5 CLEARANCE TO SIGN LIVE');
  assert.equal(t.readState().mode, 'live');
  assert.equal(t.mockState().rules['tsd-signer-runtime-schedule'].State, 'ENABLED');
});

test('staging cannot enter live mode', () => {
  const t = setup('staging'); installShadow(t); t.permitShadow(); t.ok(3, t.work);
  const result = t.invoke(4, t.work, '-', 'I HAVE STAGE 5 CLEARANCE TO SIGN LIVE');
  assert.notEqual(result.status, 0); assert.match(result.stderr, /only in production/);
});

test('policy and alert shapes retain the reviewed boundaries', () => {
  const state = { account: '444455556666', region: 'us-east-1', identity: { keyArn: 'arn:aws:kms:us-east-1:444455556666:key/identity' }, operating: { a: { keyArn: 'arn:a' }, b: { keyArn: 'arn:b' }, c: { keyArn: 'arn:c' } }, tableArn: 'arn:table', secretArn: 'arn:secret', logGroupArn: 'arn:logs' };
  const shadow = runtimePolicy(state, 'shadow'), live = runtimePolicy(state, 'live');
  const resources = policy => policy.Statement.flatMap(item => Array.isArray(item.Resource) ? item.Resource : [item.Resource]);
  assert.equal(resources(shadow).includes('arn:a'), false); assert.equal(resources(live).includes('arn:a'), true);
  assert.equal(shadow.Statement.filter(item => item.Action === 'kms:Sign').length, 1);
  assert.equal(live.Statement.filter(item => item.Action === 'kms:Sign').length, 2);
  for (const kind of ALERT_KINDS) assert.equal(alertEventPattern(kind, { runtimeRoleArn: 'arn:role' })['detail-type'][0], 'AWS API Call via CloudTrail');
});

test('deterministic ZIP has valid CRCs and exactly three files', () => {
  const dir = path.join(root, 'zip'); fs.mkdirSync(dir);
  for (const name of ['index.mjs', 'policy.json', 'deployment.json']) fs.writeFileSync(path.join(dir, name), `offline ${name}\n`);
  const one = path.join(dir, 'one.zip'), two = path.join(dir, 'two.zip');
  const entries = ['index.mjs', 'policy.json', 'deployment.json'].map(name => ({ name, source: path.join(dir, name) }));
  writeFunctionZip(one, entries); writeFunctionZip(two, entries);
  assert.deepEqual(fs.readFileSync(one), fs.readFileSync(two));
  const check = spawnSync('python3', ['-c', 'import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; print("\\n".join(sorted(z.namelist())))', one], { encoding: 'utf8' });
  assert.equal(check.status, 0, check.stderr); assert.equal(check.stdout.trim(), 'deployment.json\nindex.mjs\npolicy.json');
});
