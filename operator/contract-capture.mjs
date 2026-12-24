// Capture real operator-script AWS CLI arguments using only local doubles.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { compressedFromSpki } from './lib/manifests.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = process.argv[2];
if (!root || !path.resolve(root).startsWith('/tmp/')) throw new Error('A fresh /tmp capture directory is required');
fs.mkdirSync(root, { recursive: true });
const EXAMPLE = JSON.parse(fs.readFileSync(path.join(here, 'example.deployment.json'), 'utf8'));
const adminArn = account => `arn:aws:sts::${account}:assumed-role/${EXAMPLE.administrator.ssoRoleName}/${EXAMPLE.administrator.sessionName}`;
const calls = [];
for (const environment of ['staging', 'production']) {
  const dir = path.join(root, environment); fs.mkdirSync(dir);
  const bin = path.join(dir, 'bin'); fs.mkdirSync(bin);
  const mock = path.join(dir, 'mock-aws.mjs'); fs.copyFileSync(path.join(here, 'mock-aws.mjs'), mock);
  fs.writeFileSync(path.join(bin, 'aws'), `#!/bin/bash\nexec "${process.execPath}" "${mock}" "$@"\n`, { mode: 0o700 });
  const { account, stem } = EXAMPLE.environments[environment];
  const env = { PATH: `${bin}:${process.env.PATH}`, HOME: dir, MOCK_AWS_DIR: dir, MOCK_ACCOUNT: account, MOCK_ENVIRONMENT: environment, MOCK_ADMIN_ARN: adminArn(account), SIGNER_DEPLOYMENT_FILE: path.join(here, 'example.deployment.json'), SIGNER_FUNCTION_DIR: path.join(dir, 'function') };
  fs.mkdirSync(env.SIGNER_FUNCTION_DIR);
  fs.writeFileSync(path.join(env.SIGNER_FUNCTION_DIR, 'index.mjs'), 'export async function handler() { return { offline: true }; }\n');
  fs.copyFileSync(path.join(here, '..', 'signer', 'config', 'example.policy.json'), path.join(env.SIGNER_FUNCTION_DIR, 'policy.json'));
  const run = command => { const result = spawnSync(command[0], command.slice(1), { env, encoding: 'utf8', timeout: 120000 }); if (result.status !== 0) throw new Error(result.stderr); return result; };
  run([path.join(bin, 'aws'), 'sts', 'get-caller-identity', '--region', 'us-east-1', '--output', 'json']);
  const stateFile = path.join(dir, 'mock-state.json'), initial = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  const g1 = path.join(dir, 'g1'); fs.mkdirSync(g1);
  for (const key of Object.values(initial.keys)) {
    const role = key.aliases[0].replace(`alias/${stem}-`, '');
    fs.writeFileSync(path.join(g1, `create-${role}.json`), JSON.stringify({ kind: 'TSD_REAL_KEY_CREATION', env: environment, role, alias: key.aliases[0], account, region: 'us-east-1', keyId: key.metadata.KeyId, keyArn: key.metadata.ARN }));
    fs.writeFileSync(path.join(g1, `public-${role}.json`), JSON.stringify({ kind: 'TSD_REAL_KEY_PUBLIC_ONLY', role, compressedPublicKey: compressedFromSpki(Buffer.from(key.publicKey, 'base64')) }));
  }
  const work = path.join(dir, 'work');
  const operator = (block, source = '-', confirmation) => run([process.execPath, path.join(here, 'operator.mjs'), environment, String(block), work, source, ...(confirmation ? [confirmation] : [])]);
  operator(0, g1); operator(1); operator(2);
  const current = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  Object.values(current.secrets)[0].VersionIdsToStages = { offline: ['AWSCURRENT'] };
  const topic = Object.values(current.topics)[0]; topic.subscriptions = [{ Protocol: 'email', Endpoint: EXAMPLE.alertEmail, SubscriptionArn: `${topic.arn}:offline` }];
  fs.writeFileSync(stateFile, JSON.stringify(current));
  operator(3);
  if (environment === 'production') {
    fs.writeFileSync(path.join(work, 'STAGE-5-CLEARANCE.txt'), 'Stage 5 live signing cleared by the auditor\nOffline contract fixture only.\n');
    operator(4, '-', 'I HAVE STAGE 5 CLEARANCE TO SIGN LIVE');
  }
  calls.push(...fs.readFileSync(path.join(dir, 'calls.jsonl'), 'utf8').trim().split('\n').map(line => JSON.parse(line)));
}
process.stdout.write(JSON.stringify(calls));
