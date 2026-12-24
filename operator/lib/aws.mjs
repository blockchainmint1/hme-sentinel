// AWS CLI helpers. Every mutation is one call: no automatic write retry.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

import { deployment } from './deployment.mjs';

export const knownAccount = account => Object.values(deployment().environments).some(value => value.account === account);
export const cleanEnv = { PATH: process.env.PATH, HOME: process.env.HOME, AWS_PAGER: '', AWS_CLI_AUTO_PROMPT: 'off' };
// CloudShell supplies its short-lived session through one of these mechanisms.
// Values are passed to the AWS CLI, never logged or saved by this package.
for (const name of ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_CONTAINER_CREDENTIALS_RELATIVE_URI', 'AWS_CONTAINER_CREDENTIALS_FULL_URI', 'AWS_CONTAINER_AUTHORIZATION_TOKEN', 'MOCK_AWS_DIR', 'MOCK_ACCOUNT', 'MOCK_ENVIRONMENT', 'MOCK_ADMIN_ARN', 'MOCK_FAIL_ON']) {
  if (process.env[name]) cleanEnv[name] = process.env[name];
}

export function aws(args, region) {
  const command = ['aws', ...args, '--region', region, '--output', 'json'];
  const result = execFileSync(command[0], command.slice(1), { encoding: 'utf8', env: cleanEnv, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 16 * 1024 * 1024 });
  if (!result.trim()) return null;
  try { return JSON.parse(result); } catch { throw new Error(`${args[0]} ${args[1]} returned invalid JSON`); }
}
export function awsWrite(args, region) {
  const result = aws(args, region);
  if (result !== null) throw new Error(`${args[0]} ${args[1]} unexpectedly returned a body`);
}
export function awsOptional(args, region, absent) {
  try { return aws(args, region); }
  catch (error) {
    const text = String(error);
    if (absent.some(name => text.includes(name))) return null;
    throw error;
  }
}

export function identityFor(environment) {
  const expected = deployment().environments[environment];
  if (!expected) throw new Error('Use staging or production');
  const identity = aws(['sts', 'get-caller-identity'], expected.region);
  const { ssoRoleName, sessionName } = deployment().administrator;
  const expectedArn = `arn:aws:sts::${expected.account}:assumed-role/${ssoRoleName}/${sessionName}`;
  if (identity?.Account !== expected.account || identity?.Arn !== expectedArn) throw new Error(`STOP: expected the named administrator session in ${expected.account}`);
  return { ...expected, environment, adminRoleArn: `arn:aws:iam::${expected.account}:role/aws-reserved/sso.amazonaws.com/${ssoRoleName}` };
}

export function safeDirectory(value) {
  if (!value || !path.resolve(value).startsWith('/tmp/') || path.resolve(value) === '/tmp') throw new Error('Use a new working directory under /tmp');
  fs.mkdirSync(value, { recursive: true, mode: 0o700 });
  const resolved = fs.realpathSync(value);
  if (!resolved.startsWith('/tmp/') || resolved === '/tmp' || fs.statSync(resolved).mode & 0o022) throw new Error('Unsafe working directory');
  return resolved;
}
export function readJson(file) { return JSON.parse(fs.readFileSync(file, 'utf8')); }
export function writeNew(file, text) { fs.writeFileSync(file, text, { encoding: 'utf8', mode: 0o600, flag: 'wx' }); }
export function saveJson(file, value) {
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(temp, file);
}
export function loadState(workdir) { return readJson(path.join(workdir, 'state.json')); }
export function saveState(workdir, state) { saveJson(path.join(workdir, 'state.json'), state); }
export function publicScan(directory) {
  const forbidden = /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}/;
  const walk = dir => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) throw new Error(`Symlink refused: ${file}`);
      if (entry.isDirectory()) walk(file);
      else if (fs.statSync(file).size < 8 * 1024 * 1024 && forbidden.test(fs.readFileSync(file, 'utf8'))) throw new Error(`Secret-shaped content in ${file}`);
    }
  };
  walk(directory);
}
