// Reproducible review/owner bundle. Local preparation only; no AWS or network.
//   Release:  node package.mjs /tmp/<fresh-directory> <policy.json> <deployment.json> <approved.json>
//   Example:  node package.mjs /tmp/<fresh-directory> --example
// A release names all three files. approved.json holds the SHA-256 of the policy and the
// deployment file as approved outside this repository; a mismatch stops the build.
// An example build is marked, and the owner entry points refuse to run from it.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { loadDeployment } from './lib/deployment.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..'), runtime = path.join(root, 'signer');
const destination = process.argv[2];
const example = process.argv[3] === '--example';
if (!example && process.argv.length !== 6) throw new Error('Release: <dest> <policy.json> <deployment.json> <approved.json>. Example: <dest> --example');
if (example && process.argv.length !== 4) throw new Error('--example takes no files');
const policyFile = example ? path.join(runtime, 'config/example.policy.json') : path.resolve(process.argv[3]);
const deploymentFile = example ? path.join(here, 'example.deployment.json') : path.resolve(process.argv[4]);
const sha = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const examples = [path.join(runtime, 'config/example.policy.json'), path.join(here, 'example.deployment.json')].map(sha);
let release = null;
if (!example) {
  const approved = JSON.parse(fs.readFileSync(path.resolve(process.argv[5]), 'utf8'));
  release = { policySha256: sha(policyFile), deploymentSha256: sha(deploymentFile) };
  if (examples.includes(release.policySha256) || examples.includes(release.deploymentSha256)) throw new Error('STOP: an example file was named for a release build');
  if (approved?.policySha256 !== release.policySha256) throw new Error('STOP: the policy file is not the approved one');
  if (approved?.deploymentSha256 !== release.deploymentSha256) throw new Error('STOP: the deployment file is not the approved one');
}
loadDeployment(deploymentFile);
if (!destination || !path.resolve(destination).startsWith('/tmp/') || fs.existsSync(destination)) throw new Error('Use a fresh /tmp package directory');
const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
for (const folder of [here, runtime]) if (git(folder, 'status', '--porcelain', '--', '.') !== '') throw new Error(`Unsaved changes in ${folder}; commit first`);
fs.mkdirSync(destination, { mode: 0o700 });
const runtimeBundle = `${destination}.runtime`;
execFileSync(process.execPath, [path.join(runtime, 'package.ts'), runtimeBundle, policyFile], { cwd: runtime, stdio: 'inherit' });

function copyTree(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const name of fs.readdirSync(from).sort()) {
    const source = path.join(from, name), target = path.join(to, name), stat = fs.lstatSync(source);
    if (stat.isSymbolicLink()) throw new Error(`Symlink refused: ${source}`);
    if (stat.isDirectory()) copyTree(source, target); else fs.copyFileSync(source, target);
  }
}
copyTree(path.join(runtimeBundle, 'function'), path.join(destination, 'function'));
copyTree(path.join(runtimeBundle, 'source'), path.join(destination, 'source/signer'));
for (const name of ['THIRD_PARTY_LICENSES.md', 'dependency-manifest.json', 'typecheck-output.txt', 'test-output.txt']) fs.copyFileSync(path.join(runtimeBundle, name), path.join(destination, `runtime-${name}`));
fs.copyFileSync(path.join(runtimeBundle, 'COMMIT.txt'), path.join(destination, 'RUNTIME-COMMIT.txt'));

const operatorFiles = ['operator.mjs', 'staging.sh', 'production.sh', 'mock-aws.mjs', 'operator.test.mjs', 'contract-capture.mjs', 'aws-contracts.py', 'package.mjs', 'example.deployment.json', 'README.md', 'COST.md', 'COMMAND-REFERENCE.md'];
copyTree(path.join(here, 'lib'), path.join(destination, 'lib'));
for (const name of operatorFiles) fs.copyFileSync(path.join(here, name), path.join(destination, name));
copyTree(path.join(here, 'lib'), path.join(destination, 'source/operator/lib'));
for (const name of operatorFiles) fs.copyFileSync(path.join(here, name), path.join(destination, 'source/operator', name));
fs.copyFileSync(deploymentFile, path.join(destination, 'deployment.json'));
if (example) fs.writeFileSync(path.join(destination, 'EXAMPLE-BUILD.txt'), 'Built from the example policy and deployment files. Not a release. staging.sh and production.sh refuse to run from this folder.\n');
else fs.writeFileSync(path.join(destination, 'RELEASE.json'), JSON.stringify(release, null, 2) + '\n');
fs.writeFileSync(path.join(destination, 'COMMIT.txt'), `${git(root, 'rev-parse', 'HEAD')}\n`);

function run(label, command, args) {
  let output, rc = 0;
  try { output = execFileSync(command, args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000 }); }
  catch (error) { rc = error.status ?? 1; output = `${error.stdout ?? ''}${error.stderr ?? ''}`; }
  fs.writeFileSync(path.join(destination, `${label}.txt`), `$ ${command} ${args.join(' ')}\n${output}\nrc=${rc}\n`);
  if (rc !== 0) throw new Error(`${label} failed; see ${label}.txt`);
}
run('operator-test-output', process.execPath, ['--test', '--test-concurrency=1', 'operator/operator.test.mjs']);
run('aws-contracts-output', 'python3', ['operator/aws-contracts.py']);

function listing(dir, prefix = '') {
  return fs.readdirSync(dir).sort().flatMap(name => {
    const relative = prefix + name, file = path.join(dir, name);
    if (fs.lstatSync(file).isSymbolicLink()) throw new Error('Symlink in delivery');
    return fs.statSync(file).isDirectory() ? listing(file, `${relative}/`) : [relative];
  });
}
// Secret-shaped content stops the delivery. Public SPKI and test dummy values are not secrets.
const forbidden = /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|AKIA[0-9A-Z]{16}/;
for (const name of listing(destination)) {
  const file = path.join(destination, name);
  if (name.endsWith('.zip') || name.endsWith('.der') || fs.statSync(file).size >= 8 * 1024 * 1024) continue;
  const text = fs.readFileSync(file, 'utf8');
  if (forbidden.test(text)) throw new Error(`Secret-shaped content in ${name}`);
}
const entries = listing(destination);
fs.writeFileSync(path.join(destination, 'SHA256SUMS'), entries.map(name => `${createHash('sha256').update(fs.readFileSync(path.join(destination, name))).digest('hex')}  ${name}`).join('\n') + '\n');
console.log(example ? 'EXAMPLE BUILD, not for release.' : `Release build. policy ${release.policySha256} deployment ${release.deploymentSha256}`);
console.log(`Operator package created: ${entries.length} files plus SHA256SUMS. No AWS execution, network, signing or key material.`);
