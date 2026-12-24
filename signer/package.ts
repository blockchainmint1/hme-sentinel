// Builds the review bundle. Local only: no AWS call, no network, no key.
//   node package.ts /tmp/<fresh-directory> <policy.json>
// The policy file is always named: there is no default, so an example cannot be bundled by omission.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { build } from 'esbuild';

const here = import.meta.dirname;
const destination = process.argv[2];
if (!process.argv[3]) throw new Error('Name the policy file to bundle');
const policyFile = path.resolve(process.argv[3]);
if (!destination || !path.resolve(destination).startsWith('/tmp/') || fs.existsSync(destination)) throw new Error('Use a fresh /tmp directory');
// The bundle must be exactly a saved commit of this folder.
const git = (...args: string[]) => execFileSync('git', args, { cwd: here, encoding: 'utf8' }).trim();
if (git('status', '--porcelain', '--', '.') !== '') throw new Error('Unsaved changes in the signer folder; commit first');
fs.mkdirSync(destination, { recursive: true, mode: 0o700 });
fs.writeFileSync(path.join(destination, 'COMMIT.txt'), `${git('rev-parse', 'HEAD')}\n`);

function copyTree(from: string, to: string): void {
  fs.mkdirSync(to, { recursive: true });
  for (const name of fs.readdirSync(from).sort()) {
    const source = path.join(from, name), target = path.join(to, name);
    const stat = fs.lstatSync(source);
    if (stat.isSymbolicLink()) throw new Error(`Symlink in source: ${source}`);
    if (stat.isDirectory()) copyTree(source, target); else fs.copyFileSync(source, target);
  }
}
const source = path.join(destination, 'source');
for (const dir of ['src', 'test', 'config']) copyTree(path.join(here, dir), path.join(source, dir));
for (const file of ['package.json', 'bun.lock', 'tsconfig.json', 'package.ts', 'README.md', 'PROTOCOL.md']) fs.copyFileSync(path.join(here, file), path.join(source, file));
for (const file of ['README.md', 'PROTOCOL.md']) fs.copyFileSync(path.join(here, file), path.join(destination, file));

// The function exactly as it would be uploaded, minus deployment.json, which the
// operator package adds per account. Everything is bundled so the hash covers it.
const result = await build({
  absWorkingDir: here, entryPoints: ['src/handler.ts'], bundle: true, platform: 'node', format: 'esm', target: 'node22',
  outfile: path.join(destination, 'function/index.mjs'), legalComments: 'none', metafile: true, minify: false, sourcemap: false,
  banner: { js: "import { createRequire as __createRequire } from 'node:module'; const require = __createRequire(import.meta.url);" },
});
fs.copyFileSync(policyFile, path.join(destination, 'function/policy.json'));

const packages = new Map<string, { name: string; version: string; license: string; dir: string }>();
for (const input of Object.keys(result.metafile.inputs)) {
  if (!input.includes('node_modules/')) continue;
  let dir = path.dirname(path.resolve(here, input));
  while (dir !== path.dirname(dir)) {
    const file = path.join(dir, 'package.json');
    if (fs.existsSync(file)) {
      const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (typeof pkg.name === 'string' && typeof pkg.version === 'string') {
        packages.set(`${pkg.name}@${pkg.version}`, { name: pkg.name, version: pkg.version, license: typeof pkg.license === 'string' ? pkg.license : 'SEE_LICENSE', dir });
        break;
      }
    }
    dir = path.dirname(dir);
  }
}
const sorted = [...packages.values()].sort((a, b) => `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`));
let licenses = '# Bundled third-party licenses\n';
for (const pkg of sorted) {
  const name = fs.readdirSync(pkg.dir).find(entry => /^licen[cs]e(\.md|\.txt)?$/i.test(entry));
  if (!name && pkg.license === 'SEE_LICENSE') throw new Error(`No license declared for ${pkg.name}`);
  // Disclosed, not hidden: some published packages declare a license without shipping its text.
  licenses += `\n## ${pkg.name} ${pkg.version}\n\n${name ? fs.readFileSync(path.join(pkg.dir, name), 'utf8') : `No license file in the published package. Its package.json declares: ${pkg.license}.`}\n`;
}
fs.writeFileSync(path.join(destination, 'THIRD_PARTY_LICENSES.md'), licenses);
fs.writeFileSync(path.join(destination, 'dependency-manifest.json'), JSON.stringify({ nodeRuntime: 'nodejs22.x', bundled: sorted.map(({ name, version, license }) => ({ name, version, license })) }, null, 2) + '\n');

const run = (label: string, command: string, args: string[]): void => {
  let output: string, rc = 0;
  try { output = execFileSync(command, args, { cwd: here, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
  catch (error) { const e = error as { status?: number; stdout?: string; stderr?: string }; rc = e.status ?? 1; output = `${e.stdout ?? ''}${e.stderr ?? ''}`; }
  fs.writeFileSync(path.join(destination, `${label}.txt`), `$ ${command} ${args.join(' ')}\n${output}\nrc=${rc}\n`);
  if (rc !== 0) throw new Error(`${label} failed; see ${label}.txt`);
};
run('typecheck-output', path.join(here, 'node_modules/.bin/tsgo'), ['-p', 'tsconfig.json', '--noEmit']);
run('test-output', process.execPath, ['--test', '--test-concurrency=2', ...fs.readdirSync(path.join(here, 'test')).filter(f => f.endsWith('.test.ts')).sort().map(f => `test/${f}`)]);

function listing(dir: string, prefix = ''): string[] {
  return fs.readdirSync(dir).sort().flatMap(name => fs.statSync(path.join(dir, name)).isDirectory() ? listing(path.join(dir, name), `${prefix}${name}/`) : [`${prefix}${name}`]);
}
const entries = listing(destination);
fs.writeFileSync(path.join(destination, 'SHA256SUMS'), entries.map(name => `${createHash('sha256').update(fs.readFileSync(path.join(destination, name))).digest('hex')}  ${name}`).join('\n') + '\n');
console.log(`Review bundle: ${entries.length} files plus SHA256SUMS. No AWS call, signature or key material.`);
