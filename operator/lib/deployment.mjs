// This deployment's accounts, administrator session and alert address. Kept out of the
// code: the package builder copies a deployment's own file in as deployment.json, and the
// tests point SIGNER_DEPLOYMENT_FILE at example.deployment.json.
import fs from 'node:fs';
import path from 'node:path';

export function loadDeployment(file = process.env.SIGNER_DEPLOYMENT_FILE || path.join(import.meta.dirname, '..', 'deployment.json')) {
  if (!fs.existsSync(file)) throw new Error('STOP: no deployment.json beside the operator and SIGNER_DEPLOYMENT_FILE is not set');
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const fail = message => { throw new Error(`STOP: deployment file: ${message}`); };
  const environments = {};
  for (const name of ['staging', 'production']) {
    const value = raw?.environments?.[name];
    if (!value || !/^\d{12}$/.test(value.account ?? '')) fail(`${name} needs a 12-digit account`);
    if (!/^[a-z]{2}-[a-z]+-\d$/.test(value.region ?? '')) fail(`${name} needs a region`);
    if (!/^[a-z][a-z0-9-]{1,30}$/.test(value.stem ?? '')) fail(`${name} needs a name stem`);
    environments[name] = Object.freeze({ account: value.account, region: value.region, stem: value.stem });
  }
  if (environments.staging.account === environments.production.account) fail('staging and production must be different accounts');
  const administrator = raw.administrator;
  if (!/^[\w+=,.@-]{1,64}$/.test(administrator?.ssoRoleName ?? '') || !/^[\w+=,.@-]{1,64}$/.test(administrator?.sessionName ?? '')) fail('administrator needs ssoRoleName and sessionName');
  if (!/^[^\s@]+@[^\s@]+$/.test(raw.alertEmail ?? '')) fail('alertEmail is required');
  return Object.freeze({ environments: Object.freeze(environments), administrator: Object.freeze({ ssoRoleName: administrator.ssoRoleName, sessionName: administrator.sessionName }), alertEmail: raw.alertEmail });
}
let loaded;
// Read on first use, so that importing a helper does not need the file.
export const deployment = () => loaded ??= loadDeployment();
