// Public-key read-back and deployment-file construction. Never reads private material.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, createPublicKey } from 'node:crypto';
import { aws, readJson, writeNew } from './aws.mjs';
import { PAUSE_APPLICATION, PAUSE_GLOBAL, SECRET_NAME, TABLE_NAME } from './policies.mjs';

export const ROLES = Object.freeze(['txc-gas', 'ethereum-payout', 'base-payout']);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export function publicPoint(spki, curve) {
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== curve) throw new Error(`Expected ${curve} public key`);
  const jwk = key.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url'), y = Buffer.from(jwk.y, 'base64url');
  if (x.length !== 32 || y.length !== 32) throw new Error('Wrong public point length');
  return { x, y };
}
export function compressedFromSpki(spki) {
  const { x, y } = publicPoint(spki, 'secp256k1');
  return Buffer.concat([Buffer.from([2 + (y[y.length - 1] & 1)]), x]).toString('hex');
}
export function p256SpkiReadback(spki) {
  publicPoint(spki, 'prime256v1');
  const pem = createPublicKey({ key: spki, format: 'der', type: 'spki' }).export({ format: 'pem', type: 'spki' });
  return { publicKeySpkiDerBase64: spki.toString('base64'), publicKeySpkiSha256: sha256(spki), publicKeySpkiPem: pem };
}

export function importOperatingKeys(workdir, source, identity) {
  if (!source) throw new Error('Block 0 needs the completed G1 working directory as its fourth argument');
  const result = {};
  for (const role of ROLES) {
    const created = readJson(path.join(source, `create-${role}.json`));
    const published = readJson(path.join(source, `public-${role}.json`));
    if (created.kind !== 'TSD_REAL_KEY_CREATION' || created.env !== identity.environment || created.role !== role || created.alias !== `alias/${identity.stem}-${role}` || created.account !== identity.account || created.region !== identity.region) throw new Error(`Wrong G1 creation manifest for ${role}`);
    if (published.kind !== 'TSD_REAL_KEY_PUBLIC_ONLY' || published.role !== role || !/^[0-9a-f]{66}$/.test(published.compressedPublicKey)) throw new Error(`Wrong G1 public manifest for ${role}`);
    const described = aws(['kms', 'describe-key', '--key-id', created.keyArn], identity.region);
    const key = described?.KeyMetadata;
    if (!key || key.KeyId !== created.keyId || key.ARN !== created.keyArn || key.AWSAccountId !== identity.account || key.KeySpec !== 'ECC_SECG_P256K1' || key.KeyUsage !== 'SIGN_VERIFY' || key.KeyState !== 'Enabled' || key.MultiRegion !== false) throw new Error(`G1 key ${role} failed its fresh read-back`);
    const remote = aws(['kms', 'get-public-key', '--key-id', created.keyArn], identity.region);
    const spki = Buffer.from(remote?.PublicKey ?? '', 'base64');
    if (remote.KeyId !== created.keyArn || remote.KeySpec !== 'ECC_SECG_P256K1' || remote.KeyUsage !== 'SIGN_VERIFY' || JSON.stringify(remote.SigningAlgorithms) !== JSON.stringify(['ECDSA_SHA_256']) || compressedFromSpki(spki) !== published.compressedPublicKey) throw new Error(`G1 public key ${role} does not match its manifest`);
    result[role] = { keyId: created.keyId, keyArn: created.keyArn, alias: created.alias, compressedPublicKey: published.compressedPublicKey, publicKeySpkiSha256: sha256(spki) };
  }
  return result;
}

export function saveIdentityPublic(workdir, keyId, response) {
  if (response.KeyId !== keyId || response.KeySpec !== 'ECC_NIST_P256' || response.KeyUsage !== 'SIGN_VERIFY' || JSON.stringify(response.SigningAlgorithms) !== JSON.stringify(['ECDSA_SHA_256'])) throw new Error('Identity key public read-back has the wrong type');
  const der = Buffer.from(response.PublicKey ?? '', 'base64');
  const record = { kind: 'TSD_SIGNER_IDENTITY_PUBLIC_ONLY', version: 1, keyId, ...p256SpkiReadback(der) };
  const derFile = path.join(workdir, 'identity-public.der'), jsonFile = path.join(workdir, 'identity-public.json');
  if (fs.existsSync(derFile) && !fs.readFileSync(derFile).equals(der)) throw new Error('Saved identity SPKI differs from KMS');
  if (fs.existsSync(jsonFile) && JSON.stringify(readJson(jsonFile)) !== JSON.stringify(record)) throw new Error('Saved identity public record differs from KMS');
  if (!fs.existsSync(derFile)) writeNew(derFile, der);
  if (!fs.existsSync(jsonFile)) writeNew(jsonFile, JSON.stringify(record, null, 2) + '\n');
  return record;
}

export function deploymentFor(state, mode) {
  if (!state.identity || !state.operating || !state.tableArn || !state.secretArn) throw new Error('Base resources are incomplete');
  const keys = Object.fromEntries(ROLES.map(role => [role, { kmsKeyArn: state.operating[role].keyArn, backend: 'kms-native', compressedPublicKey: state.operating[role].compressedPublicKey }]));
  return {
    applicationId: 'tsd', environment: state.environment, mode, awsAccountId: state.account, region: state.region,
    identity: { keyId: state.identity.keyId, kmsKeyArn: state.identity.keyArn }, keys,
    evmKeyRefs: { ethereum: 'ethereum-payout', base: 'base-payout' }, txcGasKeyRef: 'txc-gas',
    ledgerTable: TABLE_NAME, pauseParameters: { global: PAUSE_GLOBAL, application: PAUSE_APPLICATION }, rpcSecretName: SECRET_NAME,
  };
}

export function functionDirectory() {
  const directory = process.env.SIGNER_FUNCTION_DIR || path.join(import.meta.dirname, '..', 'function');
  for (const name of ['index.mjs', 'policy.json']) if (!fs.existsSync(path.join(directory, name))) throw new Error(`Missing reviewed function file ${name}`);
  return directory;
}
