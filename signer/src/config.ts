// Per-deployment configuration (amendment A1). Nothing about an application,
// its caller, keys, policy, caps or decoders is a constant in the engine.
// A reviewed policy file and a deployment file are validated together; any
// unknown or missing field stops the runtime before it handles a request.
import { fromHex, parseUnits } from './bytes.ts';
import { assertPublicKey } from './ecdsa.ts';
import { FAMILIES } from './decoders/index.ts';

/** Operations this code base can evaluate. Config may enable only these. */
export const IMPLEMENTED_OPERATIONS: readonly string[] = ['usdc-payout', 'txc-gas-topup'];
export const BACKENDS: readonly string[] = ['kms-native'];

export interface CapRule { perItem: bigint; hourCount: number; hourAmount: bigint; dayCount: number; dayAmount: bigint }
export type OperationStatus = 'enabled' | 'not-enabled' | 'never';
export interface OperationRow { status: OperationStatus; caps: CapRule | null }
export interface KeyConfig { ref: string; kmsKeyArn: string; backend: string; publicKey: Uint8Array }
export interface EvmNetwork { chainId: bigint; usdcContract: string; keyRef: string; maxFeePerGasWei: bigint; maxGasLimit: bigint }

export interface Config {
  applicationId: string;
  environment: 'staging' | 'production';
  mode: 'shadow' | 'live';
  awsAccountId: string;
  region: string;
  /** The one host this runtime ever calls for work, and the identity it signs its requests with. */
  bridge: { host: string; identityKeyId: string; identityKeyArn: string };
  claimMaxLifetimeSeconds: number;
  keys: Record<string, KeyConfig>;
  decoders: string[];
  operations: Record<string, OperationRow>;
  payout: { approvalAboveUnits: bigint; approvalMaxLifetimeSeconds: number; fundingConfirmations: { tiers: { uptoTsdUnits: bigint; confirmations: number }[]; above: number }; omniPropertyId: number; networks: Record<string, EvmNetwork> };
  txc: { addressVersion: number; gasKeyRef: string; maxFeeSats: bigint; inputMinConfirmations: number };
  ledgerTable: string;
  pauseParameters: { global: string; application: string };
  rpcSecretName: string;
}

class ConfigError extends Error {}
const fail = (what: string): never => { throw new ConfigError(`Invalid signer configuration: ${what}`); };

function object(value: unknown, what: string, keys: string[]): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) fail(`${what} must be an object`);
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) if (!keys.includes(key)) fail(`${what}.${key} is not a known field`);
  for (const key of keys) if (!(key in record)) fail(`${what}.${key} is missing`);
  return record;
}
function text(value: unknown, what: string, pattern: RegExp): string {
  if (typeof value !== 'string' || !pattern.test(value)) fail(`${what} has the wrong form`);
  return value as string;
}
function whole(value: unknown, what: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) fail(`${what} is out of range`);
  return value as number;
}
function units(value: unknown, what: string): bigint {
  try { return parseUnits(value, what); } catch { return fail(`${what} must be a whole-number string`); }
}
function list(value: unknown, what: string): unknown[] {
  if (!Array.isArray(value) || value.length === 0) fail(`${what} must be a non-empty list`);
  return value as unknown[];
}
function map(value: unknown, what: string): [string, unknown][] {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) fail(`${what} must be an object`);
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) fail(`${what} is empty`);
  return entries;
}

const NAME = /^[a-z][a-z0-9-]{1,39}$/;
const ADDRESS = /^0x[0-9a-f]{40}$/;

function caps(value: unknown, what: string): CapRule {
  const c = object(value, what, ['perItem', 'hourCount', 'hourAmount', 'dayCount', 'dayAmount']);
  const rule = {
    perItem: units(c['perItem'], `${what}.perItem`),
    hourCount: whole(c['hourCount'], `${what}.hourCount`, 1, 100_000),
    hourAmount: units(c['hourAmount'], `${what}.hourAmount`),
    dayCount: whole(c['dayCount'], `${what}.dayCount`, 1, 1_000_000),
    dayAmount: units(c['dayAmount'], `${what}.dayAmount`),
  };
  if (rule.perItem < 1n || rule.perItem > rule.hourAmount || rule.hourAmount > rule.dayAmount) fail(`${what} amounts are not ordered item <= hour <= day`);
  return rule;
}

export function loadConfig(policyInput: unknown, deploymentInput: unknown): Config {
  const policy = object(policyInput, 'policy', ['applicationId', 'bridgeHosts', 'claimMaxLifetimeSeconds', 'decoders', 'operations', 'payout', 'txc']);
  const deployment = object(deploymentInput, 'deployment', ['applicationId', 'environment', 'mode', 'awsAccountId', 'region', 'identity', 'keys', 'evmKeyRefs', 'txcGasKeyRef', 'ledgerTable', 'pauseParameters', 'rpcSecretName']);

  const applicationId = text(policy['applicationId'], 'policy.applicationId', NAME);
  if (deployment['applicationId'] !== applicationId) fail('policy and deployment name different applications');
  const environment = text(deployment['environment'], 'deployment.environment', /^(staging|production)$/) as Config['environment'];
  const mode = text(deployment['mode'], 'deployment.mode', /^(shadow|live)$/) as Config['mode'];
  const awsAccountId = text(deployment['awsAccountId'], 'deployment.awsAccountId', /^[0-9]{12}$/);
  const region = text(deployment['region'], 'deployment.region', /^[a-z]{2}-[a-z]+-[0-9]$/);

  // The bridge host is fixed by the reviewed policy for each environment; a deployment cannot name another.
  const hosts = object(policy['bridgeHosts'], 'policy.bridgeHosts', ['production', 'staging']);
  const hostForm = /^(?=.{4,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
  const productionHost = text(hosts['production'], 'bridgeHosts.production', hostForm), stagingHost = text(hosts['staging'], 'bridgeHosts.staging', hostForm);
  if (productionHost === stagingHost) fail('staging and production must use different bridge hosts');
  const identity = object(deployment['identity'], 'deployment.identity', ['keyId', 'kmsKeyArn']);
  // Key ids follow the alias: <application>-prod-signer-identity or <application>-staging-signer-identity, with an optional rotation number.
  const idStem = `${applicationId}-${environment === 'production' ? 'prod' : 'staging'}-signer-identity`;
  const identityKeyId = text(identity['keyId'], 'identity.keyId', NAME);
  if (identityKeyId !== idStem && !new RegExp(`^${idStem}-[1-9][0-9]?$`).test(identityKeyId)) fail('identity.keyId does not belong to this application and environment');
  const identityKeyArn = text(identity['kmsKeyArn'], 'identity.kmsKeyArn', /^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[0-9a-f-]{36}$/);
  if (!identityKeyArn.startsWith(`arn:aws:kms:${region}:${awsAccountId}:key/`)) fail('the identity key is not a key of this account and Region');
  const bridge = { host: environment === 'production' ? productionHost : stagingHost, identityKeyId, identityKeyArn };

  const keys: Record<string, KeyConfig> = {};
  for (const [ref, entry] of map(deployment['keys'], 'deployment.keys')) {
    text(ref, 'key reference', NAME);
    const k = object(entry, `deployment.keys.${ref}`, ['kmsKeyArn', 'backend', 'compressedPublicKey']);
    const kmsKeyArn = text(k['kmsKeyArn'], `${ref}.kmsKeyArn`, /^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[0-9a-f-]{36}$/);
    // A runtime signs only with keys of its own account and Region.
    if (!kmsKeyArn.startsWith(`arn:aws:kms:${region}:${awsAccountId}:key/`)) fail(`${ref} is not a key of this account and Region`);
    const backend = text(k['backend'], `${ref}.backend`, NAME);
    if (!BACKENDS.includes(backend)) fail(`${ref}.backend is not implemented`);
    const publicKey = fromHex(text(k['compressedPublicKey'], `${ref}.compressedPublicKey`, /^0[23][0-9a-f]{64}$/));
    assertPublicKey(publicKey);
    keys[ref] = { ref, kmsKeyArn, backend, publicKey };
  }
  if (new Set(Object.values(keys).map(k => k.kmsKeyArn)).size !== Object.keys(keys).length) fail('one key listed under two references');
  if (Object.values(keys).some(k => k.kmsKeyArn === identityKeyArn)) fail('the identity key is also an operating key');

  const decoders = list(policy['decoders'], 'policy.decoders').map(d => text(d, 'decoder', NAME));
  for (const family of decoders) if (!(FAMILIES as readonly string[]).includes(family)) fail(`decoder ${family} does not exist`);

  const operations: Record<string, OperationRow> = {};
  for (const [name, entry] of map(policy['operations'], 'policy.operations')) {
    text(name, 'operation name', NAME);
    const row = object(entry, `policy.operations.${name}`, ['status', 'caps']);
    const status = text(row['status'], `${name}.status`, /^(enabled|not-enabled|never)$/) as OperationStatus;
    if (status === 'enabled' && !IMPLEMENTED_OPERATIONS.includes(name)) fail(`${name} cannot be enabled: not implemented`);
    if ((status === 'enabled') !== (row['caps'] !== null)) fail(`${name}: caps are required when enabled and forbidden otherwise`);
    operations[name] = { status, caps: status === 'enabled' ? caps(row['caps'], `${name}.caps`) : null };
  }

  const p = object(policy['payout'], 'policy.payout', ['approvalAboveUnits', 'approvalMaxLifetimeSeconds', 'fundingConfirmations', 'omniPropertyId', 'networks']);
  const evmKeyRefs = object(deployment['evmKeyRefs'], 'deployment.evmKeyRefs', map(p['networks'], 'policy.payout.networks').map(([n]) => n));
  const networks: Record<string, EvmNetwork> = {};
  for (const [name, entry] of map(p['networks'], 'policy.payout.networks')) {
    const n = object(entry, `networks.${name}`, ['chainId', 'usdcContract', 'maxFeePerGasWei', 'maxGasLimit']);
    const keyRef = text(evmKeyRefs[name], `evmKeyRefs.${name}`, NAME);
    if (!keys[keyRef]) fail(`evmKeyRefs.${name} names an unknown key`);
    networks[name] = {
      chainId: BigInt(whole(n['chainId'], `${name}.chainId`, 1, 2 ** 31)),
      usdcContract: text(n['usdcContract'], `${name}.usdcContract`, ADDRESS),
      keyRef,
      maxFeePerGasWei: units(n['maxFeePerGasWei'], `${name}.maxFeePerGasWei`),
      maxGasLimit: BigInt(whole(n['maxGasLimit'], `${name}.maxGasLimit`, 21_000, 1_000_000)),
    };
  }
  if (new Set(Object.values(networks).map(n => n.chainId)).size !== Object.keys(networks).length) fail('two networks share a chain id');
  if (new Set(Object.values(networks).map(n => n.keyRef)).size !== Object.keys(networks).length) fail('two networks share a key');

  const fc = object(p['fundingConfirmations'], 'payout.fundingConfirmations', ['tiers', 'above']);
  const tiers = list(fc['tiers'], 'fundingConfirmations.tiers').map((entry, i) => {
    const tier = object(entry, `fundingConfirmations.tiers[${i}]`, ['uptoTsdUnits', 'confirmations']);
    return { uptoTsdUnits: units(tier['uptoTsdUnits'], 'tier.uptoTsdUnits'), confirmations: whole(tier['confirmations'], 'tier.confirmations', 1, 1000) };
  });
  const fundingConfirmations = { tiers, above: whole(fc['above'], 'fundingConfirmations.above', 1, 1000) };
  tiers.forEach((tier, i) => {
    const next = tiers[i + 1];
    if (next ? tier.uptoTsdUnits >= next.uptoTsdUnits || tier.confirmations > next.confirmations : tier.confirmations > fundingConfirmations.above) fail('funding confirmation tiers must rise');
  });

  const t = object(policy['txc'], 'policy.txc', ['addressVersion', 'maxFeeSats', 'inputMinConfirmations']);
  const gasKeyRef = text(deployment['txcGasKeyRef'], 'deployment.txcGasKeyRef', NAME);
  if (!keys[gasKeyRef]) fail('txcGasKeyRef names an unknown key');
  if (Object.values(networks).some(n => n.keyRef === gasKeyRef)) fail('the gas key is also a payout key');

  const pause = object(deployment['pauseParameters'], 'deployment.pauseParameters', ['global', 'application']);
  const parameter = /^\/[A-Za-z0-9_.\/-]{3,200}$/;
  const pauseParameters = { global: text(pause['global'], 'pause.global', parameter), application: text(pause['application'], 'pause.application', parameter) };
  if (pauseParameters.global === pauseParameters.application) fail('the two pause switches must be different settings');

  const ledgerTable = text(deployment['ledgerTable'], 'deployment.ledgerTable', /^[A-Za-z0-9_.-]{3,255}$/);

  return {
    applicationId, environment, mode, awsAccountId, region, bridge,
    claimMaxLifetimeSeconds: whole(policy['claimMaxLifetimeSeconds'], 'policy.claimMaxLifetimeSeconds', 30, 900),
    keys, decoders, operations,
    payout: {
      approvalAboveUnits: units(p['approvalAboveUnits'], 'payout.approvalAboveUnits'),
      approvalMaxLifetimeSeconds: whole(p['approvalMaxLifetimeSeconds'], 'payout.approvalMaxLifetimeSeconds', 60, 3600),
      fundingConfirmations,
      omniPropertyId: whole(p['omniPropertyId'], 'payout.omniPropertyId', 1, 2 ** 31),
      networks,
    },
    txc: {
      addressVersion: whole(t['addressVersion'], 'txc.addressVersion', 0, 255),
      gasKeyRef,
      maxFeeSats: units(t['maxFeeSats'], 'txc.maxFeeSats'),
      inputMinConfirmations: whole(t['inputMinConfirmations'], 'txc.inputMinConfirmations', 1, 1000),
    },
    ledgerTable,
    pauseParameters,
    rpcSecretName: text(deployment['rpcSecretName'], 'deployment.rpcSecretName', /^[A-Za-z0-9/_+=.@-]{3,200}$/),
  };
}
