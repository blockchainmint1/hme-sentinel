import test from 'node:test';
import assert from 'node:assert/strict';
import { world, policy, ACCOUNT, REGION, IDENTITY_ARN, testKey, hex } from './harness.ts';
import { loadConfig } from '../src/config.ts';

function deployment(): Record<string, any> {
  const k = [testKey(1), testKey(2), testKey(3)];
  const key = (i: number) => ({ kmsKeyArn: k[i]!.arn, backend: 'kms-native', compressedPublicKey: hex(k[i]!.publicKey) });
  return {
    applicationId: 'tsd', environment: 'production', mode: 'shadow', awsAccountId: ACCOUNT, region: REGION,
    identity: { keyId: 'tsd-prod-signer-identity', kmsKeyArn: IDENTITY_ARN },
    keys: { 'txc-gas': key(0), 'ethereum-payout': key(1), 'base-payout': key(2) },
    evmKeyRefs: { ethereum: 'ethereum-payout', base: 'base-payout' }, txcGasKeyRef: 'txc-gas',
    ledgerTable: 'signer-ledger', pauseParameters: { global: '/signer/pause/global', application: '/signer/pause/tsd' }, rpcSecretName: 'signer/tsd/rpc',
  };
}

test('the example policy loads and carries its caps', () => {
  const config = loadConfig(policy(), deployment());
  assert.deepEqual(config.operations['usdc-payout']!.caps, { perItem: 10_000_000_000n, hourCount: 15, hourAmount: 10_000_000_000n, dayCount: 50, dayAmount: 24_000_000_000n });
  assert.deepEqual(Object.entries(config.operations).filter(([, row]) => row.status === 'enabled').map(([name]) => name), ['usdc-payout', 'txc-gas-topup']);
  assert.deepEqual(Object.entries(config.operations).filter(([, row]) => row.status === 'never').map(([name]) => name), ['refill', 'issuer-change', 'policy-change']);
  assert.equal(config.payout.approvalAboveUnits, 2_000_000_000n);
  assert.equal(world().config.applicationId, 'tsd');
  // The host is the policy's for the deployment's environment; staging and production never share one.
  assert.deepEqual(config.bridge, { host: 'bridge.example.com', identityKeyId: 'tsd-prod-signer-identity', identityKeyArn: IDENTITY_ARN });
  assert.equal(world().config.bridge.host, 'staging.bridge.example.com');
  assert.equal(loadConfig(policy(), { ...deployment(), identity: { keyId: 'tsd-prod-signer-identity-2', kmsKeyArn: IDENTITY_ARN } }).bridge.identityKeyId, 'tsd-prod-signer-identity-2');
});

test('configuration that would widen the runtime is rejected before it starts', () => {
  const broken = (edit: (p: Record<string, any>, d: Record<string, any>) => void, message: RegExp) => {
    const p = policy(), d = deployment();
    edit(p, d);
    assert.throws(() => loadConfig(p, d), message);
  };
  broken(p => { p['operations']['tsd-grant'] = p['operations']['usdc-payout']; }, /not implemented/);
  broken(p => { p['operations']['usdc-payout']['caps'] = null; }, /caps are required/);
  broken((_, d) => { d['keys']['txc-gas']['kmsKeyArn'] = d['keys']['txc-gas']['kmsKeyArn'].replace(ACCOUNT, '999988887777'); }, /not a key of this account/);
  broken((_, d) => { d['keys']['txc-gas']['backend'] = 'wrapped-key'; }, /not implemented/);
  broken((_, d) => { d['applicationId'] = 'seeds'; }, /different applications/);
  broken((_, d) => { d['evmKeyRefs']['base'] = 'ethereum-payout'; }, /share a key/);
  broken((_, d) => { d['txcGasKeyRef'] = 'base-payout'; }, /also a payout key/);
  broken((_, d) => { d['pauseParameters']['application'] = d['pauseParameters']['global']; }, /different settings/);
  broken((_, d) => { d['identity']['keyId'] = 'tsd-staging-signer-identity'; }, /does not belong to this application and environment/);
  broken((_, d) => { d['identity']['keyId'] = 'seeds-prod-signer-identity'; }, /does not belong/);
  broken((_, d) => { d['identity']['kmsKeyArn'] = d['keys']['txc-gas']['kmsKeyArn']; }, /also an operating key/);
  broken((_, d) => { d['identity']['kmsKeyArn'] = IDENTITY_ARN.replace(ACCOUNT, '999988887777'); }, /identity key is not a key of this account/);
  broken((_, d) => { d['bridgeHost'] = 'evil.example'; }, /not a known field/);
  broken(p => { p['bridgeHosts']['staging'] = p['bridgeHosts']['production']; }, /different bridge hosts/);
  broken(p => { p['bridgeHosts']['production'] = 'https://bridge.example.com/'; }, /wrong form/);
  broken((_, d) => { d['claimKeys'] = []; }, /not a known field/);
  broken((_, d) => { d['functionUrl'] = 'https://example.invalid'; }, /not a known field/);
  broken(p => { p['decoders'].push('solana-transfer'); }, /does not exist/);
  broken((_, d) => { d['keys']['txc-gas']['compressedPublicKey'] = '02' + 'ff'.repeat(32); }, /public-key-not-on-curve/);
});
