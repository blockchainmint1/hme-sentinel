// Test doubles. Every key here is generated at run time and thrown away.
import fs from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import * as bitcoin from 'bitcoinjs-lib';
import { ethers } from 'ethers';
import { hex, bigToBytes } from '../src/bytes.ts';
import { CURVE_N, encodeDerSignature, ethAddress, hash160 } from '../src/ecdsa.ts';
import { loadConfig } from '../src/config.ts';
import type { Config } from '../src/config.ts';
import { ClaimsFactsSource } from '../src/facts.ts';
import { KmsNativeSigner } from '../src/backends.ts';
import { MemoryLedger } from '../src/ledger-memory.ts';
import type { Deps } from '../src/engine.ts';
import type { ChainEvidence, PauseSource } from '../src/ports.ts';
import { p2pkhScript } from '../src/decoders/txc-p2pkh.ts';

export const ACCOUNT = '111122223333', REGION = 'us-east-1';
export const policy = (): Record<string, any> => JSON.parse(fs.readFileSync(new URL('../config/example.policy.json', import.meta.url), 'utf8'));

export interface TestKey { secret: Uint8Array; publicKey: Uint8Array; arn: string }
export function testKey(n: number): TestKey {
  const secret = secp256k1.utils.randomSecretKey();
  return { secret, publicKey: secp256k1.getPublicKey(secret, true), arn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-00000000000${n}` };
}

/** Stands in for KMS: returns DER, optionally the high-S twin a real HSM may return. */
export class FakeKms {
  calls: string[] = [];
  highS = false;
  wrongKey = false;
  readonly keys: TestKey[];
  constructor(keys: TestKey[]) { this.keys = keys; }
  async signDigest(keyArn: string, digest: Uint8Array): Promise<Uint8Array> {
    this.calls.push(keyArn);
    const key = this.keys.find(k => k.arn === keyArn);
    if (!key) throw new Error('AccessDenied');
    const secret = this.wrongKey ? secp256k1.utils.randomSecretKey() : key.secret;
    const compact = secp256k1.sign(digest, secret, { prehash: false });
    const r = BigInt('0x' + hex(compact.slice(0, 32)));
    let s = BigInt('0x' + hex(compact.slice(32)));
    if (this.highS) s = CURVE_N - s;
    return encodeDerSignature({ r, s });
  }
}

export class FakeEvidence implements ChainEvidence {
  prevouts = new Map<string, { scriptHex: string; valueSats: bigint; confirmations: number }>();
  omni = new Map<string, { valid: boolean; confirmations: number; propertyId: number; amountUnits: bigint }>();
  nonce = 0n;
  async txcPrevout(txid: string, vout: number) { return this.prevouts.get(`${txid}:${vout}`) ?? null; }
  async omniTransfer(txid: string, receiver: string) { return this.omni.get(`${txid}:${receiver}`) ?? null; }
  async evmConfirmedNonce() { return this.nonce; }
}

export class FakePause implements PauseSource {
  value: 'run' | 'paused-global' | 'paused-application' | 'unreadable' = 'run';
  async state() { return this.value; }
}

export interface ClaimOverrides { app?: string; issuedAt?: Date; expiresAt?: Date; attempt?: number; retryConfirmation?: unknown; claimAttempt?: number }
let workCounter = 0;
export const nextWorkId = (): string => `00000000-0000-4000-8000-${(++workCounter).toString(16).padStart(12, '0')}`;
export const IDENTITY_ARN = `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-0000000000aa`;

export interface World {
  config: Config; deps: Deps; ledger: MemoryLedger; evidence: FakeEvidence; pause: FakePause; kms: FakeKms;
  alerts: string[]; clock: { now: Date };
  keys: { gas: TestKey; ethereum: TestKey; base: TestKey };
  claim(operation: string, reference: string, facts: unknown, overrides?: ClaimOverrides): Record<string, unknown>;
  /** One work item as the bridge would serve it, minus the lease token. */
  item(operation: string, reference: string, unsignedTx: string, facts: unknown, overrides?: ClaimOverrides & { workId?: string; environment?: string; extra?: Record<string, unknown> }): Record<string, unknown>;
  gasAddress: string; payoutFrom: string;
}

export function txcAddress(publicKeyOrHash: Uint8Array): string {
  const hash = publicKeyOrHash.length === 20 ? publicKeyOrHash : hash160(publicKeyOrHash);
  return bitcoin.address.toBase58Check(hash, 0x42);
}

export function world(options: { mode?: 'shadow' | 'live'; applicationId?: string } = {}): World {
  const keys = { gas: testKey(1), ethereum: testKey(2), base: testKey(3) };
  const applicationId = options.applicationId ?? 'tsd';
  const deployment = {
    applicationId, environment: 'staging', mode: options.mode ?? 'live', awsAccountId: ACCOUNT, region: REGION,
    identity: { keyId: `${applicationId}-staging-signer-identity`, kmsKeyArn: IDENTITY_ARN },
    keys: {
      'txc-gas': { kmsKeyArn: keys.gas.arn, backend: 'kms-native', compressedPublicKey: hex(keys.gas.publicKey) },
      'ethereum-payout': { kmsKeyArn: keys.ethereum.arn, backend: 'kms-native', compressedPublicKey: hex(keys.ethereum.publicKey) },
      'base-payout': { kmsKeyArn: keys.base.arn, backend: 'kms-native', compressedPublicKey: hex(keys.base.publicKey) },
    },
    evmKeyRefs: { ethereum: 'ethereum-payout', base: 'base-payout' },
    txcGasKeyRef: 'txc-gas',
    ledgerTable: 'signer-ledger-test',
    pauseParameters: { global: '/signer/pause/global', application: `/signer/pause/${applicationId}` },
    rpcSecretName: 'signer/rpc',
  };
  const config = loadConfig({ ...policy(), applicationId }, deployment);
  const ledger = new MemoryLedger(), evidence = new FakeEvidence(), pause = new FakePause();
  const kms = new FakeKms(Object.values(keys));
  const alerts: string[] = [];
  const clock = { now: new Date('2026-12-20T12:00:00.000Z') };
  const deps: Deps = {
    config, ledger, evidence, pause, facts: new ClaimsFactsSource(config),
    backend: config.mode === 'live' ? new KmsNativeSigner(config, kms) : null,
    alert: kind => { alerts.push(kind); }, now: () => new Date(clock.now),
  };
  const claim: World['claim'] = (operation, reference, facts, o = {}) => {
    const issuedAt = o.issuedAt ?? new Date(clock.now.getTime() - 5_000);
    return { v: 2, app: o.app ?? applicationId, operation, reference, attempt: o.claimAttempt ?? o.attempt ?? 1, issuedAt: issuedAt.toISOString(), expiresAt: (o.expiresAt ?? new Date(issuedAt.getTime() + 600_000)).toISOString(), facts, retryConfirmation: o.retryConfirmation ?? null };
  };
  return {
    config, deps, ledger, evidence, pause, kms, alerts, clock, keys,
    gasAddress: txcAddress(keys.gas.publicKey),
    payoutFrom: '0x' + hex(ethAddress(keys.ethereum.publicKey)),
    claim,
    item(operation, reference, unsignedTx, facts, o = {}) {
      const c = claim(operation, reference, facts, o);
      return { workId: o.workId ?? nextWorkId(), environment: o.environment ?? 'staging', operation, reference, attempt: o.attempt ?? 1, unsignedTx, createdAt: c['issuedAt'], expiresAt: c['expiresAt'], claim: c, ...o.extra };
    },
  };
}

export const USDC_ETH = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
export const RECIPIENT = '0x2325214ef0e389a70bd0ac3ac2735f12474df2bc';
export const INBOX = txcAddress(new Uint8Array(20).fill(9));
export const FUNDING_TXID = 'ab'.repeat(32);

export function payoutTx(o: { to?: string; amount?: bigint; token?: string; chainId?: number; nonce?: number; maxFeePerGas?: bigint; gasLimit?: bigint; data?: string; value?: bigint } = {}): string {
  const data = o.data ?? new ethers.Interface(['function transfer(address,uint256)']).encodeFunctionData('transfer', [o.to ?? RECIPIENT, o.amount ?? 1_000_000_000n]);
  const tx = ethers.Transaction.from({
    type: 2, chainId: o.chainId ?? 1, nonce: o.nonce ?? 7, to: o.token ?? USDC_ETH, value: o.value ?? 0n, data,
    maxFeePerGas: o.maxFeePerGas ?? 30_000_000_000n, maxPriorityFeePerGas: 2_000_000_000n, gasLimit: o.gasLimit ?? 90_000n,
  });
  return tx.unsignedSerialized.slice(2);
}

export function payoutFacts(o: Record<string, unknown> = {}): Record<string, unknown> {
  return { network: 'ethereum', payoutAddress: RECIPIENT, amountUnits: '1000000000', nonce: '7', funding: [{ txid: FUNDING_TXID, inbox: INBOX, tsdUnits: '100000000000' }], reservationId: 'res-1', ...o };
}

export function fund(w: World, tsdUnits = 100_000_000_000n, confirmations = 8, txid = FUNDING_TXID): void {
  w.evidence.omni.set(`${txid}:${INBOX}`, { valid: true, confirmations, propertyId: 39, amountUnits: tsdUnits });
}

export const GAS_INPUT_TXID = 'cd'.repeat(32);
export const GAS_DESTINATION = txcAddress(new Uint8Array(20).fill(5));

export function gasTx(w: World, o: { amount?: bigint; change?: bigint | null; destination?: string; extraScript?: Uint8Array; locktime?: number } = {}): string {
  const tx = new bitcoin.Transaction();
  tx.version = 2;
  tx.addInput(Buffer.from(GAS_INPUT_TXID, 'hex').reverse(), 0);
  tx.addOutput(p2pkhScript(bitcoin.address.fromBase58Check(o.destination ?? GAS_DESTINATION).hash), o.amount ?? 500_000n);
  if (o.change !== null) tx.addOutput(p2pkhScript(hash160(w.keys.gas.publicKey)), o.change ?? 9_400_000n);
  if (o.extraScript) tx.addOutput(o.extraScript, 1n);
  tx.locktime = o.locktime ?? 0;
  return Buffer.from(tx.toBuffer()).toString('hex');
}

export function gasFacts(o: Record<string, unknown> = {}): Record<string, unknown> {
  return { destination: GAS_DESTINATION, amountSats: '500000', inputs: [{ txid: GAS_INPUT_TXID, vout: 0 }], ...o };
}

export function gasUtxo(w: World, valueSats = 10_000_000n, confirmations = 3): void {
  w.evidence.prevouts.set(`${GAS_INPUT_TXID}:0`, { scriptHex: hex(p2pkhScript(hash160(w.keys.gas.publicKey))), valueSats, confirmations });
}

export { hex, bigToBytes };
