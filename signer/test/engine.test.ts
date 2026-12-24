// The twelve refusal tests, the two positive cases, and the properties around
// them. Each refusal must leave a ledger row carrying its reason.
import test from 'node:test';
import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import { ethers } from 'ethers';
import { handleSignRequest } from '../src/engine.ts';
import type { SignResponse } from '../src/engine.ts';
import { MAX_REDELIVERIES } from '../src/engine.ts';
import { world, payoutTx, payoutFacts, fund, gasTx, gasFacts, gasUtxo, txcAddress, RECIPIENT, FUNDING_TXID, INBOX, GAS_DESTINATION } from './harness.ts';
import type { World } from './harness.ts';

const TRANSPORT = { peerCertSha256: 'ab'.repeat(32), receivedAt: '2026-12-20T12:00:00.000Z' };
type ItemOptions = Parameters<World['item']>[4];

function payout(w: World, o: { tx?: Parameters<typeof payoutTx>[0]; facts?: Record<string, unknown>; item?: ItemOptions; orderId?: string } = {}): Promise<SignResponse> {
  return handleSignRequest(w.deps, w.item('usdc-payout', o.orderId ?? 'order-1', payoutTx(o.tx), payoutFacts(o.facts), o.item), TRANSPORT);
}
function gas(w: World, o: { tx?: Parameters<typeof gasTx>[1]; facts?: Record<string, unknown>; orderId?: string } = {}): Promise<SignResponse> {
  return handleSignRequest(w.deps, w.item('txc-gas-topup', o.orderId ?? 'inbox-1', gasTx(w, o.tx), gasFacts(o.facts)), TRANSPORT);
}
function refusedWith(w: World, response: SignResponse, reason: string): void {
  assert.deepEqual({ decision: response.decision, reason: response.reason, signedTx: response.signedTx }, { decision: 'refused', reason, signedTx: null });
  const row = w.ledger.rows.at(-1)!;
  assert.deepEqual({ decision: row.decision, reason: row.reason }, { decision: 'refused', reason }, 'the refusal left a ledger row with its reason');
  assert.equal(w.kms.calls.length, 0, 'no signature was requested');
}

test('positive: a funded payout is signed, and Ethereum recovers the pinned payout address', async () => {
  const w = world(); fund(w);
  const response = await payout(w);
  assert.equal(response.decision, 'signed');
  const parsed = ethers.Transaction.from('0x' + response.signedTx!);
  assert.equal(parsed.from!.toLowerCase(), w.payoutFrom);
  assert.equal(parsed.hash, response.txId);
  assert.equal(parsed.unsignedSerialized, '0x' + payoutTx());
  const row = w.ledger.rows[0]!;
  assert.deepEqual({ decision: row.decision, backend: row.backend, keyRef: row.keyRef, amount: row.amount, funding: row.fundingIds }, { decision: 'signed', backend: 'kms-native', keyRef: 'ethereum-payout', amount: '1000000000', funding: [`${FUNDING_TXID}:${INBOX}`] });
  assert.deepEqual({ source: row.approval!.source, channel: row.approval!.channel, consumedBy: row.approval!.consumedBy, destination: row.approval!.intent['destination'] }, { source: 'claim', channel: 'none-required', consumedBy: row.requestId, destination: RECIPIENT });
  assert.deepEqual(w.ledger.outcomes.map(o => [o.status, o.txId]), [['signed', response.txId]]);
  assert.deepEqual(w.kms.calls, [w.keys.ethereum.arn], 'exactly one signature, with the payout key');
});

test('positive: a gas top-up is signed with the gas key and the input script verifies', async () => {
  const w = world(); gasUtxo(w);
  const response = await gas(w);
  assert.equal(response.decision, 'signed');
  const parsed = bitcoin.Transaction.fromBuffer(Buffer.from(response.signedTx!, 'hex'));
  assert.equal(parsed.getId(), response.txId);
  assert.equal(bitcoin.address.toBase58Check(parsed.outs[0]!.script.slice(3, 23), 0x42), GAS_DESTINATION);
  assert.deepEqual(w.kms.calls, [w.keys.gas.arn]);
  assert.equal(w.ledger.rows[0]!.decoded!['feeSats'], '100000');
});

test('1 wrong destination', async () => {
  const w = world(); fund(w);
  refusedWith(w, await payout(w, { tx: { to: '0x' + '11'.repeat(20) } }), 'wrong-destination');
  gasUtxo(w);
  refusedWith(w, await gas(w, { tx: { destination: txcAddress(new Uint8Array(20).fill(6)) } }), 'wrong-destination');
});

test('2 wrong amount', async () => {
  const w = world(); fund(w); gasUtxo(w);
  refusedWith(w, await payout(w, { tx: { amount: 1_000_000_001n } }), 'wrong-amount');
  refusedWith(w, await gas(w, { tx: { amount: 500_001n } }), 'wrong-amount');
});

test('3 unfunded order', async () => {
  const w = world();
  refusedWith(w, await payout(w), 'funding-missing');
  refusedWith(w, await payout(w, { facts: { funding: [] } }), 'funding-missing');
  fund(w, 100_000_000_000n, 2);
  refusedWith(w, await payout(w), 'funding-not-confirmed');
  fund(w, 99_999_999_999n, 6);
  refusedWith(w, await payout(w), 'funding-amount-mismatch');
  w.evidence.omni.set(`${FUNDING_TXID}:${INBOX}`, { valid: false, confirmations: 6, propertyId: 39, amountUnits: 100_000_000_000n });
  refusedWith(w, await payout(w), 'funding-invalid');
  refusedWith(w, await payout(w, { tx: { amount: 2_000_000_000n }, facts: { amountUnits: '2000000000' } }), 'underfunded');
});

test('4 missing approval above the threshold', async () => {
  const w = world(); fund(w, 600_000_000_000n, 8);
  const big = { tx: { amount: 6_000_000_000n }, facts: { amountUnits: '6000000000', funding: [{ txid: FUNDING_TXID, inbox: INBOX, tsdUnits: '600000000000' }] } };
  refusedWith(w, await payout(w, big), 'missing-approval');
  const approval = { id: 'appr-9', approver: 'owner', channel: 'telegram-bridge', decidedAt: '2026-12-20T11:50:00Z', expiresAt: '2026-12-20T11:59:00Z' };
  refusedWith(w, await payout(w, { ...big, facts: { ...big.facts, approval } }), 'approval-expired');
  const ok = await payout(w, { ...big, facts: { ...big.facts, approval: { ...approval, expiresAt: '2026-12-20T12:20:00Z' } } });
  assert.equal(ok.decision, 'signed');
  assert.deepEqual({ channel: w.ledger.rows.at(-1)!.approval!.channel, reference: w.ledger.rows.at(-1)!.approval!.reference }, { channel: 'telegram-bridge', reference: 'appr-9' });
});

test('5 over the daily cap, and the hourly and per-item caps', async () => {
  const w = world();
  const one = async (n: number, units: bigint) => {
    const txid = n.toString(16).padStart(64, '0');
    fund(w, units * 100n, 8, txid);
    const approval = { id: `a-${n}`, approver: 'owner', channel: 'telegram-bridge', decidedAt: w.clock.now.toISOString(), expiresAt: new Date(w.clock.now.getTime() + 600_000).toISOString() };
    return payout(w, { orderId: `cap-${n}`, tx: { amount: units, nonce: n }, facts: { amountUnits: units.toString(), nonce: String(n), approval, funding: [{ txid, inbox: INBOX, tsdUnits: (units * 100n).toString() }] } });
  };
  assert.equal((await one(1, 8_000_000_000n)).decision, 'signed');
  assert.equal((await one(2, 2_400_000_000n)).reason, 'over-hourly-cap');
  w.clock.now = new Date('2026-12-20T14:00:00Z');
  assert.equal((await one(3, 8_000_000_000n)).decision, 'signed');
  w.clock.now = new Date('2026-12-20T16:00:00Z');
  assert.equal((await one(4, 8_000_000_000n)).decision, 'signed');
  w.clock.now = new Date('2026-12-20T18:00:00Z');
  const over = await one(5, 1_000_000_000n);
  assert.deepEqual([over.decision, over.reason], ['refused', 'over-daily-cap']);
  assert.equal(w.ledger.rows.at(-1)!.reason, 'over-daily-cap');
  w.clock.now = new Date('2026-12-21T00:00:01Z');
  assert.equal((await one(6, 1_000_000_000n)).decision, 'signed', 'a new UTC day starts a new allowance');
  assert.equal((await one(7, 10_000_000_001n)).reason, 'over-item-cap');
});

test('6 unknown operation type, and listed operations that are not enabled or never signed', async () => {
  const w = world();
  const ask = (operation: string) => handleSignRequest(w.deps, w.item(operation, 'x-1', payoutTx(), payoutFacts()));
  refusedWith(w, await ask('drain-everything'), 'unknown-operation');
  assert.deepEqual(w.alerts, ['unclassified-operation']);
  refusedWith(w, await ask('tsd-grant'), 'operation-not-enabled');
  refusedWith(w, await ask('issuer-change'), 'operation-never-signed');
});

test('7 replayed request: a work id that was refused once is never worked on again', async () => {
  const w = world();
  const item = w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts());
  refusedWith(w, await handleSignRequest(w.deps, item), 'funding-missing');
  fund(w);
  refusedWith(w, await handleSignRequest(w.deps, item), 'replayed-request');
});

test('8 paused signer: either switch, or a switch that cannot be read', async () => {
  for (const [state, reason] of [['paused-global', 'paused'], ['paused-application', 'paused'], ['unreadable', 'pause-switch-unreadable']] as const) {
    const w = world(); fund(w);
    w.pause.value = state;
    refusedWith(w, await payout(w), reason);
  }
});

test('9 already-signed order, and funding already spent on another order', async () => {
  const w = world(); fund(w);
  assert.equal((await payout(w)).decision, 'signed');
  // The same order and attempt again with other bytes is not a re-delivery and gets no second signature.
  const second = await payout(w, { tx: { maxFeePerGas: 31_000_000_000n } });
  assert.deepEqual([second.decision, second.reason, second.signedTx], ['refused', 'redelivery-bytes-changed', null]);
  const reuse = await payout(w, { orderId: 'order-2', tx: { nonce: 8 }, facts: { nonce: '8' } });
  assert.deepEqual([reuse.decision, reuse.reason], ['refused', 'funding-already-used']);
  assert.equal(w.kms.calls.length, 1, 'one signature in total');
});

test('10 retry: attempt two needs a person once the first attempt was signed, and none when it was refused', async () => {
  const w = world(); fund(w);
  assert.equal((await payout(w)).decision, 'signed');
  const retryTx = { nonce: 8 }, retryFacts = { nonce: '8' };
  const retry = await payout(w, { tx: retryTx, facts: retryFacts, item: { attempt: 2 } });
  assert.deepEqual([retry.decision, retry.reason], ['refused', 'retry-without-human-confirmation']);
  const confirmation = { id: 'confirm-1', confirmedBy: 'owner', confirmedAt: '2026-12-20T11:55:00Z', forAttempt: 2 };
  for (const bad of [{ ...confirmation, forAttempt: 3 }, { ...confirmation, confirmedAt: '2026-12-20T10:59:00Z' }, { ...confirmation, confirmedAt: '2026-12-20T12:05:00Z' }]) {
    assert.equal((await payout(w, { tx: retryTx, facts: retryFacts, item: { attempt: 2, retryConfirmation: bad } })).reason, 'retry-without-human-confirmation');
  }
  const ok = await payout(w, { tx: retryTx, facts: retryFacts, item: { attempt: 2, retryConfirmation: confirmation } });
  assert.equal(ok.decision, 'signed', 'a recorded confirmation allows exactly that attempt, on the funding the order already holds');
  assert.equal((await payout(w, { item: { attempt: 1, workId: 'late-1' } })).reason, 'redelivered', 'the first attempt can still only repeat its stored bytes');
  assert.equal(w.kms.calls.length, 2);

  // An attempt that was refused left no signature anywhere, so the next attempt is automatic.
  const fresh = world();
  refusedWith(fresh, await payout(fresh), 'funding-missing');
  fund(fresh);
  assert.equal((await payout(fresh, { item: { attempt: 2 } })).decision, 'signed');
  assert.equal((await payout(fresh, { item: { attempt: 1 } })).reason, 'retry-out-of-sequence');
});

test('11 cross-application: a claim written for another application, and an item of the other environment', async () => {
  const w = world(); fund(w);
  refusedWith(w, await payout(w, { item: { app: 'seeds' } }), 'wrong-application');
  refusedWith(w, await payout(w, { item: { environment: 'production' } }), 'wrong-environment');
  assert.deepEqual(w.alerts, ['unpinned-caller', 'wrong-environment-item']);
  // The bridge's item handed to a deployment configured for the other application.
  const seeds = world({ applicationId: 'seeds' }); fund(seeds);
  refusedWith(seeds, await handleSignRequest(seeds.deps, w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts())), 'wrong-application');
  refusedWith(w, await payout(w, { item: { claimAttempt: 2 } }), 'claim-does-not-match-request');
});

test('12 a key outside the one policy selects', async () => {
  const w = world(); fund(w);
  refusedWith(w, await payout(w, { item: { extra: { keyRef: 'seeds-gas-wallet' } } }), 'key-not-in-deployment');
  refusedWith(w, await payout(w, { item: { extra: { keyRef: 'txc-gas' } } }), 'key-not-in-deployment');
});

test('field-by-field: chain, token, nonce, fee ceilings and unpayable destinations', async () => {
  const w = world(); fund(w);
  refusedWith(w, await payout(w, { tx: { chainId: 8453 } }), 'wrong-chain');
  refusedWith(w, await payout(w, { tx: { token: '0x' + '22'.repeat(20) } }), 'wrong-token');
  refusedWith(w, await payout(w, { tx: { nonce: 8 } }), 'wrong-nonce');
  refusedWith(w, await payout(w, { tx: { maxFeePerGas: 500_000_000_001n } }), 'fee-above-ceiling');
  refusedWith(w, await payout(w, { tx: { gasLimit: 120_001n } }), 'gas-limit-above-ceiling');
  refusedWith(w, await payout(w, { tx: { to: w.payoutFrom }, facts: { payoutAddress: w.payoutFrom } }), 'destination-not-payable');
  w.evidence.nonce = 8n;
  refusedWith(w, await payout(w), 'stale-nonce');
  // A transaction of the other family handed to this operation cannot be decoded, so it is refused.
  const otherFamily = await handleSignRequest(w.deps, w.item('usdc-payout', 'order-1', gasTx(w), payoutFacts()));
  assert.equal(otherFamily.decision, 'refused');
  assert.match(otherFamily.reason, /^(rlp|evm)-/);
  refusedWith(w, await payout(w, { facts: { surprise: true } }), 'claim-shape');
  refusedWith(w, await payout(w, { item: { expiresAt: new Date('2026-12-20T11:59:59Z'), issuedAt: new Date('2026-12-20T11:58:00Z') } }), 'expired');
  refusedWith(w, await payout(w, { item: { issuedAt: new Date('2026-12-20T11:00:00Z'), expiresAt: new Date('2026-12-20T13:00:00Z') } }), 'claim-lifetime-too-long');
});

test('gas top-up: inputs must be the gas wallet, outputs only destination and change, fee under the ceiling', async () => {
  const w = world();
  refusedWith(w, await gas(w), 'input-not-found');
  w.evidence.prevouts.set(`${'cd'.repeat(32)}:0`, { scriptHex: '76a914' + '07'.repeat(20) + '88ac', valueSats: 10_000_000n, confirmations: 3 });
  refusedWith(w, await gas(w), 'input-not-gas-wallet');
  gasUtxo(w, 10_000_000n, 0);
  refusedWith(w, await gas(w), 'input-not-confirmed');
  gasUtxo(w);
  refusedWith(w, await gas(w, { tx: { change: 9_299_999n } }), 'fee-above-ceiling');
  refusedWith(w, await gas(w, { tx: { change: 9_500_000n } }), 'fee-not-positive');
  refusedWith(w, await gas(w, { tx: { extraScript: Uint8Array.from(Buffer.from('76a914' + '08'.repeat(20) + '88ac', 'hex')) } }), 'unexpected-output');
  refusedWith(w, await gas(w, { facts: { inputs: [{ txid: 'ee'.repeat(32), vout: 0 }] } }), 'wrong-input-set');
  refusedWith(w, await gas(w, { tx: { destination: w.gasAddress }, facts: { destination: w.gasAddress } }), 'destination-not-payable');
  refusedWith(w, await gas(w, { tx: { locktime: 5 } }), 'txc-locktime');
  refusedWith(w, await gas(w, { tx: { amount: 2_000_001n, change: 7_900_000n }, facts: { amountSats: '2000001' } }), 'over-item-cap');
});

test('shadow mode records what it would do and has nothing to sign with', async () => {
  const w = world({ mode: 'shadow' }); fund(w);
  assert.equal(w.deps.backend, null);
  const would = await payout(w);
  assert.deepEqual([would.decision, would.signedTx, would.txId], ['would-sign', null, null]);
  const refusal = await payout(w, { orderId: 'order-2', tx: { amount: 5n } });
  assert.deepEqual([refusal.decision, refusal.reason], ['would-refuse', 'wrong-amount']);
  assert.deepEqual(w.ledger.rows.map(r => r.decision), ['would-sign', 'would-refuse']);
  assert.equal(w.kms.calls.length, 0);
  assert.equal(w.ledger.outcomes.length, 0);
});

test('a signature that does not match the pinned key is never returned', async () => {
  const w = world(); fund(w);
  w.kms.wrongKey = true;
  const response = await payout(w);
  assert.deepEqual([response.decision, response.reason, response.signedTx], ['refused', 'signing-failed', null]);
  assert.deepEqual(w.ledger.outcomes.map(o => [o.status, o.detail]), [['signing-failed', 'signature-does-not-match-pinned-key']]);
  assert.deepEqual(w.alerts, ['signing-failed-after-intent']);
  assert.equal(w.ledger.signatures.size, 0, 'nothing was stored or returned');
});

test('if the ledger cannot be written nothing is signed', async () => {
  const w = world(); fund(w);
  w.ledger.failWrites = true;
  await assert.rejects(payout(w), /ledger unavailable/);
  await assert.rejects(payout(w, { tx: { amount: 5n } }), /ledger unavailable/);
  assert.equal(w.kms.calls.length, 0);
});

test('malformed requests are refused with a row', async () => {
  const w = world();
  const good = w.item('usdc-payout', 'o', '00', payoutFacts());
  for (const bad of [null, 'text', { workId: 'a' }, { ...good, unsignedTx: 'ZZ' }, { ...good, extra: 1 }]) {
    const response = await handleSignRequest(w.deps, bad);
    assert.equal(response.decision, 'refused');
    assert.match(response.reason, /^bad-(request|hex)$/);
  }
  assert.equal(w.ledger.rows.length, 5);
});

test('approval lifetime: thirty minutes from the decision, queue time included', async () => {
  const w = world(); fund(w, 600_000_000_000n, 8);
  const big = { tx: { amount: 6_000_000_000n }, facts: { amountUnits: '6000000000', funding: [{ txid: FUNDING_TXID, inbox: INBOX, tsdUnits: '600000000000' }] } };
  const approval = { id: 'appr-9', approver: 'owner', channel: 'telegram-bridge', decidedAt: '2026-12-20T11:50:00Z', expiresAt: '2026-12-20T12:20:01Z' };
  refusedWith(w, await payout(w, { ...big, facts: { ...big.facts, approval } }), 'approval-lifetime-too-long');
});

test('the claim and the connection it arrived over are recorded with the decision', async () => {
  const w = world(); fund(w);
  await payout(w);
  const row = w.ledger.rows[0]!;
  assert.equal(row.claim!.peerCertSha256, 'ab'.repeat(32));
  assert.equal((row.claim!.payload as { facts: { payoutAddress: string } }).facts.payoutAddress, RECIPIENT);
  assert.match(row.unsignedSha256!, /^[0-9a-f]{64}$/);
});

test('expired item: refused with the reason the bridge acts on', async () => {
  const w = world(); fund(w);
  const item = w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts());
  w.clock.now = new Date(Date.parse(item['expiresAt'] as string));
  refusedWith(w, await handleSignRequest(w.deps, item), 'expired');
});

test('re-delivery returns the stored bytes without a KMS call; a fourth is refused', async () => {
  const w = world(); fund(w);
  const item = () => w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts());
  const first = await handleSignRequest(w.deps, item());
  assert.equal(first.decision, 'signed');
  for (let n = 1; n <= MAX_REDELIVERIES; n++) {
    const again = await handleSignRequest(w.deps, item());
    assert.deepEqual([again.decision, again.reason, again.signedTx, again.txId], ['signed', 'redelivered', first.signedTx, first.txId]);
  }
  assert.equal(w.kms.calls.length, 1, 'KMS was called once, for the original signature');
  assert.deepEqual(w.ledger.redeliveries.map(r => r.n), [1, 2, 3]);
  const fourth = await handleSignRequest(w.deps, item());
  assert.deepEqual([fourth.decision, fourth.reason, fourth.signedTx], ['refused', 'redelivery-limit', null]);
  assert.deepEqual(w.alerts, ['redelivery-limit']);
  assert.equal(w.ledger.rows.filter(r => r.decision === 'signed').length, 1, 'no second usage row: re-deliveries do not count against the caps');
  // A paused signer hands nothing out, stored or not.
  const p = world(); fund(p);
  await payout(p);
  p.pause.value = 'paused-global';
  assert.equal((await payout(p)).reason, 'paused');
});

test('re-delivery with changed bytes is refused', async () => {
  const w = world(); fund(w);
  assert.equal((await payout(w)).decision, 'signed');
  const changed = await payout(w, { tx: { gasLimit: 90_001n } });
  assert.deepEqual([changed.decision, changed.reason, changed.signedTx], ['refused', 'redelivery-bytes-changed', null]);
  assert.deepEqual(w.alerts, ['redelivery-with-changed-bytes']);
  assert.equal(w.kms.calls.length, 1);
});

test('crash between signing and storing: one re-sign over the same bytes, a second is refused', async () => {
  const w = world(); fund(w);
  w.ledger.failSignatureWrite = true;
  const lost = await payout(w);
  assert.deepEqual([lost.decision, lost.reason, lost.signedTx], ['refused', 'signing-failed', null]);
  const again = await payout(w);
  assert.deepEqual([again.decision, again.reason], ['refused', 'signing-failed'], 'the re-sign also failed to store');
  assert.equal(w.kms.calls.length, 2);
  const third = await payout(w);
  assert.deepEqual([third.decision, third.reason, third.signedTx], ['refused', 'second-resign', null]);
  assert.equal(w.kms.calls.length, 2, 'no third signature was requested');
  assert.ok(w.alerts.includes('second-resign-refused'));

  const ok = world(); fund(ok);
  ok.ledger.failSignatureWrite = true;
  await payout(ok);
  ok.ledger.failSignatureWrite = false;
  const resigned = await payout(ok);
  assert.deepEqual([resigned.decision, resigned.reason], ['signed', 'resigned']);
  assert.equal(ethers.Transaction.from('0x' + resigned.signedTx!).from!.toLowerCase(), ok.payoutFrom);
  assert.equal(ok.ledger.rows.filter(r => r.decision === 'signed').length, 1, 'the re-sign is not counted against the caps');
  assert.equal((await payout(ok)).reason, 'redelivered', 'from then on the stored bytes are repeated');
  assert.equal(ok.kms.calls.length, 2);
});

test('shadow mode: a repeated item is answered from the record', async () => {
  const w = world({ mode: 'shadow' }); fund(w);
  assert.equal((await payout(w)).decision, 'would-sign');
  const again = await payout(w);
  assert.deepEqual([again.decision, again.reason], ['would-sign', 'redelivered']);
  assert.equal(w.kms.calls.length, 0);
});
