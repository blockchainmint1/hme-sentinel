// The AWS and RPC adapters against local doubles. These prove the adapters'
// logic and the exact calls they make; they are not live AWS evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import { DynamoLedger } from '../src/aws/dynamo-ledger.ts';
import { SsmPause } from '../src/aws/ssm-pause.ts';
import { AwsKms } from '../src/aws/kms.ts';
import { RpcEvidence, decimalToUnits, parseRpcSecret } from '../src/rpc-evidence.ts';
import { MemoryLedger } from '../src/ledger-memory.ts';
import type { Ledger, LedgerEntry } from '../src/ports.ts';
import { handleSignRequest } from '../src/engine.ts';
import { world, payoutTx, payoutFacts, fund, INBOX, FUNDING_TXID } from './harness.ts';

type Stored = Record<string, { S?: string }>;
class FakeDynamo {
  items = new Map<string, Stored>();
  commands: string[] = [];
  cancelWith: string | null = null;
  private owner = '';
  private key(table: string, k: Stored) { return `${table}|${k['pk']!.S}|${k['sk']!.S}`; }
  private check(table: string, k: Stored, condition: string | undefined): boolean {
    const exists = this.items.has(this.key(table, k));
    if (condition === 'attribute_not_exists(pk)') return !exists;
    if (condition === 'attribute_exists(pk)') return exists;
    if (condition === '#owner = :owner') return this.items.get(this.key(table, k))?.['owner']?.S === this.owner;
    throw new Error(`unexpected condition ${condition}`);
  }
  async send(command: { constructor: { name: string }; input: any }): Promise<any> {
    const name = command.constructor.name, input = command.input;
    this.commands.push(name);
    if (name === 'GetItemCommand') { assert.equal(input.ConsistentRead, true); return { Item: this.items.get(this.key(input.TableName, input.Key)) }; }
    if (name === 'PutItemCommand') {
      if (!this.check(input.TableName, input.Item, input.ConditionExpression)) throw Object.assign(new Error('conditional'), { name: 'ConditionalCheckFailedException' });
      this.items.set(this.key(input.TableName, input.Item), input.Item); return {};
    }
    if (name === 'TransactWriteItemsCommand') {
      if (this.cancelWith) throw Object.assign(new Error('cancelled'), { name: 'TransactionCanceledException', CancellationReasons: input.TransactItems.map(() => ({ Code: this.cancelWith })) });
      const reasons = input.TransactItems.map((t: any) => {
        const part = t.Put ?? t.ConditionCheck;
        this.owner = part.ExpressionAttributeValues?.[':owner']?.S ?? '';
        return { Code: this.check(part.TableName, t.Put ? part.Item : part.Key, part.ConditionExpression) ? 'None' : 'ConditionalCheckFailed' };
      });
      if (reasons.some((r: any) => r.Code !== 'None')) throw Object.assign(new Error('cancelled'), { name: 'TransactionCanceledException', CancellationReasons: reasons });
      for (const t of input.TransactItems) if (t.Put) this.items.set(this.key(t.Put.TableName, t.Put.Item), t.Put.Item);
      return {};
    }
    if (name === 'QueryCommand') {
      assert.equal(input.ConsistentRead, true);
      const pk = input.ExpressionAttributeValues[':pk'].S, since = input.ExpressionAttributeValues[':since']?.S, prefix = input.ExpressionAttributeValues[':prefix']?.S;
      assert.match(input.KeyConditionExpression, since !== undefined ? /^pk = :pk AND sk >= :since$/ : /^pk = :pk AND begins_with\(sk, :prefix\)$/);
      return { Items: [...this.items.entries()].filter(([k, v]) => k.startsWith(`${input.TableName}|${pk}|`) && (since !== undefined ? v['sk']!.S! >= since : v['sk']!.S!.startsWith(prefix))).map(([, v]) => v) };
    }
    throw new Error(`the ledger must never send ${name}`);
  }
}

const entry = (o: Partial<LedgerEntry> = {}): LedgerEntry => ({
  application: 'tsd', operation: 'usdc-payout', orderId: 'order-1', requestId: 'req-1', attempt: 1, at: new Date().toISOString(), decision: 'signed', reason: 'within-policy',
  backend: 'kms-native', keyRef: 'ethereum-payout', member: null, amount: '1000', decoded: null, digests: [], fundingIds: ['f1'], approval: null, unsignedSha256: 'aa'.repeat(32), claim: null, ...o,
});

for (const [label, make] of [
  ['memory', () => new MemoryLedger() as Ledger],
  ['dynamo', () => new DynamoLedger(world().config, new FakeDynamo() as never) as Ledger],
] as const) {
  test(`ledger contract (${label}): one request, one order attempt, one use of each funding id`, async () => {
    const ledger = make();
    assert.equal(await ledger.seenRequest('tsd', 'req-1'), false);
    assert.equal(await ledger.claimIntent(entry()), 'recorded');
    assert.equal(await ledger.seenRequest('tsd', 'req-1'), true);
    assert.equal(await ledger.claimIntent(entry()), 'replayed-request');
    assert.equal(await ledger.claimIntent(entry({ requestId: 'req-2' })), 'order-already-signed');
    assert.equal(await ledger.claimIntent(entry({ requestId: 'req-3', orderId: 'order-2' })), 'funding-already-used');
    assert.equal(await ledger.claimIntent(entry({ requestId: 'req-4', orderId: 'order-2', fundingIds: ['f2'] })), 'recorded');
    // A later attempt of the same order relies on the funding that order already holds.
    assert.equal(await ledger.claimIntent(entry({ requestId: 'req-6', attempt: 2 })), 'recorded');
    assert.equal(await ledger.claimIntent(entry({ requestId: 'req-7', attempt: 2 })), 'order-already-signed');
    assert.equal(await ledger.claimIntent(entry({ requestId: 'req-7b', attempt: 3, fundingIds: ['f1', 'f2'] })), 'funding-already-used', 'not funding held by another order');
    // The same order id under another application or operation is a different order.
    assert.equal(await ledger.claimIntent(entry({ requestId: 'req-8', application: 'seeds' })), 'recorded');
    const usage = await ledger.usage('tsd', 'usdc-payout', null, new Date(Date.now() - 60_000));
    assert.deepEqual(usage.map(u => u.amount), [1000n, 1000n, 1000n]);
    assert.deepEqual(await ledger.usage('tsd', 'usdc-payout', 'member-1', new Date(Date.now() - 60_000)), []);
    await ledger.recordRefusal(entry({ requestId: 'req-9', decision: 'refused', reason: 'wrong-amount' }));
    assert.equal(await ledger.seenRequest('tsd', 'req-9'), true);
    await ledger.recordOutcome(entry(), { status: 'signed', txId: '0xabc', detail: null, at: new Date().toISOString() });

    // The stored copy of the signature, its re-deliveries and the single re-sign are entries of their own.
    assert.equal(await ledger.findIntent('tsd', 'usdc-payout', 'order-9', 1), null);
    const before = await ledger.findIntent('tsd', 'usdc-payout', 'order-1', 1);
    assert.deepEqual([before!.entry.requestId, before!.entry.unsignedSha256, before!.signature, before!.redeliveries, before!.resigned], ['req-1', 'aa'.repeat(32), null, 0, false]);
    const at = new Date().toISOString();
    await ledger.recordSignature(entry(), { signedTx: 'beef', txId: '0xabc', at });
    await assert.rejects(ledger.recordSignature(entry(), { signedTx: 'f00d', txId: '0xdef', at }), 'a stored signature is never replaced');
    await ledger.recordRedelivery(entry(), 1, at);
    await assert.rejects(ledger.recordRedelivery(entry(), 1, at));
    await ledger.recordRedelivery(entry(), 2, at);
    assert.equal(await ledger.recordResign(entry(), at), true);
    assert.equal(await ledger.recordResign(entry(), at), false);
    const after = await ledger.findIntent('tsd', 'usdc-payout', 'order-1', 1);
    assert.deepEqual([after!.signature, after!.redeliveries, after!.resigned], [{ signedTx: 'beef', txId: '0xabc', at }, 2, true]);
    assert.equal((await ledger.findIntent('tsd', 'usdc-payout', 'order-1', 2))!.signature, null, 'attempt two has its own record');
    assert.deepEqual((await ledger.intentAttempts('tsd', 'usdc-payout', 'order-1')).map(a => [a.attempt, a.decision]).sort(), [[1, 'signed'], [2, 'signed']]);
    assert.deepEqual(await ledger.intentAttempts('seeds', 'usdc-payout', 'order-9'), []);
  });
}

test('dynamo ledger: writes are conditional puts only, and a non-conditional cancellation is an error', async () => {
  const fake = new FakeDynamo(), ledger = new DynamoLedger(world().config, fake as never);
  await ledger.claimIntent(entry());
  await ledger.recordRefusal(entry({ requestId: 'req-1', decision: 'refused', reason: 'replayed-request', at: new Date(Date.now() + 5).toISOString() }));
  await ledger.recordOutcome(entry(), { status: 'signed', txId: '0xabc', detail: null, at: new Date().toISOString() });
  await ledger.recordSignature(entry(), { signedTx: 'beef', txId: '0xabc', at: new Date().toISOString() });
  await ledger.recordRedelivery(entry(), 1, new Date().toISOString());
  await ledger.recordResign(entry(), new Date().toISOString());
  await ledger.findIntent('tsd', 'usdc-payout', 'order-1', 1);
  assert.deepEqual([...new Set(fake.commands)].sort(), ['GetItemCommand', 'PutItemCommand', 'QueryCommand', 'TransactWriteItemsCommand'], 'no update and no delete, ever');
  assert.ok([...fake.items.keys()].every(k => k.startsWith('signer-ledger-test|')), 'one table');
  fake.cancelWith = 'ThrottlingError';
  await assert.rejects(ledger.claimIntent(entry({ requestId: 'req-x', orderId: 'order-x', fundingIds: [] })), /cancelled/);
});

test('engine over the dynamo ledger: sign once, then repeat the stored bytes, never a second signature', async () => {
  const w = world(); fund(w);
  w.deps.ledger = new DynamoLedger(w.config, new FakeDynamo() as never);
  w.clock.now = new Date();
  const ask = (workId: string, tx = payoutTx()) => handleSignRequest(w.deps, w.item('usdc-payout', 'order-1', tx, payoutFacts(), { workId }));
  const first = await ask('a');
  assert.equal(first.decision, 'signed');
  const again = await ask('a');
  assert.deepEqual([again.reason, again.signedTx], ['redelivered', first.signedTx]);
  assert.equal((await ask('b', payoutTx({ gasLimit: 90_001n }))).reason, 'redelivery-bytes-changed');
  assert.equal((await ask('b')).reason, 'redelivered');
  assert.equal((await ask('c')).reason, 'redelivered');
  assert.equal((await ask('d')).reason, 'redelivery-limit');
  assert.equal(w.kms.calls.length, 1);
});

test('pause switch: only two readable "run" values allow signing', async () => {
  const config = world().config;
  const state = (answer: unknown) => new SsmPause(config, { send: async () => { if (answer instanceof Error) throw answer; return answer; } } as never).state();
  const both = (global: string, application: string) => ({ Parameters: [{ Name: '/signer/pause/global', Value: global }, { Name: '/signer/pause/tsd', Value: application }], InvalidParameters: [] });
  assert.equal(await state(both('run', 'run')), 'run');
  assert.equal(await state(both('paused', 'run')), 'paused-global');
  assert.equal(await state(both('run', 'RUN')), 'paused-application');
  assert.equal(await state({ Parameters: [{ Name: '/signer/pause/global', Value: 'run' }], InvalidParameters: ['/signer/pause/tsd'] }), 'unreadable');
  assert.equal(await state(new Error('AccessDenied')), 'unreadable');
});

test('KMS adapter asks for one digest signature on exactly the named key', async () => {
  const seen: any[] = [];
  const kms = new AwsKms('us-east-1', { send: async (c: any) => { seen.push(c.input); return { Signature: Uint8Array.of(1, 2), KeyId: c.input.KeyId, SigningAlgorithm: 'ECDSA_SHA_256' }; } } as never);
  const digest = new Uint8Array(32).fill(3);
  assert.deepEqual([...await kms.signDigest('arn:key', digest)], [1, 2]);
  assert.deepEqual(seen, [{ KeyId: 'arn:key', Message: digest, MessageType: 'DIGEST', SigningAlgorithm: 'ECDSA_SHA_256' }]);
  const other = new AwsKms('us-east-1', { send: async () => ({ Signature: Uint8Array.of(1), KeyId: 'arn:other', SigningAlgorithm: 'ECDSA_SHA_256' }) } as never);
  await assert.rejects(other.signDigest('arn:key', digest), /Unexpected KMS/);
});

test('chain evidence: node answers are read exactly, and anything unreadable throws', async () => {
  const config = world().config;
  const secret = parseRpcSecret(JSON.stringify({ txc: { url: 'https://txc.invalid', username: 'u', password: 'p' }, evm: { ethereum: { url: 'https://eth.invalid' }, base: { url: 'https://base.invalid' } } }), config);
  assert.throws(() => parseRpcSecret(JSON.stringify({ txc: { url: 'http://txc.invalid', username: 'u', password: 'p' }, evm: {} }), config), /https/);
  const answers: Record<string, unknown> = {};
  const calls: string[] = [];
  const evidence = new RpcEvidence(config, secret, async (url, init) => {
    const { method } = JSON.parse(init.body);
    calls.push(`${url} ${method}`);
    const answer = answers[method];
    return { ok: true, status: 200, json: async () => (answer && typeof answer === 'object' && 'error' in (answer as object) ? answer : { result: answer }) };
  });
  assert.equal(decimalToUnits(0.005), 500_000n);
  assert.equal(decimalToUnits(1e-8), 1n);
  assert.equal(decimalToUnits('9000.00000001'), 900_000_000_001n);
  assert.throws(() => decimalToUnits('1.123456789'), /Unreadable/);

  answers['gettxout'] = null;
  assert.equal(await evidence.txcPrevout('aa'.repeat(32), 0), null);
  answers['gettxout'] = { value: 0.1, confirmations: 4, scriptPubKey: { hex: '76A914' + '00'.repeat(20) + '88AC' } };
  assert.deepEqual(await evidence.txcPrevout('aa'.repeat(32), 0), { scriptHex: '76a914' + '00'.repeat(20) + '88ac', valueSats: 10_000_000n, confirmations: 4 });
  answers['gettxout'] = { value: 0.1 };
  await assert.rejects(evidence.txcPrevout('aa'.repeat(32), 0), /Unreadable/);

  const simple = { txid: FUNDING_TXID, valid: true, confirmations: 6, type_int: 0, propertyid: 39, referenceaddress: INBOX, amount: '1000.00000000' };
  answers['omni_gettransaction'] = simple;
  assert.deepEqual(await evidence.omniTransfer(FUNDING_TXID, INBOX), { valid: true, confirmations: 6, propertyId: 39, amountUnits: 100_000_000_000n });
  assert.equal((await evidence.omniTransfer(FUNDING_TXID, 'TsomeoneElse'))!.valid, false, 'a transfer to another address funds nothing');
  answers['omni_gettransaction'] = { ...simple, valid: false };
  assert.equal((await evidence.omniTransfer(FUNDING_TXID, INBOX))!.valid, false);
  answers['omni_gettransaction'] = { txid: FUNDING_TXID, valid: true, confirmations: 2, type_int: 7, receivers: [{ address: INBOX, propertyid: 39, amount: '5.5' }, { address: 'Tother', propertyid: 39, amount: '9' }] };
  assert.deepEqual(await evidence.omniTransfer(FUNDING_TXID, INBOX), { valid: true, confirmations: 2, propertyId: 39, amountUnits: 550_000_000n });
  answers['omni_gettransaction'] = { txid: FUNDING_TXID, valid: true, confirmations: 2, type_int: 7, receivers: [{ address: INBOX, propertyid: 39, amount: '5' }, { address: INBOX, propertyid: 39, amount: '5' }] };
  assert.equal((await evidence.omniTransfer(FUNDING_TXID, INBOX))!.valid, false);
  answers['omni_gettransaction'] = { error: { code: -5 } };
  assert.equal(await evidence.omniTransfer(FUNDING_TXID, INBOX), null);
  answers['omni_gettransaction'] = { ...simple, txid: 'ee'.repeat(32) };
  await assert.rejects(evidence.omniTransfer(FUNDING_TXID, INBOX), /different transaction/);

  answers['eth_chainId'] = '0x1'; answers['eth_getTransactionCount'] = '0x2a';
  assert.equal(await evidence.evmConfirmedNonce('ethereum', '0x' + '11'.repeat(20)), 42n);
  await assert.rejects(evidence.evmConfirmedNonce('base', '0x' + '11'.repeat(20)), /wrong chain/);
  assert.ok(calls.every(call => call.startsWith('https://')));
});
