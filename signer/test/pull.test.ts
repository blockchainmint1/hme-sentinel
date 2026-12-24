// The pull loop and the signed connection to the bridge, against local
// doubles. The bridge's side of the same protocol is tested in the bridge
// repository (src/lib/signer-pull.test.ts) with the same fixed vector.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { p256 } from '@noble/curves/nist.js';
import { encodeDerSignature } from '../src/ecdsa.ts';
import { bytesToBig } from '../src/bytes.ts';
import { BridgeClient, KmsIdentitySigner, PullError, canonicalRequest, RESULTS_PATH, WORK_PATH } from '../src/bridge-client.ts';
import type { HttpsRequest, HttpsResponse } from '../src/bridge-client.ts';
import { nodeHttps } from '../src/https-node.ts';
import { pollOnce, runLoop } from '../src/poller.ts';

const EMPTY = { pulled: 0, acknowledged: 0, redelivered: 0, refusedPosts: 0, failedPosts: 0, undecided: 0, notReached: 0, failed: false };
import { world, payoutTx, payoutFacts, fund, IDENTITY_ARN } from './harness.ts';
import type { World } from './harness.ts';

const CERT = 'cd'.repeat(32);
const LEASE = '11111111-2222-4333-8444-555555555555';

/** A stand-in bridge and a stand-in identity key (P-256, generated here and thrown away). */
function bridge(w: World) {
  const secret = p256.utils.randomSecretKey();
  // The public half in the form KMS GetPublicKey returns it (SPKI), which is what the bridge pins.
  const publicKey = createPublicKey({ key: Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), p256.getPublicKey(secret, false)]), format: 'der', type: 'spki' });
  const requests: HttpsRequest[] = [], results: Record<string, unknown>[] = [], kmsCalls: string[] = [];
  const state = { work: { v: 1, items: [] as unknown[] } as unknown, workStatus: 200, resultStatus: 200, fail: false, cert: CERT };
  const https = async (request: HttpsRequest): Promise<HttpsResponse> => {
    requests.push(request);
    if (state.fail) throw new Error('connect ECONNREFUSED');
    if (request.method === 'GET') return { status: state.workStatus, body: JSON.stringify(state.work), peerCertSha256: state.cert };
    results.push(JSON.parse(request.body));
    return { status: state.resultStatus, body: '', peerCertSha256: state.cert };
  };
  const kms = { signDigest: async (arn: string, digest: Uint8Array) => { kmsCalls.push(arn); const c = p256.sign(digest, secret, { prehash: false }); return encodeDerSignature({ r: bytesToBig(c.slice(0, 32)), s: bytesToBig(c.slice(32)) }); } };
  let n = 0;
  const client = new BridgeClient(w.config, https, new KmsIdentitySigner(kms, IDENTITY_ARN), () => new Date(w.clock.now), () => (++n).toString(16).padStart(32, '0'));
  return { client, requests, results, kmsCalls, state, publicKey, poll: { engine: w.deps, client, sleep: async () => {} } };
}
const leased = (item: Record<string, unknown>) => ({ ...item, leaseToken: LEASE });

// The same vector is asserted on the bridge side, so the two implementations cannot drift apart.
test('fixed vector: the string the identity key signs', () => {
  assert.equal(
    canonicalRequest('POST', RESULTS_PATH, '{"v":1}', '1797768000', '000102030405060708090a0b0c0d0e0f', 'tsd-prod-signer-identity'),
    'HME-SIGNER-V1\nPOST\n/api/public/signer/v1/results\nafbf9d0f3560b0fd7795e81c42a0a79ee6b6fc67e064f77826aee642cad28d91\n1797768000\n000102030405060708090a0b0c0d0e0f\ntsd-prod-signer-identity',
  );
  assert.equal(canonicalRequest('GET', WORK_PATH, '', '1', 'n', 'k').split('\n')[3], 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('every request goes to the pinned host, signed by the identity key over method, path, body hash, time and nonce', async () => {
  const w = world(), b = bridge(w);
  await b.client.fetchWork();
  await b.client.postResult({ v: 1, workId: 'w', leaseToken: LEASE, decision: 'refused', reason: 'x', signedTx: null, txId: null, ledgerRef: 'r' });
  assert.deepEqual(b.requests.map(r => [r.host, r.method, r.path]), [[w.config.bridge.host, 'GET', WORK_PATH], [w.config.bridge.host, 'POST', RESULTS_PATH]]);
  assert.deepEqual(b.kmsCalls, [IDENTITY_ARN, IDENTITY_ARN], 'only the identity key signs requests');
  for (const request of b.requests) {
    const h = request.headers;
    assert.equal(h['x-signer-key-id'], 'tsd-staging-signer-identity');
    assert.equal(h['x-signer-timestamp'], String(Math.floor(w.clock.now.getTime() / 1000)));
    const canonical = canonicalRequest(request.method, request.path, request.body, h['x-signer-timestamp']!, h['x-signer-nonce']!, h['x-signer-key-id']!);
    assert.ok(verify('sha256', Buffer.from(canonical), { key: b.publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(h['x-signer-signature']!, 'hex')));
  }
  assert.notEqual(b.requests[0]!.headers['x-signer-nonce'], b.requests[1]!.headers['x-signer-nonce']);
});

test('other host: the client can ask only the pinned host for two fixed paths', async () => {
  const w = world(), b = bridge(w);
  await assert.rejects((b.client as unknown as { call(m: string, p: string, body: string): Promise<unknown> }).call('GET', '/api/public/status', ''), (e: unknown) => e instanceof PullError && e.code === 'path-not-allowed');
  await assert.rejects((b.client as unknown as { call(m: string, p: string, body: string): Promise<unknown> }).call('GET', 'https://evil.example/api/public/signer/v1/work', ''), /path-not-allowed/);
  // The real transport refuses any host but the one it was built for, before opening a connection.
  await assert.rejects(nodeHttps('bridge.example.com')({ host: 'evil.example', path: WORK_PATH, method: 'GET', headers: {}, body: '' }), /host-not-pinned/);
  assert.equal(b.requests.length, 0);
});

test('redirect: refused, never followed, and counted as a failed pull', async () => {
  const w = world(), b = bridge(w);
  for (const status of [301, 302, 307, 308]) {
    b.state.workStatus = status;
    await assert.rejects(b.client.fetchWork(), /redirect-refused/);
  }
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, failed: true });
  assert.equal(b.requests.length, 5, 'one request per attempt, none to a new location');
  assert.ok(b.requests.every(r => r.host === w.config.bridge.host));
  assert.deepEqual(w.alerts, ['pull-failed']);
});

test('a failed or unreadable pull is alerted and nothing is worked on', async () => {
  const w = world(), b = bridge(w);
  b.state.fail = true;
  assert.equal((await pollOnce(b.poll)).failed, true);
  b.state.fail = false; b.state.workStatus = 401;
  assert.equal((await pollOnce(b.poll)).failed, true);
  b.state.workStatus = 200;
  for (const shape of [{ v: 2, items: [] }, { v: 1, items: 'x' }, { v: 1, items: [], more: 1 }, [], { v: 1, items: new Array(11).fill({}) }]) {
    b.state.work = shape;
    assert.equal((await pollOnce(b.poll)).failed, true);
  }
  b.state.work = { v: 1, items: [] }; b.state.cert = '';
  assert.equal((await pollOnce(b.poll)).failed, true, 'no certificate fingerprint, no work');
  assert.equal(w.alerts.filter(a => a === 'pull-failed').length, 8);
  assert.equal(w.ledger.rows.length, 0);
});

test('one pass: pull, decide, deliver the signature with its lease and ledger reference', async () => {
  const w = world(), b = bridge(w); fund(w);
  const item = w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts());
  b.state.work = { v: 1, items: [leased(item)] };
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, acknowledged: 1 });
  const result = b.results[0]!;
  assert.deepEqual(Object.keys(result).sort(), ['decision', 'leaseToken', 'ledgerRef', 'reason', 'signedTx', 'txId', 'v', 'workId']);
  assert.deepEqual([result['workId'], result['leaseToken'], result['decision'], result['ledgerRef']], [item['workId'], LEASE, 'signed', 'tsd/usdc-payout/order-1/1']);
  assert.equal(w.ledger.rows[0]!.claim!.peerCertSha256, CERT, 'the connection the claim arrived over is on the record');

  // The answer is lost: the bridge offers the item again and gets the same bytes, with no new signature.
  b.state.fail = false;
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, acknowledged: 1, redelivered: 1 }, 'a repeat is acknowledged and marked as a repeat');
  assert.deepEqual([b.results[1]!['reason'], b.results[1]!['signedTx']], ['redelivered', result['signedTx']]);
  assert.equal(w.kms.calls.length, 1);
});

test('expired item, lost delivery, a result the bridge refuses, and a malformed item', async () => {
  const w = world(), b = bridge(w); fund(w);
  const expired = w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts(), { expiresAt: new Date(w.clock.now.getTime() - 1), issuedAt: new Date(w.clock.now.getTime() - 600_001) });
  b.state.work = { v: 1, items: [leased(expired)] };
  await pollOnce(b.poll);
  assert.deepEqual([b.results[0]!['decision'], b.results[0]!['reason'], b.results[0]!['signedTx']], ['refused', 'expired', null]);

  b.state.work = { v: 1, items: [leased(w.item('usdc-payout', 'order-2', payoutTx(), payoutFacts()))] };
  b.state.resultStatus = 500;
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, failedPosts: 1 });
  b.state.resultStatus = 409;
  b.state.work = { v: 1, items: [leased(w.item('usdc-payout', 'order-2', payoutTx(), payoutFacts()))] };
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, refusedPosts: 1 }, 'a refused post is not a failed one');
  b.state.work = { v: 1, items: [{ workId: 'not-a-uuid', leaseToken: LEASE }, 'text', { ...w.item('usdc-payout', 'order-3', payoutTx(), payoutFacts()), leaseToken: 'x' }] };
  const rows = w.ledger.rows.length, posts = b.results.length;
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 3, undecided: 3 });
  assert.equal(b.results.length, posts, 'nothing is answered without a work id and a lease');
  assert.equal(w.ledger.rows.length, rows + 3, 'each is still recorded as a refusal');
  assert.deepEqual(w.alerts.filter(a => a !== 'pull-failed').sort(), ['malformed-work-item', 'malformed-work-item', 'malformed-work-item', 'result-delivery-failed', 'result-refused-by-bridge']);
});

test('if the ledger cannot be written, no decision is sent', async () => {
  const w = world(), b = bridge(w); fund(w);
  w.ledger.failWrites = true;
  b.state.work = { v: 1, items: [leased(w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts()))] };
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, undecided: 1 });
  assert.equal(b.results.length, 0);
  assert.equal(w.kms.calls.length, 0);
  assert.deepEqual(w.alerts, ['decision-failed']);
});

const RUN = { deadline: 50_000, reserveMs: 10_000, intervalMs: 10_000 };
const SUMMARY = { passes: 0, pulled: 0, acknowledged: 0, redelivered: 0, refusedPosts: 0, failedPosts: 0, undecided: 0, notReached: 0, failedPulls: 0 };

/** A loop on a made-up clock where pass n takes `work[n]` milliseconds (0 once the list runs out). */
async function timedLoop(work: number[], startAt = 0, options = RUN) {
  const w = world(), b = bridge(w);
  let t = startAt; const starts: number[] = [];
  const fetchWork = b.poll.client.fetchWork.bind(b.poll.client);
  b.poll.client.fetchWork = async () => { starts.push(t); t += work[starts.length - 1] ?? 0; return fetchWork(); };
  const summary = await runLoop({ ...b.poll, sleep: async ms => { t += ms; } }, options, () => t);
  return { summary, starts, end: t, alerts: w.alerts };
}

test('negligible work: five passes, ten seconds apart, the last at forty seconds', async () => {
  const r = await timedLoop([]);
  assert.deepEqual(r.starts, [0, 10_000, 20_000, 30_000, 40_000]);
  assert.deepEqual(r.summary, { ...SUMMARY, passes: 5, stoppedBy: 'schedule' });
  assert.equal(r.end, 40_000);
});

test('a first pass that ends at 42 seconds is the last: no pull inside the ten-second reserve', async () => {
  const r = await timedLoop([42_000]);
  assert.deepEqual(r.starts, [0]);
  assert.deepEqual([r.summary.passes, r.summary.stoppedBy, r.end], [1, 'time', 42_000]);
});

test('a slow pass is followed at once by the next only while the reserve is intact', async () => {
  const r = await timedLoop([25_000, 14_000]);
  assert.deepEqual(r.starts, [0, 25_000, 39_000 + 0], 'second starts when the first ends; third right after, at 39 s');
  assert.deepEqual([r.summary.passes, r.end], [3, 39_000]);
  const late = await timedLoop([25_000, 15_001]);
  assert.deepEqual(late.starts, [0, 25_000], 'ending at 40.001 s leaves less than the reserve');
  assert.equal(late.summary.stoppedBy, 'time');
});

test('passes that each take as long as the interval never drift past the reserve', async () => {
  const r = await timedLoop([10_000, 10_000, 10_000, 10_000, 10_000, 10_000]);
  assert.deepEqual(r.starts, [0, 10_000, 20_000, 30_000, 40_000]);
  assert.equal(r.end, 50_000);
});

test('slow start-up is counted: the run begins late and makes fewer passes, or none', async () => {
  const late = await timedLoop([], 28_000);
  assert.deepEqual(late.starts, [28_000, 38_000]);
  const none = await timedLoop([], 40_001);
  assert.deepEqual([none.starts, none.summary.passes, none.summary.stoppedBy], [[], 0, 'time']);
  assert.deepEqual(none.alerts, ['no-time-for-a-pass']);
});

test('items not started before the reserve are left for the next run and counted', async () => {
  const w = world(), b = bridge(w); fund(w);
  b.state.work = { v: 1, items: [leased(w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts())), leased(w.item('usdc-payout', 'order-2', payoutTx(), payoutFacts())), leased(w.item('usdc-payout', 'order-3', payoutTx(), payoutFacts()))] };
  let asked = 0;
  const result = await pollOnce(b.poll, () => ++asked > 1);
  assert.deepEqual(result, { ...EMPTY, pulled: 3, acknowledged: 1, notReached: 2 });
  assert.equal(b.results.length, 1);
  assert.deepEqual(w.alerts, ['items-not-reached']);
});

test('the summary tells apart runs with the same pull count: delivered, refused, failed, retried', async () => {
  const run = async (status: number, again = false) => {
    const w = world(), b = bridge(w); fund(w);
    const item = () => leased(w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts()));
    b.state.work = { v: 1, items: [item()] };
    if (again) { b.state.resultStatus = 500; await pollOnce(b.poll); b.state.work = { v: 1, items: [item()] }; }
    b.state.resultStatus = status;
    let t = 0;
    const { passes: _p, stoppedBy: _s, ...counts } = await runLoop({ ...b.poll, sleep: async ms => { t += ms; } }, { deadline: 10_000, reserveMs: 10_000, intervalMs: 10_000 }, () => t);
    return counts;
  };
  const base = { pulled: 1, acknowledged: 0, redelivered: 0, refusedPosts: 0, failedPosts: 0, undecided: 0, notReached: 0, failedPulls: 0 };
  assert.deepEqual(await run(200), { ...base, acknowledged: 1 });
  assert.deepEqual(await run(409), { ...base, refusedPosts: 1 });
  assert.deepEqual(await run(500), { ...base, failedPosts: 1 });
  assert.deepEqual(await run(200, true), { ...base, acknowledged: 1, redelivered: 1 }, 'a successful retry after a failed delivery is visible as a repeat');
});

test('shadow mode pulls and reports with the identity key and never touches an operating key', async () => {
  const w = world({ mode: 'shadow' }), b = bridge(w); fund(w);
  b.state.work = { v: 1, items: [leased(w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts()))] };
  await pollOnce(b.poll);
  assert.deepEqual([b.results[0]!['decision'], b.results[0]!['signedTx']], ['would-sign', null]);
  assert.equal(w.kms.calls.length, 0);
  assert.deepEqual([...new Set(b.kmsCalls)], [IDENTITY_ARN]);
});

// A run can be cut off by the platform at any instant. These three tests stop a run at the three
// places that matter and show what the next run does. "Cut off" is simulated by an error thrown at
// that point: like a termination, nothing after it runs.
const oneOrder = (w: World) => leased(w.item('usdc-payout', 'order-1', payoutTx(), payoutFacts()));

test('cut off during the decision, before anything is recorded: no decision exists, and the next run decides and signs once', async () => {
  const w = world(), b = bridge(w); fund(w);
  b.state.work = { v: 1, items: [oneOrder(w)] };
  w.ledger.failWrites = true; // the run dies before the ledger holds anything
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, undecided: 1 });
  assert.deepEqual([w.ledger.rows.length, w.kms.calls.length, b.results.length], [0, 0, 0], 'nothing recorded, nothing signed, nothing sent');
  w.ledger.failWrites = false;
  b.state.work = { v: 1, items: [oneOrder(w)] }; // the lease runs out and the bridge offers it again
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, acknowledged: 1 }, 'a first decision, not a repeat');
  assert.deepEqual([w.kms.calls.length, b.results[0]!['decision'], b.results[0]!['reason']], [1, 'signed', 'within-policy']);
});

test('cut off after the decision is recorded, before delivery: the next run repeats the same bytes and signs nothing new', async () => {
  const w = world(), b = bridge(w); fund(w);
  b.state.work = { v: 1, items: [oneOrder(w)] };
  const post = b.poll.client.postResult.bind(b.poll.client);
  b.poll.client.postResult = async () => { throw new Error('run cut off before the result left'); };
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, failedPosts: 1 });
  assert.deepEqual([w.kms.calls.length, b.results.length], [1, 0], 'signed and recorded, never delivered');
  const [stored] = [...w.ledger.signatures.values()];
  assert.equal(w.ledger.signatures.size, 1);
  const signedTx = stored!.signedTx;
  b.poll.client.postResult = post;
  b.state.work = { v: 1, items: [oneOrder(w)] };
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, acknowledged: 1, redelivered: 1 });
  assert.deepEqual([b.results[0]!['reason'], b.results[0]!['signedTx'], w.kms.calls.length], ['redelivered', signedTx, 1]);
});

test('the bridge stored the result but its acknowledgment was lost: one stored result, and a re-offer would only repeat it', async () => {
  const w = world(), b = bridge(w); fund(w);
  b.state.work = { v: 1, items: [oneOrder(w)] };
  const post = b.poll.client.postResult.bind(b.poll.client);
  b.poll.client.postResult = async result => { await post(result); throw new Error('acknowledgment lost'); };
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, failedPosts: 1 }, 'the signer cannot tell this from a failed delivery, and reports it as one');
  assert.equal(b.results.length, 1, 'the bridge holds the result');
  b.poll.client.postResult = post;
  // A bridge that stored the result does not offer the item again: the next run pulls nothing.
  b.state.work = { v: 1, items: [] };
  assert.deepEqual(await pollOnce(b.poll), EMPTY);
  // If it did offer it again, it would receive the identical bytes and no new signature would be made.
  b.state.work = { v: 1, items: [oneOrder(w)] };
  assert.deepEqual(await pollOnce(b.poll), { ...EMPTY, pulled: 1, acknowledged: 1, redelivered: 1 });
  assert.deepEqual([b.results[1]!['signedTx'], w.kms.calls.length], [b.results[0]!['signedTx'], 1]);
});
