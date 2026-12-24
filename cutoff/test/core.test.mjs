import test from 'node:test';
import assert from 'node:assert/strict';
import { STATUS, classify, configFromEnv, handle, readConfig, sever, stateProblem, tick } from '../src/core.mjs';

const KEY_A = 'arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111';
const KEY_B = 'arn:aws:kms:us-east-1:111122223333:key/22222222-2222-2222-2222-222222222222';
const baseConfig = () => ({
  app: 'demo',
  keys: [{ arn: KEY_A, onDeadline: 'destroy' }, { arn: KEY_B, onDeadline: 'keep' }],
  callerUsers: ['demo-app'],
  pauseParameters: ['/demo/pause'],
  windowSeconds: 900,
  deletionDays: 7,
  eraseDelaySeconds: 86400,
  selfRoleName: 'hme-sentinel-demo-cutoff',
});
const config = readConfig(baseConfig());
const T0 = new Date('2027-01-01T00:00:00.000Z');
const at = (seconds) => new Date(T0.getTime() + seconds * 1000);
const auto = { manual: false, wire: 'api-call', summary: 'test' };

function world(overrides = {}) {
  const w = {
    state: { status: STATUS.watching }, armed: 'armed', allClear: null,
    disabled: [], deactivated: [], paused: [], scheduled: [], pending: new Map(), alerts: [], notices: [], fail: new Set(), n: 0, kms: {},
  };
  const guard = (label) => { if (w.fail.has(label)) throw new Error(`${label} refused`); };
  w.ports = {
    newId: () => `0000000000${String(++w.n).padStart(2, '0')}`,
    readState: async () => structuredClone(w.state),
    writeState: async (s) => { guard('writeState'); w.state = structuredClone(s); },
    readArmed: async () => w.armed,
    readAllClear: async () => w.allClear,
    disableKey: async (arn) => { guard(`disable:${arn}`); w.disabled.push(arn); },
    deactivateAccessKeys: async (u) => { guard('deactivate'); w.deactivated.push(u); },
    setPause: async (n) => { guard('pause'); w.paused.push(n); },
    keyStatus: async (arn) => { guard('keyStatus'); guard(`status:${arn}`); if (w.kms[arn]) return { state: w.kms[arn].pendingDeletion ? 'PendingDeletion' : 'Disabled', ...w.kms[arn] }; return { state: w.pending.has(arn) ? 'PendingDeletion' : 'Disabled', pendingDeletion: w.pending.has(arn), deletionDate: w.pending.get(arn) ?? null }; },
    scheduleKeyDeletion: async (arn, days) => {
      if (w.pending.has(arn)) throw new Error('KMSInvalidStateException: pending deletion'); // as KMS does
      guard(`schedule:${arn}`); w.scheduled.push([arn, days]); w.pending.set(arn, '2027-01-08T00:15:00.000Z');
      if (w.fail.has(`after-schedule:${arn}`)) throw new Error('reply lost');
      return w.pending.get(arn);
    },
    alert: async (subject, body) => { guard('alert'); w.alerts.push({ subject, body }); },
    notify: async (m) => { guard('notify'); guard(`notify:${m.type}`); w.notices.push(m); },
    ...overrides,
  };
  return w;
}

test('sever disables every key, cuts the caller, pauses, records the deadline', async () => {
  const w = world();
  const r = await sever(w.ports, config, auto, T0);
  assert.equal(r.action, 'severed');
  assert.deepEqual(w.disabled, [KEY_A, KEY_B]);
  assert.deepEqual(w.deactivated, ['demo-app']);
  assert.deepEqual(w.paused, ['/demo/pause']);
  assert.equal(w.state.status, STATUS.severed);
  assert.equal(w.state.deadline, '2027-01-01T00:15:00.000Z');
  assert.equal(w.notices[0].type, 'sentinel.sever');
  assert.match(w.alerts[0].subject, /SEVERED/);
  assert.match(w.alerts[0].subject, new RegExp(r.id));
  assert.deepEqual(w.scheduled, []);
});

test('a second tripwire neither repeats the cut nor moves the deadline', async () => {
  const w = world();
  const first = await sever(w.ports, config, auto, T0);
  const second = await sever(w.ports, config, auto, at(600));
  assert.equal(second.action, 'none');
  assert.equal(second.id, first.id);
  assert.equal(w.state.deadline, '2027-01-01T00:15:00.000Z');
  assert.equal(w.disabled.length, 2);
  assert.equal(w.alerts.length, 1);
});

test('one failing step does not stop the others, is reported, and is retried on every tick without moving the deadline', async () => {
  const w = world();
  w.fail.add(`disable:${KEY_A}`).add('deactivate');
  const r = await sever(w.ports, config, auto, T0);
  assert.equal(r.action, 'severed');
  assert.deepEqual(w.disabled, [KEY_B]);
  assert.deepEqual(w.paused, ['/demo/pause']);
  assert.deepEqual(r.incomplete, [`disable ${KEY_A}`, 'deactivate demo-app']);
  assert.match(w.alerts[0].subject, /SEVERED INCOMPLETE/);
  const waiting = await tick(w.ports, config, at(60));
  assert.equal(waiting.incomplete.length, 2, 'still owed while the fault lasts');
  w.fail.clear();
  const done = await tick(w.ports, config, at(120));
  assert.equal(done.incomplete, undefined);
  assert.deepEqual(w.disabled, [KEY_B, KEY_A]);
  assert.deepEqual(w.deactivated, ['demo-app']);
  assert.equal(w.state.deadline, r.deadline);
});

test('an alert or notice that could not be sent is sent by a later tick', async () => {
  const w = world();
  w.fail.add('alert').add('notify');
  const r = await sever(w.ports, config, auto, T0);
  assert.deepEqual(r.incomplete, ['notice sever', 'alert severed']);
  w.fail.clear();
  await tick(w.ports, config, at(60));
  assert.match(w.alerts[0].subject, new RegExp(`all-clear id ${r.id}`));
  assert.equal(w.notices[0].type, 'sentinel.sever');
  await tick(w.ports, config, at(120));
  assert.equal(w.alerts.length, 1, 'sent once');
});

test('if the state cannot be saved the run fails, so the event is retried', async () => {
  const w = world();
  w.fail.add('writeState');
  await assert.rejects(() => sever(w.ports, config, auto, T0), /writeState refused/);
  assert.deepEqual(w.disabled, [KEY_A, KEY_B]);
  assert.equal(w.state.status, STATUS.watching);
});

test('disarmed: an automatic tripwire cuts nothing but still alerts', async () => {
  for (const armed of ['disarmed', 'missing', 'Armed', '']) {
    const w = world();
    w.armed = armed;
    const r = await sever(w.ports, config, auto, T0);
    assert.equal(r.reason, 'disarmed');
    assert.deepEqual(w.disabled, []);
    assert.equal(w.state.status, STATUS.watching);
    assert.match(w.alerts[0].subject, /DISARMED/);
  }
});

test('disarmed: a manual sever still cuts', async () => {
  const w = world();
  w.armed = 'disarmed';
  const r = await sever(w.ports, config, { manual: true, wire: 'manual', summary: 'drill' }, T0);
  assert.equal(r.action, 'severed');
  assert.deepEqual(w.disabled, [KEY_A, KEY_B]);
});

test('tick does nothing while watching', async () => {
  const w = world();
  assert.deepEqual(await tick(w.ports, config, T0), { action: 'none', reason: 'watching' });
});

test('tick waits before the deadline and destroys nothing', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  const r = await tick(w.ports, config, at(899));
  assert.equal(r.reason, 'waiting');
  assert.deepEqual(w.scheduled, []);
});

test('at the deadline only keys marked destroy are scheduled for deletion, and the date is recorded', async () => {
  const w = world();
  const s = await sever(w.ports, config, auto, T0);
  const r = await tick(w.ports, config, at(900));
  assert.equal(r.action, 'destroying');
  assert.equal(r.incomplete, undefined);
  assert.deepEqual(w.scheduled, [[KEY_A, 7]]);
  assert.equal(w.state.status, STATUS.destroying);
  assert.deepEqual(w.state.deletion, { [KEY_A]: { date: '2027-01-08T00:15:00.000Z', claims: 1 } });
  assert.equal(w.state.eraseAfter, '2027-01-02T00:15:00.000Z');
  assert.deepEqual(w.notices.at(-1), { type: 'sentinel.destroy', app: 'demo', id: s.id, at: '2027-01-01T00:15:00.000Z', eraseAfter: '2027-01-02T00:15:00.000Z' });
  assert.match(w.alerts.at(-1).subject, /DESTROY/);
  assert.deepEqual(w.alerts.at(-1).body.deletion, w.state.deletion);
  // later ticks are quiet
  await tick(w.ports, config, at(960));
  assert.equal(w.scheduled.length, 1);
  assert.equal(w.notices.filter((n) => n.type === 'sentinel.destroy').length, 1);
});

test('an all-clear naming this cutoff stands it down, even after the deadline has passed', async () => {
  for (const when of [300, 5000]) {
    const w = world();
    const s = await sever(w.ports, config, auto, T0);
    w.allClear = s.id;
    const r = await tick(w.ports, config, at(when));
    assert.equal(r.action, 'stood-down');
    assert.equal(w.state.status, STATUS.stoodDown);
    assert.deepEqual(w.scheduled, []);
    assert.equal((await tick(w.ports, config, at(when + 60))).action, 'none');
  }
});

test('an all-clear for a different cutoff, or a stale one, is not accepted', async () => {
  const w = world();
  w.allClear = 'id1'; // set before anything happened: must not pre-clear
  w.n = 5;
  const s = await sever(w.ports, config, auto, T0);
  assert.notEqual(s.id, 'id1');
  assert.equal((await tick(w.ports, config, at(900))).action, 'destroying');
});

test('deletion is recorded as begun before the first request, and a failed request is retried', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  w.fail.add(`schedule:${KEY_A}`);
  const r = await tick(w.ports, config, at(900));
  assert.equal(w.state.status, STATUS.destroying);
  assert.deepEqual(r.incomplete, [`schedule deletion ${KEY_A}`]);
  assert.equal(w.notices.some((n) => n.type === 'sentinel.destroy'), false, 'no completion notice while a key is unscheduled');
  w.fail.clear();
  assert.equal((await tick(w.ports, config, at(960))).incomplete, undefined);
  assert.deepEqual(w.scheduled, [[KEY_A, 7]]);
});

test('if the record of begun deletion cannot be saved, nothing is requested', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  w.fail.add('writeState');
  await assert.rejects(tick(w.ports, config, at(900)), /writeState refused/);
  assert.deepEqual(w.scheduled, []);
  assert.equal(w.state.status, STATUS.severed);
});

test('a deletion that KMS accepted but that was never recorded is found again, not repeated or lost', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  w.fail.add(`after-schedule:${KEY_A}`);
  const r = await tick(w.ports, config, at(900));
  assert.deepEqual(r.incomplete, [`schedule deletion ${KEY_A}`]);
  w.fail.clear();
  await tick(w.ports, config, at(960));
  assert.deepEqual(w.state.deletion, { [KEY_A]: { date: '2027-01-08T00:15:00.000Z', claims: 1 } });
  assert.equal(w.scheduled.length, 1);
});

test('once deletion has begun an all-clear never reads as stood down; it stops what is not yet requested and says so', async () => {
  const both = readConfig({ ...baseConfig(), keys: [{ arn: KEY_A, onDeadline: 'destroy' }, { arn: KEY_B, onDeadline: 'destroy' }] });
  const w = world();
  const s = await sever(w.ports, both, auto, T0);
  w.fail.add(`schedule:${KEY_B}`);
  await tick(w.ports, both, at(900));
  w.allClear = s.id; w.fail.clear();
  const r = await tick(w.ports, both, at(960));
  assert.equal(w.state.status, STATUS.destroying);
  assert.match(w.alerts.at(-1).subject, /NOT stood down/);
  assert.deepEqual(w.alerts.at(-1).body.deletion, { [KEY_A]: { date: '2027-01-08T00:15:00.000Z', claims: 1 }, [KEY_B]: { date: null, claims: 1 } });
  await tick(w.ports, both, at(1020));
  assert.deepEqual(w.scheduled, [[KEY_A, 7]], 'the second key is not requested after the late all-clear');
  assert.ok(r.incomplete.some((u) => u.startsWith('halted')));
});

test('a configuration that changed during an incident halts deletion entirely', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  const wider = readConfig({ ...baseConfig(), keys: [{ arn: KEY_A, onDeadline: 'destroy' }, { arn: KEY_B, onDeadline: 'destroy' }] });
  const r = await tick(w.ports, wider, at(900));
  assert.deepEqual(w.scheduled, []);
  assert.equal(w.state.status, STATUS.severed);
  assert.match(w.alerts.at(-1).subject, /HALTED/);
  assert.ok(r.incomplete.some((u) => u.startsWith('halted')));
  await tick(w.ports, config, at(960));
  assert.deepEqual(w.scheduled, [], 'stays halted even if the configuration is put back');
});

test('a sever-only deployment never deletes and never sends an erase notice', async () => {
  const keep = readConfig({ ...baseConfig(), keys: [{ arn: KEY_A, onDeadline: 'keep' }] });
  const w = world();
  await sever(w.ports, keep, auto, T0);
  const r = await tick(w.ports, keep, at(900));
  assert.equal(r.reason, 'window passed');
  assert.equal(r.incomplete, undefined);
  assert.deepEqual(w.scheduled, []);
  assert.deepEqual(w.notices.map((n) => n.type), ['sentinel.sever']);
  assert.match(w.alerts.at(-1).subject, /window passed/);
  await tick(w.ports, keep, at(960));
  assert.equal(w.alerts.length, 2);
});

test('after a stand-down or a destroy, a new tripwire cuts again with a new id and deadline', async () => {
  for (const clear of [true, false]) {
    const w = world();
    const first = await sever(w.ports, config, auto, T0);
    if (clear) w.allClear = first.id;
    await tick(w.ports, config, at(900));
    assert.equal(w.state.status, clear ? STATUS.stoodDown : STATUS.destroying);
    const again = await sever(w.ports, config, auto, at(5000));
    assert.equal(again.action, 'severed');
    assert.notEqual(again.id, first.id);
    assert.equal(w.state.previous, first.id);
    assert.equal(w.disabled.length, 4);
    // the old all-clear does not cover the new cutoff
    assert.equal((await tick(w.ports, config, at(5000 + 900))).action, 'destroying');
  }
});

test('unreadable or invalid state: containment still happens, the record is not replaced, the run fails', async () => {
  const w = world();
  const first = await sever(w.ports, config, auto, T0);
  const saved = structuredClone(w.state);
  const broken = { ...w.ports, readState: async () => { throw new Error('bad json'); } };
  await assert.rejects(sever(broken, config, auto, at(40)), /incident record left untouched/);
  assert.deepEqual(w.state, saved);
  assert.equal(w.disabled.length, 4, 'keys were disabled again');
  assert.match(w.alerts.at(-1).subject, /no countdown started/);
  // a record with a bad deadline is refused the same way, and a tick will not act on it
  w.state.deadline = 'soon';
  await assert.rejects(sever(w.ports, config, auto, at(50)), /bad or disordered times/);
  await assert.rejects(tick(w.ports, config, at(2000)), /no deletion will be requested/);
  assert.deepEqual(w.scheduled, []);
  assert.equal(first.id, saved.id);
});

test('stateProblem names what is wrong with a stored record', () => {
  const good = { status: 'severed', id: 'abc123', at: T0.toISOString(), deadline: at(900).toISOString(), keys: [KEY_A], destroy: [KEY_A], todo: { disable: [], users: [], pause: [], notices: [], alerts: [] } };
  assert.equal(stateProblem({ status: 'watching' }), null);
  assert.equal(stateProblem(good), null);
  assert.match(stateProblem({ ...good, status: 'gone' }), /status/);
  assert.match(stateProblem({ ...good, id: '' }), /id/);
  assert.match(stateProblem({ ...good, deadline: T0.toISOString() }), /times/);
  assert.match(stateProblem({ ...good, destroy: [KEY_B] }), /within the key list/);
  assert.match(stateProblem({ ...good, todo: {} }), /work lists/);
  assert.match(stateProblem({ ...good, status: 'destroying' }), /deletion record/);
  assert.match(stateProblem(null), /object/);
});

test('the same event delivered again is not a new incident, during one or after a stand-down', async () => {
  const w = world();
  const e1 = { ...auto, eventId: 'e-1' }, e2 = { ...auto, eventId: 'e-2' };
  const first = await sever(w.ports, config, e1, T0);
  assert.equal((await sever(w.ports, config, e2, at(10))).reason, 'already severed');
  w.allClear = first.id;
  await tick(w.ports, config, at(60));
  assert.equal((await sever(w.ports, config, e1, at(90))).reason, 'event already handled');
  assert.equal((await sever(w.ports, config, e2, at(91))).reason, 'event already handled');
  assert.equal((await sever(w.ports, config, { ...auto, eventId: 'e-3' }, at(92))).action, 'severed');
});

const USER = { type: 'IAMUser', arn: 'arn:aws:iam::111122223333:user/someone' };
const SELF = { type: 'AssumedRole', arn: 'arn:aws:sts::111122223333:assumed-role/hme-sentinel-demo-cutoff/hme-sentinel-demo-cutoff', sessionContext: { sessionIssuer: { arn: 'arn:aws:iam::111122223333:role/hme-sentinel-demo-cutoff' } } };
const trail = (eventSource, eventName, userIdentity = USER, requestParameters = {}) => ({ 'detail-type': 'AWS API Call via CloudTrail', detail: { eventSource, eventName, eventID: 'e1', userIdentity, requestParameters } });

test('changes to the cutoff\'s own settings are reported and never cut, single or batch', async () => {
  const put = (name, who) => trail('ssm.amazonaws.com', 'PutParameter', who, { name });
  assert.equal(classify(put('/sentinel/demo/armed'), config).kind, 'report');
  assert.equal(classify(put('/sentinel/demo/all-clear'), config).kind, 'report');
  assert.equal(classify(put('/sentinel/other/armed'), config).kind, 'ignore');
  assert.equal(classify(put('/unrelated'), config).kind, 'ignore');
  assert.equal(classify(put('/sentinel/demo/state', SELF), config).kind, 'ignore');
  const batch = classify(trail('ssm.amazonaws.com', 'DeleteParameters', USER, { names: ['/x', '/sentinel/demo/armed'] }), config);
  assert.equal(batch.kind, 'report');
  assert.match(batch.summary, /DeleteParameters \/sentinel\/demo\/armed by/);
  assert.equal(classify(trail('ssm.amazonaws.com', 'GetParameter', USER, { name: '/sentinel/demo/armed' }), config).kind, 'ignore');
  const w = world();
  const r = await handle(put('/sentinel/demo/armed'), w.ports, config, T0);
  assert.equal(r.action, 'reported');
  assert.deepEqual(w.disabled, []);
  assert.match(w.alerts[0].subject, /setting changed/);
});

test('tampering with the cutoff itself is a tripwire', () => {
  assert.equal(classify(trail('lambda.amazonaws.com', 'UpdateFunctionCode20150331v2'), config).kind, 'sever');
  assert.equal(classify(trail('events.amazonaws.com', 'DisableRule'), config).kind, 'sever');
  assert.equal(classify(trail('iam.amazonaws.com', 'PutRolePolicy'), config).kind, 'sever');
});

test('classify: tick, manual, tripwires, own actions, incomplete and unknown shapes', () => {
  assert.deepEqual(classify({ sentinel: 'tick' }, config), { kind: 'tick' });
  assert.equal(classify({ sentinel: 'sever', reason: 'drill' }, config).trigger.manual, true);
  const foreign = classify(trail('kms.amazonaws.com', 'Decrypt'), config);
  assert.equal(foreign.kind, 'sever');
  assert.equal(foreign.trigger.manual, false);
  assert.equal(foreign.trigger.eventId, 'e1');
  assert.match(foreign.trigger.summary, /Decrypt by arn:aws:iam::111122223333:user\/someone/);
  assert.equal(classify(trail('kms.amazonaws.com', 'DisableKey', SELF), config).kind, 'ignore');
  // a role that merely has our name in another account, or in its session name, is not us
  const lookalike = { type: 'AssumedRole', arn: 'arn:aws:sts::999999999999:assumed-role/hme-sentinel-demo-cutoff/x', sessionContext: { sessionIssuer: { arn: 'arn:aws:iam::999999999999:role/hme-sentinel-demo-cutoff' } } };
  assert.equal(classify(trail('kms.amazonaws.com', 'Decrypt', lookalike), config).kind, 'sever');
  const named = { type: 'AssumedRole', arn: 'arn:aws:sts::111122223333:assumed-role/Other/:assumed-role/hme-sentinel-demo-cutoff/', sessionContext: { sessionIssuer: { arn: 'arn:aws:iam::111122223333:role/Other' } } };
  assert.equal(classify(trail('kms.amazonaws.com', 'Decrypt', named), config).kind, 'sever');
  // incomplete records never cut
  for (const drop of ['eventSource', 'eventName', 'eventID', 'userIdentity']) {
    const e = trail('kms.amazonaws.com', 'Decrypt'); delete e.detail[drop];
    assert.equal(classify(e, config).kind, 'ignore', drop);
  }
  assert.equal(classify(trail('s3.amazonaws.com', 'GetObject'), config).kind, 'ignore');
  const finding = (detail) => ({ source: 'aws.guardduty', 'detail-type': 'GuardDuty Finding', detail });
  assert.equal(classify(finding({ id: 'f1', type: 'X', severity: 8 }), config).kind, 'sever');
  assert.equal(classify(finding({ severity: 8 }), config).kind, 'ignore');
  const alarm = (value, id = 'ev1') => ({ id, source: 'aws.cloudwatch', 'detail-type': 'CloudWatch Alarm State Change', detail: { alarmName: 'a', state: { value } } });
  assert.equal(classify(alarm('ALARM'), config).kind, 'sever');
  assert.equal(classify(alarm('OK'), config).kind, 'ignore');
  assert.equal(classify(alarm('ALARM', null), config).kind, 'ignore');
  for (const junk of [null, 'x', {}, { source: 'aws.s3' }, { sentinel: 'destroy' }, { sentinel: 'all-clear' }]) {
    assert.equal(classify(junk, config).kind, 'ignore');
  }
});

test('handle routes an event end to end', async () => {
  const w = world();
  const r = await handle({ source: 'aws.guardduty', 'detail-type': 'GuardDuty Finding', detail: { id: 'f1', type: 'X', severity: 8 } }, w.ports, config, T0);
  assert.equal(r.action, 'severed');
  assert.equal((await handle({ sentinel: 'tick' }, w.ports, config, at(900))).action, 'destroying');
  assert.equal((await handle({ anything: 1 }, w.ports, config, at(901))).action, 'none');
});

test('readConfig refuses anything loose', () => {
  const bad = (change, pattern) => assert.throws(() => readConfig({ ...baseConfig(), ...change }), pattern);
  bad({ app: 'Demo' }, /app/);
  bad({ keys: [] }, /at least one/);
  bad({ keys: [{ arn: 'alias/x', onDeadline: 'keep' }] }, /full KMS key ARN/);
  bad({ keys: [{ arn: KEY_A, onDeadline: 'delete' }] }, /onDeadline/);
  bad({ keys: [{ arn: KEY_A, onDeadline: 'keep' }, { arn: KEY_A, onDeadline: 'destroy' }] }, /twice/);
  bad({ windowSeconds: 30 }, /windowSeconds/);
  bad({ deletionDays: 1 }, /deletionDays/);
  bad({ eraseDelaySeconds: -1 }, /eraseDelaySeconds/);
  bad({ selfRoleName: '' }, /selfRoleName/);
  bad({ callerUsers: [''] }, /callerUsers/);
  bad({ keys: [{ arn: KEY_A, onDeadline: 'keep' }, { arn: KEY_B.replace('111122223333', '999999999999'), onDeadline: 'keep' }] }, /one account/);
  assert.throws(() => readConfig(null), /missing/);
});

test('configFromEnv builds the same shape and refuses a destroy key that is not listed', () => {
  const env = {
    SENTINEL_APP: 'demo', SENTINEL_KEYS: `${KEY_A},${KEY_B}`, SENTINEL_DESTROY_KEYS: KEY_A, SENTINEL_CALLER_USER: 'demo-app',
    SENTINEL_PAUSE_PARAMETER: '', SENTINEL_WINDOW_SECONDS: '900', SENTINEL_DELETION_DAYS: '7', SENTINEL_ERASE_DELAY_SECONDS: '86400',
    SENTINEL_SELF_ROLE_NAME: 'hme-sentinel-demo-cutoff',
  };
  const c = configFromEnv(env);
  assert.deepEqual(c.keys, [{ arn: KEY_A, onDeadline: 'destroy' }, { arn: KEY_B, onDeadline: 'keep' }]);
  assert.deepEqual(c.pauseParameters, []);
  assert.equal(c.windowSeconds, 900);
  assert.throws(() => configFromEnv({ ...env, SENTINEL_DESTROY_KEYS: KEY_A.replace('1111-111111111111', '9999-999999999999') }), /not in the key list/);
  assert.throws(() => configFromEnv({ ...env, SENTINEL_WINDOW_SECONDS: '' }), /windowSeconds/);
});

test('a key reclassified to keep during a deletion retry is not requested; the incident halts', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  w.fail.add(`schedule:${KEY_A}`);
  await tick(w.ports, config, at(900));
  w.fail.clear();
  const keep = readConfig({ ...baseConfig(), keys: [{ arn: KEY_A, onDeadline: 'keep' }, { arn: KEY_B, onDeadline: 'keep' }] });
  const r = await tick(w.ports, keep, at(960));
  assert.deepEqual(w.scheduled, []);
  assert.ok(r.incomplete.some((u) => u.startsWith('halted: configuration changed')));
  assert.match(w.alerts.at(-1).subject, /HALTED/);
});

test('a halted incident still reads back from KMS a deletion whose reply was lost', async () => {
  const w = world();
  const s = await sever(w.ports, config, auto, T0);
  w.fail.add(`after-schedule:${KEY_A}`);
  await tick(w.ports, config, at(900));
  w.fail.clear(); w.allClear = s.id;
  await tick(w.ports, config, at(960));
  assert.equal(w.state.status, STATUS.destroying);
  assert.deepEqual(w.state.deletion, { [KEY_A]: { date: '2027-01-08T00:15:00.000Z', claims: 1 } });
  assert.equal(w.scheduled.length, 1, 'read back, not requested again');
  assert.equal(w.state.halted, undefined, 'nothing left for the late all-clear to stop');
});

test('a stand-down after an incomplete containment says so, and a failed stand-down alert fails that run', async () => {
  const w = world();
  w.fail.add(`disable:${KEY_A}`);
  const s = await sever(w.ports, config, auto, T0);
  w.allClear = s.id; w.fail.add('alert');
  const first = await tick(w.ports, config, at(60));
  assert.equal(first.action, 'stood-down');
  assert.deepEqual(first.incomplete, ['alert stood-down']);
  w.fail.delete('alert');
  await tick(w.ports, config, at(120));
  assert.match(w.alerts.at(-1).subject, /CONTAINMENT WAS INCOMPLETE/);
  assert.doesNotMatch(w.alerts.at(-1).subject, /keys remain disabled/);
  assert.deepEqual(w.alerts.at(-1).body.leftUndone, [`disable ${KEY_A}`]);
});

test('the record is saved before a message is sent: a failed save sends nothing', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  const save = w.ports.writeState;
  w.ports.writeState = async (state) => { if (state.announced) throw new Error('save refused'); await save(state); };
  await assert.rejects(tick(w.ports, config, at(900)), /save refused/);
  assert.equal(w.notices.some((n) => n.type === 'sentinel.destroy'), false);
  w.ports.writeState = save;
  await tick(w.ports, config, at(960));
  assert.equal(w.notices.filter((n) => n.type === 'sentinel.destroy').length, 1);
});

// A store with the conditional-write behaviour the real one must have.
function memoryStore() {
  const m = { item: null, history: [] };
  m.get = async () => (m.item ? structuredClone(m.item) : null);
  m.put = async (value, expectedRev, newRev) => {
    if ((m.item?.rev ?? 0) !== expectedRev) throw new Error('ConditionalCheckFailed: the record changed since it was read');
    m.item = { rev: newRev, value: structuredClone(value) }; m.history.push(structuredClone(m.item));
  };
  return m;
}

test('versioned record: a write based on a stale read is refused, and every write is kept as history', async () => {
  const { versionedState } = await import('../src/core.mjs');
  const store = memoryStore();
  const a = versionedState(store), b = versionedState(store);
  assert.deepEqual(await a.readState(), { status: STATUS.watching });
  await b.readState();
  await a.writeState({ status: 'severed', id: 'from-a' });
  await assert.rejects(b.writeState({ status: 'severed', id: 'from-b' }), /changed since it was read/);
  assert.equal(store.item.value.id, 'from-a');
  await a.writeState({ status: 'severed', id: 'from-a', more: 1 }); // the same run may write again
  assert.deepEqual(store.history.map((h) => h.rev), [1, 2]);
  // a failed read leaves nothing to write against
  const broken = versionedState({ get: async () => { throw new Error('unavailable'); }, put: store.put });
  await assert.rejects(broken.readState(), /unavailable/);
  await assert.rejects(broken.writeState({ status: 'watching' }), /no successful read/);
});

test('two runs racing on one incident: the slower one fails and changes nothing', async () => {
  const { versionedState } = await import('../src/core.mjs');
  const store = memoryStore();
  const w1 = world(), w2 = world();
  Object.assign(w1.ports, versionedState(store)); Object.assign(w2.ports, versionedState(store));
  await sever(w1.ports, config, auto, T0);
  // run 2 reads at the deadline, then run 1 completes the same tick first
  const lateRead = w2.ports.readState;
  let release; const gate = new Promise((r) => { release = r; });
  w2.ports.readState = async () => { const s = await lateRead(); await gate; return s; };
  const slow = tick(w2.ports, config, at(900));
  await tick(w1.ports, config, at(900));
  release();
  await assert.rejects(slow, /changed since it was read/);
  assert.deepEqual(w2.scheduled, [], 'the stale run requested nothing');
  assert.deepEqual(w1.scheduled, [[KEY_A, 7]]);
  assert.equal(store.item.value.status, STATUS.destroying);
});

test('each deletion attempt is claimed in the record first; a refused claim means no request', async () => {
  const { versionedState } = await import('../src/core.mjs');
  const store = memoryStore();
  const w1 = world(), w2 = world();
  Object.assign(w1.ports, versionedState(store)); Object.assign(w2.ports, versionedState(store));
  const s = await sever(w1.ports, config, auto, T0);
  w1.fail.add(`schedule:${KEY_A}`);
  await tick(w1.ports, config, at(900));
  assert.deepEqual(store.item.value.deletion, { [KEY_A]: { date: null, claims: 1 } }, 'claimed, request failed, no date');
  // a slower retry reads the record; meanwhile another run records a late all-clear halt
  const lateRead = w2.ports.readAllClear;
  w2.ports.readAllClear = async () => { const seen = await lateRead(); w1.allClear = s.id; await tick(w1.ports, config, at(960)); return seen; };
  await assert.rejects(tick(w2.ports, config, at(960)), /changed since it was read/);
  assert.deepEqual(w2.scheduled, [], 'the losing run made no request');
  assert.ok(store.item.value.halted);
});

test('reset: needs the matching all-clear and a settled incident, changes no key, keeps the history', async () => {
  const { reset } = await import('../src/core.mjs');
  const w = world();
  const s = await sever(w.ports, config, auto, T0);
  assert.match((await reset(w.ports, config, s.id, 'x', at(10))).reason, /all-clear setting does not hold/);
  w.allClear = s.id;
  assert.match((await reset(w.ports, config, s.id, 'x', at(10))).reason, /still running/, 'a reset cannot stand in for an all-clear');
  assert.match((await reset(w.ports, config, 'other', 'x', at(10))).reason, /different incident/);
  await tick(w.ports, config, at(60));
  assert.equal(w.state.status, STATUS.stoodDown);
  const before = [w.disabled.length, w.scheduled.length];
  const r = await handle({ sentinel: 'reset', id: s.id, reason: 'drill over' }, w.ports, config, at(120));
  assert.equal(r.action, 'reset');
  assert.deepEqual([w.disabled.length, w.scheduled.length], before);
  assert.deepEqual(w.state.resetOf.resolved, {});
  assert.equal(w.state.status, STATUS.watching);
  assert.equal(w.state.resetOf.id, s.id);
  assert.deepEqual(Object.keys(w.state.resetOf.keys), [KEY_A, KEY_B]);
  assert.match(w.alerts.at(-1).subject, /closed by reset/);
  assert.equal((await reset(w.ports, config, s.id, 'x', at(130))).reason, 'nothing to reset');
});

// A destroying incident whose one request failed, then halted by a late all-clear: a claim with no date.
async function haltedWithClaim() {
  const w = world();
  const d = await sever(w.ports, config, auto, T0);
  w.fail.add(`schedule:${KEY_A}`); await tick(w.ports, config, at(900));
  w.allClear = d.id; await tick(w.ports, config, at(960));
  assert.ok(w.state.halted); assert.equal(w.state.deletion[KEY_A].claims, 1); assert.equal(w.state.deletion[KEY_A].date, null);
  return { w, id: d.id };
}

test('reset: a claimed, unconfirmed deletion keeps the incident open until it is resolved by name', async () => {
  const { reset } = await import('../src/core.mjs');
  const { w, id } = await haltedWithClaim();
  const plain = await reset(w.ports, config, id, 'checked', at(1000));
  assert.match(plain.reason, /still open/); assert.match(plain.open.join(), /claimed and never confirmed/);
  assert.equal(w.state.status, STATUS.destroying);
  // the stated outcome must be what KMS says now, and a reason is required
  assert.match((await reset(w.ports, config, id, 'short', at(1000), { resolve: { [KEY_A]: 'not-pending' } })).reason, /written reason/);
  assert.match((await reset(w.ports, config, id, 'checked the key by hand in KMS', at(1000), { resolve: { [KEY_A]: 'pending' } })).open.join(), /stated pending, but KMS says/);
  assert.match((await reset(w.ports, config, id, 'checked the key by hand in KMS', at(1000), { resolve: { 'arn:other': 'pending' } })).reason, /malformed/);
  assert.match((await reset(w.ports, config, id, 'checked the key by hand in KMS', at(1000), { resolve: { [KEY_A]: 'not-pending', [KEY_B]: 'not-pending' } })).open.join(), /nothing to resolve/);
  assert.equal(w.state.status, STATUS.destroying, 'every refusal left the record alone');
  const ok = await handle({ sentinel: 'reset', id, reason: 'checked the key by hand in KMS', resolve: { [KEY_A]: 'not-pending' } }, w.ports, config, at(1010));
  assert.equal(ok.action, 'reset');
  assert.equal(w.state.resetOf.resolved[KEY_A].stated, 'not-pending');
  assert.match(w.state.resetOf.resolved[KEY_A].was, /claimed and never confirmed/);
  assert.deepEqual(w.scheduled, [], 'the reset requested nothing');
});

test('reset: a key that cannot be read keeps the incident open, and cannot be closed over', async () => {
  const { reset } = await import('../src/core.mjs');
  const w = world();
  const s = await sever(w.ports, config, auto, T0); w.allClear = s.id; await tick(w.ports, config, at(60));
  w.fail.add(`status:${KEY_B}`);
  for (const extra of [{}, { resolve: { [KEY_B]: 'not-pending' } }]) {
    const r = await reset(w.ports, config, s.id, 'checked the key by hand in KMS', at(120), extra);
    assert.match(r.open.join(), /key unreadable/);
  }
  assert.equal(w.state.status, STATUS.stoodDown);
});

test('reset: KMS disagreeing with the record keeps the incident open', async () => {
  const { reset } = await import('../src/core.mjs');
  const w = world();
  const d = await sever(w.ports, config, auto, T0);
  await tick(w.ports, config, at(900)); w.allClear = d.id; await tick(w.ports, config, at(960));
  assert.ok(w.state.deletion[KEY_A].date);
  w.kms[KEY_B] = { pendingDeletion: true, deletionDate: '2027-02-01T00:00:00.000Z' }; // a key the record never scheduled
  assert.match((await reset(w.ports, config, d.id, 'x', at(1000))).open.join(), /no record of it here/);
  delete w.kms[KEY_B];
  w.kms[KEY_A] = { pendingDeletion: true, deletionDate: '2027-02-01T00:00:00.000Z' };
  assert.match((await reset(w.ports, config, d.id, 'x', at(1000))).open.join(), /different deletion date/);
  w.kms[KEY_A] = { pendingDeletion: false, deletionDate: null };
  assert.match((await reset(w.ports, config, d.id, 'x', at(1000))).open.join(), /KMS says it is not/);
  assert.equal(w.state.status, STATUS.destroying);
});

test('reset: an undelivered notice or alert keeps the incident open unless waived by name with a reason', async () => {
  const { reset } = await import('../src/core.mjs');
  const w = world();
  const d = await sever(w.ports, config, auto, T0);
  w.fail.add('notify:sentinel.destroy');
  await tick(w.ports, config, at(900)); w.allClear = d.id; await tick(w.ports, config, at(960));
  assert.deepEqual(w.state.todo.notices, ['destroy']);
  assert.match((await reset(w.ports, config, d.id, 'x', at(1000))).open.join(), /notices undelivered: destroy/);
  await tick(w.ports, config, at(1020));
  assert.deepEqual(w.state.todo.notices, ['destroy'], 'the refused reset did not stop the retries');
  assert.match((await reset(w.ports, config, d.id, 'x', at(1030), { waive: ['notices'] })).reason, /written reason/);
  assert.match((await reset(w.ports, config, d.id, 'the application was told by phone', at(1030), { waive: ['notices', 'alerts'] })).open.join(), /nothing to waive under alerts/);
  assert.match((await reset(w.ports, config, d.id, 'the application was told by phone', at(1030), { waive: ['disable'] })).reason, /malformed/);
  const ok = await reset(w.ports, config, d.id, 'the application was told by phone', at(1040), { waive: ['notices'] });
  assert.equal(ok.action, 'reset');
  assert.deepEqual(w.state.resetOf.waived, { notices: ['destroy'] });
});

test('reset: undone containment cannot be closed over', async () => {
  const { reset } = await import('../src/core.mjs');
  const w = world();
  w.fail.add(`disable:${KEY_B}`); w.kms[KEY_B] = { state: 'Enabled', pendingDeletion: false, deletionDate: null };
  const s = await sever(w.ports, config, auto, T0); await tick(w.ports, config, at(900)); w.allClear = s.id; await tick(w.ports, config, at(960));
  assert.equal(w.state.status, STATUS.destroying); assert.ok(w.state.deletion[KEY_A].date); assert.deepEqual(w.state.todo.disable, [KEY_B]);
  const r = await reset(w.ports, config, s.id, 'checked the key by hand in KMS', at(1000), { resolve: { [KEY_B]: 'not-pending' } });
  assert.match(r.open.join(), /disable: /);
  assert.equal(w.state.status, STATUS.destroying);
});

test('reset: a closing alert that fails is reported to the caller, and the handler fails the run', async () => {
  const w = world();
  const s = await sever(w.ports, config, auto, T0); w.allClear = s.id; await tick(w.ports, config, at(60));
  w.fail.add('alert');
  const r = await handle({ sentinel: 'reset', id: s.id, reason: 'drill over' }, w.ports, config, at(120));
  assert.equal(r.action, 'reset'); assert.match(r.incomplete[0], /closing alert not delivered/);
  assert.equal(w.state.status, STATUS.watching);
});

test('a record that says watching but still carries an incident is refused, not trusted', async () => {
  const { stateProblem } = await import('../src/core.mjs');
  assert.equal(stateProblem({ status: 'watching', seen: [], resetOf: { id: 'x', halted: 'old' } }), null);
  assert.match(stateProblem({ status: 'watching', halted: 'unresolved', todo: { alerts: ['halted'] } }), /carries incident fields/);
});
