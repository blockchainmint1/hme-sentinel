import test from 'node:test';
import assert from 'node:assert/strict';
import { STATUS, classify, configFromEnv, handle, readConfig, sever, tick } from '../src/core.mjs';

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
    disabled: [], deactivated: [], paused: [], scheduled: [], alerts: [], notices: [], fail: new Set(), n: 0,
  };
  const guard = (label) => { if (w.fail.has(label)) throw new Error(`${label} refused`); };
  w.ports = {
    newId: () => `id${++w.n}`,
    readState: async () => structuredClone(w.state),
    writeState: async (s) => { guard('writeState'); w.state = structuredClone(s); },
    readArmed: async () => w.armed,
    readAllClear: async () => w.allClear,
    disableKey: async (arn) => { guard(`disable:${arn}`); w.disabled.push(arn); },
    deactivateAccessKeys: async (u) => { guard('deactivate'); w.deactivated.push(u); },
    setPause: async (n) => { guard('pause'); w.paused.push(n); },
    scheduleKeyDeletion: async (arn, days) => { guard(`schedule:${arn}`); w.scheduled.push([arn, days]); },
    alert: async (subject, body) => { guard('alert'); w.alerts.push({ subject, body }); },
    notify: async (m) => { guard('notify'); w.notices.push(m); },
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

test('one failing step does not stop the others, and is reported', async () => {
  const w = world();
  w.fail.add(`disable:${KEY_A}`).add('deactivate');
  const r = await sever(w.ports, config, auto, T0);
  assert.equal(r.action, 'severed');
  assert.deepEqual(w.disabled, [KEY_B]);
  assert.deepEqual(w.paused, ['/demo/pause']);
  assert.equal(r.errors.length, 2);
  assert.match(w.alerts[0].subject, /WITH ERRORS/);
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

test('at the deadline only keys marked destroy are scheduled for deletion', async () => {
  const w = world();
  const s = await sever(w.ports, config, auto, T0);
  const r = await tick(w.ports, config, at(900));
  assert.equal(r.action, 'destroying');
  assert.deepEqual(w.scheduled, [[KEY_A, 7]]);
  assert.equal(w.state.status, STATUS.destroying);
  assert.equal(w.state.eraseAfter, '2027-01-02T00:15:00.000Z');
  assert.deepEqual(w.notices.at(-1), { type: 'sentinel.destroy', app: 'demo', id: s.id, at: '2027-01-01T00:15:00.000Z', eraseAfter: '2027-01-02T00:15:00.000Z' });
  // later ticks are quiet
  assert.equal((await tick(w.ports, config, at(960))).action, 'none');
  assert.equal(w.scheduled.length, 1);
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

test('a failed deletion keeps the cutoff severed and is retried on the next tick', async () => {
  const w = world();
  await sever(w.ports, config, auto, T0);
  w.fail.add(`schedule:${KEY_A}`);
  assert.equal((await tick(w.ports, config, at(900))).action, 'retry');
  assert.equal(w.state.status, STATUS.severed);
  w.fail.clear();
  assert.equal((await tick(w.ports, config, at(960))).action, 'destroying');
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

test('unreadable state does not stop a cut', async () => {
  const w = world({ readState: async () => { throw new Error('bad json'); } });
  const r = await sever(w.ports, config, auto, T0);
  assert.equal(r.action, 'severed');
  assert.deepEqual(w.disabled, [KEY_A, KEY_B]);
  assert.match(r.errors[0], /read state: bad json/);
  assert.equal(w.state.status, STATUS.severed);
});

test('changes to the cutoff\'s own settings are reported and never cut', async () => {
  const put = (name, arn = 'arn:aws:sts::111122223333:assumed-role/Admin/me') => ({ source: 'aws.ssm', 'detail-type': 'AWS API Call via CloudTrail', detail: { eventSource: 'ssm.amazonaws.com', eventName: 'PutParameter', requestParameters: { name }, userIdentity: { arn } } });
  assert.equal(classify(put('/sentinel/demo/armed'), config).kind, 'report');
  assert.equal(classify(put('/sentinel/demo/all-clear'), config).kind, 'report');
  assert.equal(classify(put('/sentinel/other/armed'), config).kind, 'ignore');
  assert.equal(classify(put('/unrelated'), config).kind, 'ignore');
  assert.equal(classify(put('/sentinel/demo/state', 'arn:aws:sts::111122223333:assumed-role/hme-sentinel-demo-cutoff/x'), config).kind, 'ignore');
  const w = world();
  const r = await handle(put('/sentinel/demo/armed'), w.ports, config, T0);
  assert.equal(r.action, 'reported');
  assert.deepEqual(w.disabled, []);
  assert.match(w.alerts[0].subject, /setting changed/);
});

test('tampering with the cutoff itself is a tripwire', () => {
  const call = (eventSource, eventName) => ({ source: 'aws.lambda', 'detail-type': 'AWS API Call via CloudTrail', detail: { eventSource, eventName, userIdentity: { arn: 'arn:aws:iam::111122223333:user/x' } } });
  assert.equal(classify(call('lambda.amazonaws.com', 'UpdateFunctionCode20150331v2'), config).kind, 'sever');
  assert.equal(classify(call('events.amazonaws.com', 'DisableRule'), config).kind, 'sever');
  assert.equal(classify(call('iam.amazonaws.com', 'PutRolePolicy'), config).kind, 'sever');
});

test('classify: tick, manual, tripwires, own actions and unknown shapes', () => {
  assert.deepEqual(classify({ sentinel: 'tick' }, config), { kind: 'tick' });
  assert.equal(classify({ sentinel: 'sever', reason: 'drill' }, config).trigger.manual, true);
  const call = (arn) => ({ source: 'aws.kms', 'detail-type': 'AWS API Call via CloudTrail', detail: { eventSource: 'kms.amazonaws.com', eventName: 'Decrypt', eventID: 'e1', userIdentity: { arn } } });
  const foreign = classify(call('arn:aws:iam::111122223333:user/someone'), config);
  assert.equal(foreign.kind, 'sever');
  assert.equal(foreign.trigger.manual, false);
  assert.match(foreign.trigger.summary, /Decrypt by arn:aws:iam::111122223333:user\/someone/);
  assert.equal(classify(call('arn:aws:sts::111122223333:assumed-role/hme-sentinel-demo-cutoff/hme-sentinel-demo-cutoff'), config).kind, 'ignore');
  assert.equal(classify({ source: 'aws.guardduty', 'detail-type': 'GuardDuty Finding', detail: { type: 'X', severity: 8 } }, config).kind, 'sever');
  const alarm = (value) => ({ source: 'aws.cloudwatch', 'detail-type': 'CloudWatch Alarm State Change', detail: { alarmName: 'a', state: { value } } });
  assert.equal(classify(alarm('ALARM'), config).kind, 'sever');
  assert.equal(classify(alarm('OK'), config).kind, 'ignore');
  for (const junk of [null, 'x', {}, { source: 'aws.s3' }, { sentinel: 'destroy' }, { sentinel: 'all-clear' }]) {
    assert.equal(classify(junk, config).kind, 'ignore');
  }
});

test('handle routes an event end to end', async () => {
  const w = world();
  const r = await handle({ source: 'aws.guardduty', 'detail-type': 'GuardDuty Finding', detail: { type: 'X', severity: 8 } }, w.ports, config, T0);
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
