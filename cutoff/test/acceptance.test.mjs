// Independent offline acceptance checks for the HME Sentinel cutoff.
// Written by the independent reviewer for review 1 and kept as they wrote it; only the import path is changed.
// Only the pure decision module is loaded. No SDK, network, keys, or credentials.
import test from 'node:test';
import assert from 'node:assert/strict';
import { classify, readConfig, sever, tick } from '../src/core.mjs';

const [a,b] = ['1','2'].map(n => 'arn:aws:kms:us-east-1:111122223333:key/' +
  [8,4,4,4,12].map(length => n.repeat(length)).join('-'));
const time = seconds => new Date(Date.UTC(2026,0,1) + seconds * 1000);
const trigger = { manual: false, wire: 'test', summary: 'offline' };
function config(destroy) {
  return readConfig({
    app: 'example', selfRoleName: 'example-cutoff', windowSeconds: 120,
    deletionDays: 7, eraseDelaySeconds: 86400,
    keys: [a,b].map(arn => ({ arn, onDeadline: destroy.includes(arn) ? 'destroy' : 'keep' })),
  });
}
function model(destroy = [a]) {
  const m = { config: config(destroy), state: {status:'watching'}, seq:0, clear:null,
    disabled:new Set(), pending:new Set(), alerts:[], notices:[] };
  const ports = {
    newId: () => 'incident-' + (++m.seq),
    readArmed: async () => 'armed',
    readState: async () => structuredClone(m.state),
    writeState: async state => { m.state = structuredClone(state); },
    readAllClear: async () => m.clear,
    disableKey: async key => { m.disabled.add(key); },
    scheduleKeyDeletion: async key => {
      // AWS KMS key-state table, ScheduleKeyDeletion / PendingDeletion, note 3.
      if (m.pending.has(key)) throw new Error('KMSInvalidStateException: pending deletion');
      m.pending.add(key);
    },
    alert: async subject => { m.alerts.push(subject); },
    notify: async msg => { m.notices.push(msg.type); },
  };
  m.ports = ports;
  m.sever = (s=0) => sever(ports, m.config, trigger, time(s));
  m.tick = s => tick(ports, m.config, time(s));
  return m;
}
function failOnce(ports, name, match=()=>true) {
  const normal = ports[name];
  ports[name] = async (...args) => {
    if (match(...args)) {
      ports[name] = normal;
      throw new Error('temporary service error');
    }
    return normal(...args);
  };
}
test('Baseline | A timely all-clear leaves keys disabled and unscheduled', async () => {
  const m = model();
  m.clear = (await m.sever()).id;
  await m.tick(60);
  await m.tick(180);
  assert.equal(m.state.status,'stood-down');
  assert.equal(m.disabled.size,2);
  assert.equal(m.pending.size,0);
});
test('Baseline | The deadline schedules only the selected key', async () => {
  const m = model();
  await m.sever();
  await m.tick(120);
  assert.deepEqual([...m.pending],[a]);
});
test('A1 | Retry an incomplete disable without moving the deadline', async () => {
  const m = model();
  failOnce(m.ports,'disableKey',key=>key===b);
  const first = await m.sever();
  await m.sever(20);
  await m.tick(60);
  assert.equal(m.state.deadline,first.deadline);
  assert.equal(m.disabled.has(b),true,'A keep key still has no successful disable');
});
test('A2 | A partial scheduling retry converges after recovery', async () => {
  const m = model([a,b]);
  failOnce(m.ports,'scheduleKeyDeletion',key=>key===b);
  await m.sever();
  await m.tick(120);
  assert.equal(m.pending.size,1);
  await m.tick(180);
  await m.tick(240);
  assert.equal(m.pending.size,2);
  assert.equal(m.notices.filter(t=>t==='sentinel.destroy').length,1,'Both pending, no completion notice');
});
test('A3 | A stand-down must not imply safety with a pending deletion', async () => {
  const m = model([a,b]);
  failOnce(m.ports,'scheduleKeyDeletion',key=>key===b);
  const first = await m.sever();
  await m.tick(120);
  assert.equal(m.pending.size,1);
  m.clear = first.id;
  await m.tick(180);
  assert.notEqual(m.state.status,'stood-down','One key is still pending deletion');
});
test('A4 | A sever-only policy never issues an erase instruction', async () => {
  const m = model([]);
  await m.sever();
  await m.tick(120);
  assert.equal(m.pending.size,0);
  assert.equal(m.notices.includes('sentinel.destroy'),false,'Unexpected destroy notice');
});
test('A5 | A transient alert outage is surfaced or retried before expiry', async () => {
  const m = model();
  failOnce(m.ports,'alert');
  try { await m.sever(); } catch { return; } // failed invocation is observable
  await m.tick(60);
  assert.ok(m.alerts.some(s=>s.includes(m.state.id)),'No successful incident alert');
});
test('A6 | An unreadable state must not replace an existing incident', async () => {
  const m = model();
  const first = await m.sever();
  failOnce(m.ports,'readState');
  await m.sever(40).catch(()=>{}); // explicit failure is acceptable if original record survives
  assert.deepEqual([m.state.id,m.state.deadline],[first.id,first.deadline]);
});
test('A7 | A deployment change cannot expand an active deletion list', async () => {
  const m = model([a]);
  await m.sever();
  m.config = config([a,b]);
  await m.tick(120);
  assert.equal(m.pending.has(b),false,'Newly added key inherited the old deadline');
});
test('A8 | An incomplete CloudTrail envelope is ignored', () => {
  const event = { 'detail-type':'AWS API Call via CloudTrail', detail:{} };
  assert.equal(classify(event,config([])).kind,'ignore');
});
test('A9 | Unavailable armed setting raises an error without mutating keys', async () => {
  const m = model();
  failOnce(m.ports,'readArmed');
  await assert.rejects(m.sever(),/temporary service error/);
  assert.equal(m.disabled.size,0);
  assert.equal(m.state.status,'watching');
});
test('A10 | Another delivery of the same event after stand-down is not a new incident', async () => {
  const m = model();
  const event = {...trigger,eventId:'same-delivery'};
  const original = await sever(m.ports,m.config,event,time(0));
  m.clear=original.id;
  await m.tick(60);
  await sever(m.ports,m.config,event,time(90));
  assert.equal(m.state.id,original.id,'Duplicate delivery created a new incident');
});
