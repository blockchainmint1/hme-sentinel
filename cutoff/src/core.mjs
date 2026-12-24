// HME Sentinel cutoff: the decision logic, with every outside effect behind `ports`.
//
// Tier one (sever): disable the listed KMS keys, deactivate the application's AWS
// access keys, set the pause switches, alert. Reversible, by an administrator only.
// Tier two (destroy): if no all-clear names this exact cutoff before its deadline,
// schedule deletion of the keys marked `destroy` and tell the application.
//
// Every step of an incident is recorded in the state as work still to do, and every tick
// retries what is unfinished without moving the deadline. The set of keys that may be
// deleted is fixed when the incident starts. Deletion is recorded as begun before the
// first request is made, and from then on the incident can never read as stood down.
//
// Nothing here can enable a key, clear a pause, read a secret or sign anything.

export const STATUS = Object.freeze({
  watching: 'watching',
  severed: 'severed',
  stoodDown: 'stood-down',
  destroying: 'destroying',
});

const MIN_WINDOW_SECONDS = 60;
const MIN_DELETION_DAYS = 7; // the AWS minimum
const MAX_DELETION_DAYS = 30;

/** Validate and freeze a deployment configuration. Throws on anything unexpected. */
export function readConfig(raw) {
  const fail = (m) => { throw new Error(`sentinel config: ${m}`); };
  if (!raw || typeof raw !== 'object') fail('missing');
  const app = raw.app;
  if (typeof app !== 'string' || !/^[a-z][a-z0-9-]{1,30}$/.test(app)) fail('app must be a short lowercase name');
  if (!Array.isArray(raw.keys) || raw.keys.length === 0) fail('keys must list at least one key');
  const seen = new Set();
  const keys = raw.keys.map((k) => {
    if (!k || typeof k.arn !== 'string' || !/^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key\/[0-9a-f-]{36}$/.test(k.arn)) fail('each key needs a full KMS key ARN (not an alias)');
    if (k.onDeadline !== 'keep' && k.onDeadline !== 'destroy') fail(`key ${k.arn}: onDeadline must be "keep" or "destroy"`);
    if (seen.has(k.arn)) fail(`key ${k.arn} listed twice`);
    seen.add(k.arn);
    return Object.freeze({ arn: k.arn, onDeadline: k.onDeadline });
  });
  const strings = (v, name) => {
    if (v === undefined) return Object.freeze([]);
    if (!Array.isArray(v) || v.some((s) => typeof s !== 'string' || s === '')) fail(`${name} must be a list of names`);
    return Object.freeze([...v]);
  };
  const windowSeconds = raw.windowSeconds;
  if (!Number.isInteger(windowSeconds) || windowSeconds < MIN_WINDOW_SECONDS) fail(`windowSeconds must be a whole number of at least ${MIN_WINDOW_SECONDS}`);
  const deletionDays = raw.deletionDays;
  if (!Number.isInteger(deletionDays) || deletionDays < MIN_DELETION_DAYS || deletionDays > MAX_DELETION_DAYS) fail(`deletionDays must be ${MIN_DELETION_DAYS} to ${MAX_DELETION_DAYS}`);
  const eraseDelaySeconds = raw.eraseDelaySeconds;
  if (!Number.isInteger(eraseDelaySeconds) || eraseDelaySeconds < 0) fail('eraseDelaySeconds must be a whole number');
  if (typeof raw.selfRoleName !== 'string' || !/^[\w+=,.@-]{1,64}$/.test(raw.selfRoleName)) fail('selfRoleName is required');
  // Every key must be in one account: the cutoff's own role is identified by that account.
  const [, partition, , , account] = keys[0].arn.split(':');
  if (keys.some((k) => k.arn.split(':')[4] !== account)) fail('all keys must be in one account');
  return Object.freeze({
    app,
    keys: Object.freeze(keys),
    callerUsers: strings(raw.callerUsers, 'callerUsers'),
    pauseParameters: strings(raw.pauseParameters, 'pauseParameters'),
    windowSeconds,
    deletionDays,
    eraseDelaySeconds,
    selfRoleName: raw.selfRoleName,
    selfRoleArn: `arn:${partition}:iam::${account}:role/${raw.selfRoleName}`,
  });
}

/** Build the configuration from the function's environment (set by the install template). */
export function configFromEnv(env) {
  const list = (v) => String(v ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  const all = list(env.SENTINEL_KEYS);
  const destroy = new Set(list(env.SENTINEL_DESTROY_KEYS));
  for (const arn of destroy) if (!all.includes(arn)) throw new Error(`sentinel config: destroy key ${arn} is not in the key list`);
  return readConfig({
    app: env.SENTINEL_APP,
    keys: all.map((arn) => ({ arn, onDeadline: destroy.has(arn) ? 'destroy' : 'keep' })),
    callerUsers: list(env.SENTINEL_CALLER_USER),
    pauseParameters: list(env.SENTINEL_PAUSE_PARAMETER),
    windowSeconds: Number(env.SENTINEL_WINDOW_SECONDS),
    deletionDays: Number(env.SENTINEL_DELETION_DAYS),
    eraseDelaySeconds: Number(env.SENTINEL_ERASE_DELAY_SECONDS),
    selfRoleName: env.SENTINEL_SELF_ROLE_NAME,
  });
}

class ClaimRefused extends Error { constructor(cause) { super('claim refused'); this.cause = cause; } }
const MAX_SEEN = 40;
const LATE_CLEAR = 'all-clear arrived after deletion began';
const msg = (e) => (e instanceof Error ? e.message : String(e)).slice(0, 200);
const sameSet = (x, y) => x.length === y.length && [...x].sort().join('\n') === [...y].sort().join('\n');
const destroySet = (config) => config.keys.filter((k) => k.onDeadline === 'destroy').map((k) => k.arn);
const time = (v) => (typeof v === 'string' && Number.isFinite(Date.parse(v)) ? Date.parse(v) : NaN);

/** Returns why a stored state cannot be trusted, or null. An untrusted state halts everything destructive. */
export function stateProblem(state) {
  if (!state || typeof state !== 'object') return 'not an object';
  if (!Object.values(STATUS).includes(state.status)) return 'unknown status';
  if (state.seen !== undefined && (!Array.isArray(state.seen) || state.seen.some((s) => typeof s !== 'string'))) return 'bad event history';
  if (state.status === STATUS.watching) {
    // Watching means no incident: a record that says watching and still carries one is contradictory.
    const stray = Object.keys(state).filter((k) => !['status', 'seen', 'resetOf'].includes(k));
    return stray.length ? `watching, but carries incident fields (${stray.join(', ')})` : null;
  }
  if (typeof state.id !== 'string' || !/^[\w-]{1,64}$/.test(state.id)) return 'bad incident id';
  if (!(time(state.at) < time(state.deadline))) return 'bad or disordered times';
  const lists = [state.keys, state.destroy, state.todo?.disable, state.todo?.users, state.todo?.pause, state.todo?.notices, state.todo?.alerts];
  if (lists.some((l) => !Array.isArray(l) || l.some((s) => typeof s !== 'string'))) return 'bad work lists';
  if (state.destroy.some((arn) => !state.keys.includes(arn))) return 'deletion set is not within the key list';
  if (state.status === STATUS.destroying) {
    if (!state.deletion || typeof state.deletion !== 'object') return 'no deletion record';
    if (!sameSet(Object.keys(state.deletion), state.destroy)) return 'deletion record does not match the deletion set';
  }
  return null;
}

const unfinished = (state) => {
  const t = state.todo;
  const out = [...t.disable.map((a) => `disable ${a}`), ...t.users.map((u) => `deactivate ${u}`), ...t.pause.map((p) => `pause ${p}`),
    ...t.notices.map((n) => `notice ${n}`), ...t.alerts.map((a) => `alert ${a}`)];
  if (state.status === STATUS.destroying) for (const [arn, d] of Object.entries(state.deletion)) if (!d.date) out.push(`schedule deletion ${arn}`);
  if (state.halted) out.push(`halted: ${state.halted}`);
  return out;
};

function alertText(kind, state, config) {
  const id = state.id;
  const left = unfinished(state).filter((u) => !u.startsWith('alert '));
  const body = { id, deadline: state.deadline, trigger: state.trigger, unfinished: left, errors: state.errors ?? [] };
  if (kind === 'severed') return [`[${config.app}] SEVERED ${left.length ? 'INCOMPLETE ' : ''}- all-clear id ${id} before ${state.deadline}`, body];
  if (kind === 'stood-down') {
    const undone = state.leftUndone ?? [];
    // Never claim a containment that did not complete.
    const tail = undone.length ? `CONTAINMENT WAS INCOMPLETE (${undone.length} step(s) never confirmed), check every key and login by hand` : 'keys remain disabled until restored by hand';
    return [`[${config.app}] all-clear accepted for ${id}; nothing was scheduled for deletion; ${tail}`, { ...body, leftUndone: undone }];
  }
  if (kind === 'expired') return [`[${config.app}] window passed for ${id}; nothing is marked for deletion; keys remain disabled`, body];
  if (kind === 'halted') return [`[${config.app}] HALTED ${id}: ${state.halted}. No new deletion will be requested. Check every key by hand`, { ...body, deletion: state.deletion ?? null }];
  if (kind === 'late-clear') return [`[${config.app}] all-clear for ${id} came after deletion began: NOT stood down. Cancel each pending deletion by hand`, { ...body, deletion: state.deletion }];
  if (kind === 'destroy') return [`[${config.app}] DESTROY ${id}: ${Object.keys(state.deletion).length} key(s) pending deletion`, { ...body, deletion: state.deletion, eraseAfter: state.eraseAfter }];
  return [`[${config.app}] ${kind} ${id}`, body];
}

const configMatches = (state, config) => sameSet(state.keys, config.keys.map((k) => k.arn)) && sameSet(state.destroy, destroySet(config));

/**
 * Try everything still owed. Mutates `state`; returns true if anything changed.
 * With `persist`, the record is saved before any message is sent, so a message is never
 * sent for a step the record does not know about. Delivery is still at least once: a
 * message can repeat if the save after sending fails. Each carries the incident id.
 */
async function work(ports, config, state, persist = true) {
  const t = state.todo;
  const errors = [];
  let changed = false;
  const drain = async (list, label, fn) => {
    for (const item of [...list]) {
      try { await fn(item); list.splice(list.indexOf(item), 1); changed = true; }
      catch (e) { errors.push(`${label} ${item}: ${msg(e)}`); }
    }
  };
  // Keys first: once they are disabled nothing sealed can be opened and nothing can be signed.
  await drain(t.disable, 'disable', (arn) => ports.disableKey(arn));
  await drain(t.users, 'deactivate access keys of', (u) => ports.deactivateAccessKeys(u));
  await drain(t.pause, 'pause', (n) => ports.setPause(n));

  if (state.status === STATUS.destroying) {
    for (const [arn, d] of Object.entries(state.deletion)) {
      if (d.date) continue;
      try {
        // Ask KMS first, halted or not: a request that succeeded but was never recorded must be found.
        const seen = ports.keyStatus ? await ports.keyStatus(arn) : null;
        if (seen?.pendingDeletion) { d.date = seen.deletionDate ?? 'pending'; changed = true; continue; }
        // A new request only if nothing has halted the incident and the key is still marked for it today.
        if (state.halted) continue;
        if (!configMatches(state, config)) { state.halted = 'configuration changed since the cut'; t.alerts.push('halted'); changed = true; continue; }
        // Claim the attempt in the record first. The store refuses the claim if anything else has
        // written since this run read the record (a halt, a reset, another run's claim), and then
        // no request is made. A claim with no date afterwards means "possibly in flight": the next
        // run asks KMS before it claims again.
        d.claims = (d.claims ?? 0) + 1;
        try { await ports.writeState(state); } catch (e) { throw new ClaimRefused(e); }
        changed = true;
        d.date = (await ports.scheduleKeyDeletion(arn, config.deletionDays)) ?? 'pending';
      } catch (e) {
        if (e instanceof ClaimRefused) throw e.cause;
        errors.push(`schedule deletion ${arn}: ${msg(e)}`);
      }
    }
    if (Object.values(state.deletion).every((d) => d.date)) {
      if (!state.announced) { state.announced = true; t.notices.push('destroy'); t.alerts.push('destroy'); changed = true; }
      // A late all-clear has nothing left to stop once every key has a date.
      if (state.halted === LATE_CLEAR) { delete state.halted; changed = true; }
    }
  }
  if (persist && changed && (t.notices.length || t.alerts.length)) await ports.writeState(state);
  await drain(t.notices, 'notice', (kind) => ports.notify(kind === 'destroy'
    ? { type: 'sentinel.destroy', app: config.app, id: state.id, at: state.destroyAt, eraseAfter: state.eraseAfter }
    : { type: 'sentinel.sever', app: config.app, id: state.id, at: state.at, deadline: state.deadline }));
  await drain(t.alerts, 'alert', (kind) => ports.alert(...alertText(kind, state, config)));
  if (errors.length || state.errors?.length) { state.errors = errors.slice(0, 5); changed = true; }
  return changed;
}

const result = (action, state, extra = {}) => {
  const left = state?.todo ? unfinished(state) : [];
  return { action, id: state?.id, ...extra, ...(left.length ? { incomplete: left } : {}) };
};

/** The first tripwire wins: a later one never moves the deadline or replaces the incident. */
export async function sever(ports, config, trigger, now) {
  // Armed is read before anything is touched: if it cannot be read the run fails and is retried.
  if (!trigger.manual) {
    const armed = await ports.readArmed();
    if (armed !== 'armed') {
      await ports.alert(`[${config.app}] tripwire while DISARMED, nothing cut`, { trigger, armed });
      return { action: 'none', reason: 'disarmed' };
    }
  }
  let state, problem = null;
  try { state = await ports.readState(); problem = stateProblem(state); }
  catch (e) { problem = `unreadable: ${msg(e)}`; }
  if (problem) {
    // Contain anyway: disabling is reversible. But never write over a record that could not be
    // read, and start no countdown on it. The run fails, so it is retried and the alarm fires.
    const errors = [];
    const attempt = async (label, fn) => { try { await fn(); } catch (e) { errors.push(`${label}: ${msg(e)}`); } };
    for (const key of config.keys) await attempt(`disable ${key.arn}`, () => ports.disableKey(key.arn));
    for (const user of config.callerUsers) await attempt(`deactivate access keys of ${user}`, () => ports.deactivateAccessKeys(user));
    for (const name of config.pauseParameters) await attempt(`pause ${name}`, () => ports.setPause(name));
    await attempt('alert', () => ports.alert(`[${config.app}] TRIPWIRE, STATE ${problem.slice(0, 40)}: containment attempted, no countdown started`, { trigger, problem, errors }));
    throw new Error(`sentinel state ${problem}; containment attempted, incident record left untouched`);
  }

  const seen = state.seen ?? [];
  if (trigger.eventId && seen.includes(trigger.eventId)) return { action: 'none', reason: 'event already handled', id: state.id };
  const active = state.status === STATUS.severed || (state.status === STATUS.destroying && unfinished(state).length > 0);
  if (active) {
    // Remember the event, so a late second delivery after a stand-down is not a new incident.
    if (trigger.eventId) await ports.writeState({ ...state, seen: [trigger.eventId, ...seen].slice(0, MAX_SEEN) }).catch(() => {});
    return { action: 'none', reason: `already ${state.status}`, id: state.id };
  }
  // After a stand-down or a finished destroy a genuinely new tripwire cuts again: if someone
  // restored the keys without resetting the state, ignoring it would leave them unguarded.

  const next = {
    status: STATUS.severed,
    id: ports.newId(),
    at: now.toISOString(),
    deadline: new Date(now.getTime() + config.windowSeconds * 1000).toISOString(),
    trigger,
    previous: state.id ?? null,
    keys: config.keys.map((k) => k.arn),
    destroy: destroySet(config), // fixed now; a later configuration change cannot add to it
    todo: { disable: config.keys.map((k) => k.arn), users: [...config.callerUsers], pause: [...config.pauseParameters], notices: ['sever'], alerts: ['severed'] },
    seen: [...(trigger.eventId ? [trigger.eventId] : []), ...seen].slice(0, MAX_SEEN),
    errors: [],
  };
  // Containment before the record, for speed; then the record before any message that names it.
  const hold = { notices: next.todo.notices, alerts: next.todo.alerts };
  next.todo.notices = []; next.todo.alerts = [];
  await work(ports, config, next, false);
  next.todo.notices = hold.notices; next.todo.alerts = hold.alerts;
  try { await ports.writeState(next); }
  catch (e) {
    await ports.alert(`[${config.app}] SEVERED BUT NOT RECORDED: no countdown is running`, { trigger, error: msg(e), unfinished: unfinished(next) }).catch(() => {});
    throw e;
  }
  if (await work(ports, config, next)) await ports.writeState(next);
  return result('severed', next, { deadline: next.deadline, errors: next.errors });
}

/** Run on every tick. Retries unfinished work, then moves the incident on if it is time. */
export async function tick(ports, config, now) {
  const state = await ports.readState();
  const problem = stateProblem(state);
  if (problem) throw new Error(`sentinel state ${problem}; no deletion will be requested until an administrator repairs it`);
  const save = async (changed) => { if (changed) await ports.writeState(state); };
  if (state.status === STATUS.watching) return { action: 'none', reason: state.status };
  if (state.status === STATUS.stoodDown) {
    if (state.todo.alerts.length === 0) return { action: 'none', reason: state.status };
    await work(ports, config, state).then(save); // only the stand-down alert can still be owed
    return result('none', state, { reason: state.status });
  }
  const allClear = await ports.readAllClear();
  let changed = false;
  if (state.status === STATUS.destroying && allClear === state.id && !state.lateClear) {
    // Too late to stand down, but it does stop any deletion not yet requested. Decided before any retry.
    state.lateClear = true; changed = true;
    if (Object.values(state.deletion).some((d) => !d.date) && !state.halted) state.halted = LATE_CLEAR;
    state.todo.alerts.push('late-clear');
  }
  if (await work(ports, config, state)) changed = true;

  if (state.status === STATUS.destroying) {
    await save(changed);
    return result('destroying', state, { deletion: state.deletion, eraseAfter: state.eraseAfter });
  }

  // status: severed. Deletion has not begun, by construction, so an all-clear is safe to accept.
  if (allClear === state.id) {
    state.status = STATUS.stoodDown; state.stoodDownAt = now.toISOString();
    state.leftUndone = unfinished(state).filter((u) => !u.startsWith('alert '));
    state.todo = { disable: [], users: [], pause: [], notices: [], alerts: ['stood-down'] }; // an administrator has taken over
    await ports.writeState(state);
    await work(ports, config, state).then(save);
    return result('stood-down', state);
  }
  if (state.halted || state.expired || now.getTime() < Date.parse(state.deadline)) {
    await save(changed);
    return result('none', state, { reason: state.halted ? 'halted' : state.expired ? 'window passed' : 'waiting' });
  }

  // The deadline. Nothing destructive unless today's configuration is the one the incident began under.
  if (!configMatches(state, config)) {
    state.halted = 'configuration changed since the cut'; state.todo.alerts.push('halted');
  } else if (state.destroy.length === 0) {
    state.expired = true; state.todo.alerts.push('expired'); // sever-only: no deletion, no erase notice
  } else {
    // Record that deletion has begun before the first request, so nothing can stand this down afterwards.
    state.status = STATUS.destroying; state.destroyAt = now.toISOString();
    state.eraseAfter = new Date(now.getTime() + config.eraseDelaySeconds * 1000).toISOString();
    state.deletion = Object.fromEntries(state.destroy.map((arn) => [arn, { date: null }]));
  }
  await ports.writeState(state);
  await work(ports, config, state).then(save);
  if (state.status === STATUS.destroying) return result('destroying', state, { deletion: state.deletion, eraseAfter: state.eraseAfter });
  return result('none', state, { reason: state.halted ? 'halted' : 'window passed' });
}

/**
 * The incident record as a versioned store. `store.get()` returns `{ rev, value }` or null;
 * `store.put(value, expectedRev, newRev)` must fail unless the stored revision is still
 * `expectedRev` (0 meaning "no record yet"). A write based on a stale read is therefore
 * refused by the store itself, whatever else is running.
 */
export function versionedState(store) {
  let rev = null; // revision of the last successful read or write in this run
  return {
    async readState() {
      rev = null; // a failed read must not leave an old revision to write against
      const found = await store.get();
      rev = found ? found.rev : 0;
      return found ? found.value : { status: STATUS.watching };
    },
    async writeState(state) {
      if (rev === null) throw new Error('sentinel state: no successful read to write against');
      await store.put(state, rev, rev + 1);
      rev += 1;
    },
  };
}

const TRAIL_SOURCES = new Set(['kms.amazonaws.com', 'iam.amazonaws.com', 'ssm.amazonaws.com', 'lambda.amazonaws.com', 'events.amazonaws.com', 'dynamodb.amazonaws.com', 'monitoring.amazonaws.com']);
const SETTING_WRITES = new Set(['PutParameter', 'DeleteParameter', 'DeleteParameters']);

/**
 * Turn an incoming event into a decision: tick, sever (with a short description of the
 * tripwire), report, or ignore. Anything incomplete or unexpected is ignored, never treated
 * as a tripwire, so a malformed event cannot take the service down.
 */
export function classify(event, config) {
  if (!event || typeof event !== 'object') return { kind: 'ignore', why: 'not an event' };
  if (event.sentinel === 'tick') return { kind: 'tick' };
  if (event.sentinel === 'reset') return { kind: 'reset', request: { id: event.id, reason: event.reason, resolve: event.resolve, waive: event.waive } };
  if (event.sentinel === 'sever') {
    const reason = typeof event.reason === 'string' ? event.reason.slice(0, 200) : '';
    return { kind: 'sever', trigger: { manual: true, wire: 'manual', summary: reason || 'manual' } };
  }
  const str = (v) => (typeof v === 'string' && v !== '' ? v : null);
  const detail = event.detail && typeof event.detail === 'object' ? event.detail : {};
  if (event['detail-type'] === 'AWS API Call via CloudTrail') {
    const eventSource = str(detail.eventSource), eventName = str(detail.eventName), eventId = str(detail.eventID);
    const who = detail.userIdentity && typeof detail.userIdentity === 'object' ? detail.userIdentity : null;
    if (!eventSource || !eventName || !eventId || !who || !str(who.type)) return { kind: 'ignore', why: 'incomplete CloudTrail record' };
    if (!TRAIL_SOURCES.has(eventSource)) return { kind: 'ignore', why: 'unexpected service' };
    // Our own actions: the exact role, in the keys' account, as the session's issuer.
    if (who.type === 'AssumedRole' && who.sessionContext?.sessionIssuer?.arn === config.selfRoleArn) return { kind: 'ignore', why: 'own action' };
    const actor = str(who.arn) ?? str(who.principalId) ?? who.type;
    if (eventSource === 'ssm.amazonaws.com') {
      // Arming, disarming and the all-clear are an administrator's proper acts: report, never cut.
      if (!SETTING_WRITES.has(eventName)) return { kind: 'ignore', why: 'not a setting write' };
      const one = str(detail.requestParameters?.name);
      const many = Array.isArray(detail.requestParameters?.names) ? detail.requestParameters.names.filter(str) : [];
      const ours = [...(one ? [one] : []), ...many].filter((n) => n.startsWith(`/sentinel/${config.app}/`));
      if (ours.length === 0) return { kind: 'ignore', why: 'not our setting' };
      return { kind: 'report', summary: `${eventName} ${ours.join(', ')} by ${actor}`.slice(0, 300) };
    }
    return { kind: 'sever', trigger: { manual: false, wire: 'api-call', summary: `${eventSource} ${eventName} by ${actor}`.slice(0, 300), eventId } };
  }
  if (event.source === 'aws.guardduty' && event['detail-type'] === 'GuardDuty Finding') {
    if (!str(detail.id) || !str(detail.type)) return { kind: 'ignore', why: 'incomplete finding' };
    return { kind: 'sever', trigger: { manual: false, wire: 'guardduty', summary: `${detail.type} severity ${detail.severity ?? '?'}`.slice(0, 300), eventId: detail.id } };
  }
  if (event.source === 'aws.cloudwatch' && event['detail-type'] === 'CloudWatch Alarm State Change') {
    if (!str(detail.alarmName) || !str(event.id)) return { kind: 'ignore', why: 'incomplete alarm event' };
    if (detail.state?.value !== 'ALARM') return { kind: 'ignore', why: 'alarm not in ALARM' };
    return { kind: 'sever', trigger: { manual: false, wire: 'alarm', summary: `alarm ${detail.alarmName}`.slice(0, 300), eventId: event.id } };
  }
  return { kind: 'ignore', why: 'unrecognised event' };
}

/**
 * Close an incident and return to watching, keeping the record's revision chain and the event
 * history. For an administrator, after checking every key by hand. It touches no key.
 *
 * It needs two separate acts: the all-clear setting must hold the incident id, and the function
 * must be invoked with the same id. Beyond that, an ordinary reset closes only an incident with
 * nothing left open:
 *   - not while a countdown is running or deletion requests are still being made;
 *   - every step done: no key still to disable, no login still to deactivate, no pause still to
 *     set, no notice or alert still to deliver;
 *   - every key read back from KMS, successfully, and agreeing with the record: a recorded
 *     deletion date is the date KMS holds, and no other key is pending deletion;
 *   - no deletion request that was claimed and never confirmed.
 *
 * Two things can be closed over, each only by naming it, with a written reason, all recorded:
 *   - `resolve: { "<key arn>": "pending" | "not-pending" }` for a key whose record and KMS
 *     disagree, or whose claimed request was never confirmed. The stated outcome must be what
 *     KMS says at this moment, so a wrong or stale statement is refused.
 *   - `waive: ["notices" | "alerts"]` for messages that cannot be delivered.
 * Undone containment (disable, deactivate, pause) and an unreadable key cannot be closed over.
 */
export async function reset(ports, config, id, reason, now, request = {}) {
  const state = await ports.readState();
  const problem = stateProblem(state);
  if (problem) throw new Error(`sentinel state ${problem}; a reset cannot be recorded against it`);
  if (state.status === STATUS.watching) return { action: 'none', reason: 'nothing to reset' };
  const refuse = (why, extra = {}) => ({ action: 'none', reason: `reset refused: ${why}`, id: state.id, ...extra });
  if (typeof id !== 'string' || id !== state.id) return { action: 'none', reason: 'reset names a different incident', id: state.id };
  if ((await ports.readAllClear()) !== state.id) return refuse('the all-clear setting does not hold this incident id');
  const settled = state.status === STATUS.stoodDown
    || (state.status === STATUS.severed && (state.halted || state.expired))
    || (state.status === STATUS.destroying && (state.halted || Object.values(state.deletion).every((d) => d.date)));
  if (!settled) return refuse('this incident is still running');

  const resolve = request.resolve ?? {}, waive = request.waive ?? [];
  const wellFormed = resolve && typeof resolve === 'object' && !Array.isArray(resolve)
    && Object.entries(resolve).every(([arn, v]) => state.keys.includes(arn) && (v === 'pending' || v === 'not-pending'))
    && Array.isArray(waive) && waive.every((w) => w === 'notices' || w === 'alerts') && new Set(waive).size === waive.length;
  if (!wellFormed) return refuse('resolve or waive is malformed, or names a key outside this incident');
  const why = String(reason ?? '').trim();
  if ((Object.keys(resolve).length || waive.length) && why.length < 10) return refuse('closing over an open item needs a written reason');

  const open = [];
  for (const name of ['disable', 'users', 'pause']) if (state.todo[name].length) open.push(`${name}: ${state.todo[name].join(', ')}`);
  for (const name of ['notices', 'alerts']) if (state.todo[name].length && !waive.includes(name)) open.push(`${name} undelivered: ${state.todo[name].join(', ')}`);
  for (const name of waive) if (!state.todo[name].length) open.push(`nothing to waive under ${name}`);

  // Read every key. A failed read is never guessed at and cannot be closed over.
  const keys = {}, resolved = {};
  for (const arn of state.keys) {
    let kms;
    try { kms = await ports.keyStatus(arn); }
    catch (e) { open.push(`key unreadable ${arn}: ${msg(e)}`); continue; }
    keys[arn] = kms;
    const entry = state.status === STATUS.destroying ? state.deletion[arn] : undefined;
    const recorded = entry?.date && entry.date !== 'pending' ? Date.parse(entry.date) : null;
    let mismatch = null;
    if (entry?.date) {
      if (!kms.pendingDeletion) mismatch = 'recorded as scheduled for deletion, but KMS says it is not';
      else if (recorded !== null && Math.abs(Date.parse(kms.deletionDate) - recorded) >= 1000) mismatch = 'KMS holds a different deletion date from the record';
      else if (recorded === null) mismatch = 'the record never received the deletion date';
    } else if (entry?.claims) mismatch = 'a deletion request was claimed and never confirmed';
    else if (kms.pendingDeletion) mismatch = 'pending deletion in KMS with no record of it here';
    const stated = resolve[arn];
    if (!mismatch) { if (stated) open.push(`nothing to resolve for ${arn}`); continue; }
    if (!stated) { open.push(`${arn}: ${mismatch}`); continue; }
    if ((stated === 'pending') !== !!kms.pendingDeletion) { open.push(`${arn}: stated ${stated}, but KMS says ${kms.state}`); continue; }
    resolved[arn] = { was: mismatch, stated, kms };
  }
  if (open.length) return refuse('items are still open', { open });

  const closed = {
    id: state.id, status: state.status, halted: state.halted ?? null, deletion: state.deletion ?? null, keys,
    resolved, waived: Object.fromEntries(waive.map((w) => [w, state.todo[w]])), reason: why.slice(0, 200), at: now.toISOString(),
  };
  await ports.writeState({ status: STATUS.watching, seen: state.seen ?? [], resetOf: closed });
  // The record is closed. If the closing alert cannot be sent, the caller is told; it is not swallowed.
  try {
    await ports.alert(`[${config.app}] incident ${state.id} closed by reset; watching again. Keys were not changed by this`, closed);
  } catch (e) {
    return { action: 'reset', id: state.id, keys, incomplete: [`closing alert not delivered: ${msg(e)}`] };
  }
  return { action: 'reset', id: state.id, keys };
}

/** One invocation, start to finish. */
export async function handle(event, ports, config, now) {
  const what = classify(event, config);
  if (what.kind === 'tick') return tick(ports, config, now);
  if (what.kind === 'sever') return sever(ports, config, what.trigger, now);
  if (what.kind === 'reset') return reset(ports, config, what.request.id, what.request.reason, now, what.request);
  if (what.kind === 'report') {
    await ports.alert(`[${config.app}] cutoff setting changed`, { change: what.summary });
    return { action: 'reported', summary: what.summary };
  }
  return { action: 'none', reason: what.why };
}
