// HME Sentinel cutoff: the decision logic, with every outside effect behind `ports`.
//
// Tier one (sever): disable the listed KMS keys, deactivate the application's AWS
// access keys, set the pause switches, alert. Reversible, by an administrator only.
// Tier two (destroy): if no all-clear names this exact cutoff before its deadline,
// schedule deletion of the keys marked `destroy` and tell the application.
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
  if (typeof raw.selfRoleName !== 'string' || raw.selfRoleName === '') fail('selfRoleName is required');
  return Object.freeze({
    app,
    keys: Object.freeze(keys),
    callerUsers: strings(raw.callerUsers, 'callerUsers'),
    pauseParameters: strings(raw.pauseParameters, 'pauseParameters'),
    windowSeconds,
    deletionDays,
    eraseDelaySeconds,
    selfRoleName: raw.selfRoleName,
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

/** The first tripwire wins: a later one never moves the deadline. */
export async function sever(ports, config, trigger, now) {
  // Only a cutoff still inside its window blocks a new one. After a stand-down or a destroy,
  // a fresh tripwire cuts again: if someone restored the keys without resetting the state,
  // ignoring it would leave them unguarded. Unreadable state must not stop a cut either.
  const preErrors = [];
  let state;
  try { state = await ports.readState(); }
  catch (e) { state = { status: STATUS.watching }; preErrors.push(`read state: ${e instanceof Error ? e.message : String(e)}`); }
  if (state.status === STATUS.severed) {
    return { action: 'none', reason: `already ${state.status}`, id: state.id };
  }
  if (!trigger.manual) {
    const armed = await ports.readArmed();
    if (armed !== 'armed') {
      await ports.alert(`[${config.app}] tripwire while DISARMED, nothing cut`, { trigger, armed });
      return { action: 'none', reason: 'disarmed' };
    }
  }

  const id = ports.newId();
  const deadline = new Date(now.getTime() + config.windowSeconds * 1000).toISOString();
  const errors = [...preErrors];
  const attempt = async (label, fn) => {
    try { await fn(); } catch (e) { errors.push(`${label}: ${e instanceof Error ? e.message : String(e)}`); }
  };

  // Keys first: once they are disabled nothing sealed can be opened and nothing can be signed.
  for (const key of config.keys) await attempt(`disable ${key.arn}`, () => ports.disableKey(key.arn));
  for (const user of config.callerUsers) await attempt(`deactivate access keys of ${user}`, () => ports.deactivateAccessKeys(user));
  for (const name of config.pauseParameters) await attempt(`pause ${name}`, () => ports.setPause(name));

  const next = { status: STATUS.severed, id, at: now.toISOString(), deadline, trigger, errors, previous: state.id ?? null };
  // If the state cannot be saved the deadline cannot run; say so loudly and let the caller fail.
  await ports.writeState(next);
  await attempt('notify application', () => ports.notify({ type: 'sentinel.sever', app: config.app, id, at: next.at, deadline }));
  await attempt('alert', () => ports.alert(
    `[${config.app}] SEVERED ${errors.length ? 'WITH ERRORS ' : ''}- all-clear id ${id} before ${deadline}`,
    { id, deadline, trigger, errors },
  ));
  return { action: 'severed', id, deadline, errors };
}

/** Run on every tick. Does nothing unless a sever is waiting on its deadline. */
export async function tick(ports, config, now) {
  const state = await ports.readState();
  if (state.status !== STATUS.severed) return { action: 'none', reason: state.status };

  const allClear = await ports.readAllClear();
  if (allClear === state.id) {
    // Stood down: keys stay disabled. Restoring them is a human act, outside this function.
    await ports.writeState({ ...state, status: STATUS.stoodDown, stoodDownAt: now.toISOString() });
    await ports.alert(`[${config.app}] all-clear accepted for ${state.id}; keys remain disabled until restored by hand`, { id: state.id });
    return { action: 'stood-down', id: state.id };
  }
  if (now.getTime() < Date.parse(state.deadline)) return { action: 'none', reason: 'waiting', id: state.id };

  const errors = [];
  const destroyed = [];
  for (const key of config.keys) {
    if (key.onDeadline !== 'destroy') continue;
    try { await ports.scheduleKeyDeletion(key.arn, config.deletionDays); destroyed.push(key.arn); }
    catch (e) { errors.push(`schedule deletion ${key.arn}: ${e instanceof Error ? e.message : String(e)}`); }
  }
  if (errors.length) {
    // Stay `severed` so the next tick tries again; the keys are disabled meanwhile.
    await ports.alert(`[${config.app}] DESTROY INCOMPLETE for ${state.id}, will retry`, { id: state.id, errors, destroyed }).catch(() => {});
    return { action: 'retry', id: state.id, errors };
  }
  const eraseAfter = new Date(now.getTime() + config.eraseDelaySeconds * 1000).toISOString();
  await ports.writeState({ ...state, status: STATUS.destroying, destroyAt: now.toISOString(), eraseAfter, destroyed });
  try { await ports.notify({ type: 'sentinel.destroy', app: config.app, id: state.id, at: now.toISOString(), eraseAfter }); }
  catch (e) { errors.push(`notify application: ${e instanceof Error ? e.message : String(e)}`); }
  await ports.alert(
    `[${config.app}] DESTROY: ${destroyed.length} key(s) scheduled for deletion in ${config.deletionDays} days (cutoff ${state.id})`,
    { id: state.id, destroyed, eraseAfter, errors },
  ).catch(() => {});
  return { action: 'destroying', id: state.id, destroyed, eraseAfter, errors };
}

/**
 * Turn an incoming event into a decision: tick, sever (with a short description of the
 * tripwire), or ignore. Unknown shapes are ignored and reported, never treated as a tripwire,
 * so a malformed event cannot take the service down.
 */
export function classify(event, config) {
  if (!event || typeof event !== 'object') return { kind: 'ignore', why: 'not an event' };
  if (event.sentinel === 'tick') return { kind: 'tick' };
  if (event.sentinel === 'sever') {
    const reason = typeof event.reason === 'string' ? event.reason.slice(0, 200) : '';
    return { kind: 'sever', trigger: { manual: true, wire: 'manual', summary: reason || 'manual' } };
  }
  const source = event.source;
  const detail = event.detail && typeof event.detail === 'object' ? event.detail : {};
  if (event['detail-type'] === 'AWS API Call via CloudTrail') {
    const actor = String(detail.userIdentity?.arn ?? '');
    if (actor.includes(`:assumed-role/${config.selfRoleName}/`)) return { kind: 'ignore', why: 'own action' };
    if (detail.eventSource === 'ssm.amazonaws.com') {
      // Arming, disarming and the all-clear are an administrator's proper acts: report, never cut.
      const name = String(detail.requestParameters?.name ?? '');
      if (!name.startsWith(`/sentinel/${config.app}/`)) return { kind: 'ignore', why: 'not our setting' };
      return { kind: 'report', summary: `${detail.eventName ?? '?'} ${name} by ${actor || 'unknown'}`.slice(0, 300) };
    }
    return { kind: 'sever', trigger: { manual: false, wire: 'api-call', summary: `${detail.eventSource ?? source} ${detail.eventName ?? '?'} by ${actor || 'unknown'}`.slice(0, 300), eventId: detail.eventID ?? null } };
  }
  if (source === 'aws.guardduty' && event['detail-type'] === 'GuardDuty Finding') {
    return { kind: 'sever', trigger: { manual: false, wire: 'guardduty', summary: `${detail.type ?? 'finding'} severity ${detail.severity ?? '?'}`.slice(0, 300), eventId: detail.id ?? null } };
  }
  if (source === 'aws.cloudwatch' && event['detail-type'] === 'CloudWatch Alarm State Change') {
    if (detail.state?.value !== 'ALARM') return { kind: 'ignore', why: 'alarm not in ALARM' };
    return { kind: 'sever', trigger: { manual: false, wire: 'alarm', summary: `alarm ${detail.alarmName ?? '?'}`.slice(0, 300), eventId: event.id ?? null } };
  }
  return { kind: 'ignore', why: 'unrecognised event' };
}

/** One invocation, start to finish. */
export async function handle(event, ports, config, now) {
  const what = classify(event, config);
  if (what.kind === 'tick') return tick(ports, config, now);
  if (what.kind === 'sever') return sever(ports, config, what.trigger, now);
  if (what.kind === 'report') {
    await ports.alert(`[${config.app}] cutoff setting changed`, { change: what.summary });
    return { action: 'reported', summary: what.summary };
  }
  return { action: 'none', reason: what.why };
}
