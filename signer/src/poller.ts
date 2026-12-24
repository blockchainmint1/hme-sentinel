// The pull loop: ask the bridge for work, decide each item, deliver the
// decision. Nothing is kept between passes or between invocations.
import { handleSignRequest } from './engine.ts';
import type { Deps } from './engine.ts';
import type { BridgeClient } from './bridge-client.ts';

export interface PollDeps { engine: Deps; client: BridgeClient; sleep(ms: number): Promise<void> }

/**
 * What became of the items of one pass. Every pulled item lands in exactly one of acknowledged,
 * refusedPosts, failedPosts, undecided and notReached. `redelivered` counts those acknowledged
 * results that repeated an earlier decision, which is what a retry after a failed delivery looks like.
 *   acknowledged   the bridge stored the decision
 *   refusedPosts   the bridge answered, and refused to store the decision
 *   failedPosts    the decision could not be delivered (transport or bridge error)
 *   undecided      no decision was recorded: malformed item, or the decision step failed
 *   notReached     left untouched because the run was out of time; the bridge offers it again
 */
export interface PassResult { pulled: number; acknowledged: number; redelivered: number; refusedPosts: number; failedPosts: number; undecided: number; notReached: number; failed: boolean }
export interface RunSummary { passes: number; pulled: number; acknowledged: number; redelivered: number; refusedPosts: number; failedPosts: number; undecided: number; notReached: number; failedPulls: number; stoppedBy: 'schedule' | 'time' }

const TOKEN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const message = (error: unknown): string => error instanceof Error ? error.message : 'unknown';

/** One pass. `outOfTime` is asked before each item is started; once true, the rest are left for the next run. */
export async function pollOnce(p: PollDeps, outOfTime: () => boolean = () => false): Promise<PassResult> {
  const { alert } = p.engine;
  const result: PassResult = { pulled: 0, acknowledged: 0, redelivered: 0, refusedPosts: 0, failedPosts: 0, undecided: 0, notReached: 0, failed: false };
  let work: Awaited<ReturnType<BridgeClient['fetchWork']>>;
  try { work = await p.client.fetchWork(); }
  catch (error) { alert('pull-failed', { message: message(error) }); return { ...result, failed: true }; }

  result.pulled = work.items.length;
  for (const [index, raw] of work.items.entries()) {
    if (outOfTime()) {
      result.notReached = work.items.length - index;
      alert('items-not-reached', { count: result.notReached });
      break;
    }
    const record = typeof raw === 'object' && raw !== null && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
    const { leaseToken, ...item } = record;
    const workId = record['workId'];
    if (typeof leaseToken !== 'string' || !TOKEN.test(leaseToken) || typeof workId !== 'string' || !TOKEN.test(workId)) {
      // Without a work id and lease there is nobody to answer. The engine still records the refusal.
      alert('malformed-work-item', {});
      result.undecided++;
      try { await handleSignRequest(p.engine, null, work); } catch (error) { alert('decision-failed', { message: message(error) }); }
      continue;
    }
    let response: Awaited<ReturnType<typeof handleSignRequest>>;
    try { response = await handleSignRequest(p.engine, item, work); }
    catch (error) { alert('decision-failed', { workId, message: message(error) }); result.undecided++; continue; } // no decision was recorded, so none is sent
    try {
      const stored = await p.client.postResult({ v: 1, workId, leaseToken, decision: response.decision, reason: response.reason, signedTx: response.signedTx, txId: response.txId, ledgerRef: response.ledgerRef });
      if (stored) { result.acknowledged++; if (response.reason === 'redelivered') result.redelivered++; } else { result.refusedPosts++; alert('result-refused-by-bridge', { workId }); }
    } catch (error) {
      // The decision is in the ledger. The bridge will offer the item again and receive the same bytes.
      result.failedPosts++;
      alert('result-delivery-failed', { workId, message: message(error) });
    }
  }
  return result;
}

/**
 * Passes every `intervalMs`, measured on the real clock, until the run is out of time.
 *
 * `deadline` is the instant by which the whole run must be over (clock units). `reserveMs` is kept
 * back to finish work in hand and report the outcome: no pass starts, and no further item is
 * started, once less than the reserve remains. A pass that overruns its interval is followed
 * immediately by the next one only if the reserve is still intact; elapsed time, not a planned
 * timetable, decides. A run with no time for even one pass makes none and says so.
 */
export async function runLoop(p: PollDeps, options: { deadline: number; reserveMs: number; intervalMs: number }, clock: () => number = Date.now): Promise<RunSummary> {
  const lastStart = options.deadline - options.reserveMs;
  const outOfTime = () => clock() > lastStart;
  const summary: RunSummary = { passes: 0, pulled: 0, acknowledged: 0, redelivered: 0, refusedPosts: 0, failedPosts: 0, undecided: 0, notReached: 0, failedPulls: 0, stoppedBy: 'schedule' };
  let nextStart = clock();
  for (;;) {
    if (outOfTime()) { summary.stoppedBy = 'time'; break; }
    const result = await pollOnce(p, outOfTime);
    summary.passes++; if (result.failed) summary.failedPulls++;
    for (const key of ['pulled', 'acknowledged', 'redelivered', 'refusedPosts', 'failedPosts', 'undecided', 'notReached'] as const) summary[key] += result[key];
    nextStart += options.intervalMs;
    const now = clock();
    if (Math.max(nextStart, now) > lastStart) { if (now > lastStart || result.notReached) summary.stoppedBy = 'time'; break; }
    if (nextStart > now) await p.sleep(nextStart - now); else nextStart = now;
  }
  if (summary.passes === 0) p.engine.alert('no-time-for-a-pass', {});
  return summary;
}
