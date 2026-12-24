// The pull loop: ask the bridge for work, decide each item, deliver the
// decision. Nothing is kept between passes or between invocations.
import { handleSignRequest } from './engine.ts';
import type { Deps } from './engine.ts';
import type { BridgeClient } from './bridge-client.ts';

export interface PollDeps { engine: Deps; client: BridgeClient; sleep(ms: number): Promise<void> }
export interface PassResult { pulled: number; delivered: number; failed: boolean }

const TOKEN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const message = (error: unknown): string => error instanceof Error ? error.message : 'unknown';

export async function pollOnce(p: PollDeps): Promise<PassResult> {
  const { alert } = p.engine;
  let work: Awaited<ReturnType<BridgeClient['fetchWork']>>;
  try { work = await p.client.fetchWork(); }
  catch (error) { alert('pull-failed', { message: message(error) }); return { pulled: 0, delivered: 0, failed: true }; }

  let delivered = 0;
  for (const raw of work.items) {
    const record = typeof raw === 'object' && raw !== null && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
    const { leaseToken, ...item } = record;
    const workId = record['workId'];
    if (typeof leaseToken !== 'string' || !TOKEN.test(leaseToken) || typeof workId !== 'string' || !TOKEN.test(workId)) {
      // Without a work id and lease there is nobody to answer. The engine still records the refusal.
      alert('malformed-work-item', {});
      try { await handleSignRequest(p.engine, null, work); } catch (error) { alert('decision-failed', { message: message(error) }); }
      continue;
    }
    let response: Awaited<ReturnType<typeof handleSignRequest>>;
    try { response = await handleSignRequest(p.engine, item, work); }
    catch (error) { alert('decision-failed', { workId, message: message(error) }); continue; } // no decision was recorded, so none is sent
    try {
      const stored = await p.client.postResult({ v: 1, workId, leaseToken, decision: response.decision, reason: response.reason, signedTx: response.signedTx, txId: response.txId, ledgerRef: response.ledgerRef });
      if (stored) delivered++; else alert('result-refused-by-bridge', { workId });
    } catch (error) {
      // The decision is in the ledger. The bridge will offer the item again and receive the same bytes.
      alert('result-delivery-failed', { workId, message: message(error) });
    }
  }
  return { pulled: work.items.length, delivered, failed: false };
}

/** Passes every `intervalMs` until another would not finish inside `budgetMs`. */
export async function runLoop(p: PollDeps, options: { budgetMs: number; intervalMs: number }, clock: () => number = Date.now): Promise<{ passes: number; pulled: number; failedPulls: number }> {
  const started = clock();
  let passes = 0, pulled = 0, failedPulls = 0;
  for (;;) {
    const result = await pollOnce(p);
    passes++; pulled += result.pulled; if (result.failed) failedPulls++;
    const next = started + passes * options.intervalMs;
    if (next + options.intervalMs > started + options.budgetMs) break;
    const wait = next - clock();
    if (wait > 0) await p.sleep(wait);
  }
  return { passes, pulled, failedPulls };
}
