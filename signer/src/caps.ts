// Cap engine (amendment A5): keyed on application, operation and an optional
// member. The hour is the last 60 minutes; the day is the UTC calendar day.
import { Refusal } from './bytes.ts';
import type { CapRule } from './config.ts';

export interface UsageEntry { at: string; amount: bigint }

export function utcDayStart(now: Date): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
}
/** Earliest instant the cap check needs usage from. */
export function usageSince(now: Date): Date {
  return new Date(Math.min(utcDayStart(now).getTime(), now.getTime() - 3_600_000));
}

export function checkCaps(rule: CapRule, usage: UsageEntry[], now: Date, amount: bigint): void {
  if (amount < 1n) throw new Refusal('zero-amount');
  if (amount > rule.perItem) throw new Refusal('over-item-cap');
  const hourStart = now.getTime() - 3_600_000, dayStart = utcDayStart(now).getTime();
  let hourCount = 0, hourAmount = 0n, dayCount = 0, dayAmount = 0n;
  for (const entry of usage) {
    const at = Date.parse(entry.at);
    if (!Number.isFinite(at)) throw new Refusal('ledger-usage-unreadable');
    // An entry stamped in the future counts in both windows: never under-count.
    if (at > hourStart) { hourCount++; hourAmount += entry.amount; }
    if (at >= dayStart) { dayCount++; dayAmount += entry.amount; }
  }
  if (hourCount + 1 > rule.hourCount || hourAmount + amount > rule.hourAmount) throw new Refusal('over-hourly-cap');
  if (dayCount + 1 > rule.dayCount || dayAmount + amount > rule.dayAmount) throw new Refusal('over-daily-cap');
}
