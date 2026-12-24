// In-memory ledger with the same rules as the DynamoDB one. For tests and
// local review only; it is not bundled into the Lambda.
import type { UsageEntry } from './caps.ts';
import type { Decision, IntentResult, IntentState, Ledger, LedgerEntry, StoredSignature } from './ports.ts';

export interface OutcomeRow { requestId: string; status: string; txId: string | null; detail: string | null; at: string }

export class MemoryLedger implements Ledger {
  readonly rows: LedgerEntry[] = [];
  readonly outcomes: OutcomeRow[] = [];
  readonly signatures = new Map<string, StoredSignature>();
  readonly redeliveries: { key: string; n: number; at: string }[] = [];
  readonly resigns = new Set<string>();
  private readonly requests = new Set<string>();
  private readonly intents = new Map<string, LedgerEntry>();
  private readonly funding = new Map<string, string>();
  failWrites = false;
  /** Simulates a failure between the KMS call and the store write. */
  failSignatureWrite = false;

  private copy(entry: LedgerEntry): LedgerEntry { return structuredClone(entry); }
  private orderKey(e: { application: string; operation: string; orderId: string }): string { return `${e.application}|${e.operation}|${e.orderId}`; }
  private attemptKey(e: { application: string; operation: string; orderId: string; attempt: number }): string { return `${this.orderKey(e)}|${e.attempt}`; }

  async seenRequest(application: string, requestId: string): Promise<boolean> { return this.requests.has(`${application}|${requestId}`); }

  async recordRefusal(entry: LedgerEntry): Promise<void> {
    if (this.failWrites) throw new Error('ledger unavailable');
    this.requests.add(`${entry.application}|${entry.requestId}`);
    this.rows.push(this.copy(entry));
  }

  async claimIntent(entry: LedgerEntry): Promise<IntentResult> {
    if (this.failWrites) throw new Error('ledger unavailable');
    const request = `${entry.application}|${entry.requestId}`;
    if (this.requests.has(request)) return 'replayed-request';
    const order = this.orderKey(entry);
    if (this.intents.has(this.attemptKey(entry))) return 'order-already-signed';
    // A funding id belongs to the first order that claims it, for every attempt of that order and no other.
    if (entry.fundingIds.some(id => (this.funding.get(`${entry.application}|${id}`) ?? order) !== order)) return 'funding-already-used';
    this.requests.add(request);
    this.intents.set(this.attemptKey(entry), this.copy(entry));
    for (const id of entry.fundingIds) this.funding.set(`${entry.application}|${id}`, order);
    this.rows.push(this.copy(entry));
    return 'recorded';
  }

  async recordOutcome(entry: LedgerEntry, outcome: { status: 'signed' | 'signing-failed'; txId: string | null; detail: string | null; at: string }): Promise<void> {
    if (this.failWrites) throw new Error('ledger unavailable');
    this.outcomes.push({ requestId: entry.requestId, ...outcome });
  }

  async usage(application: string, operation: string, member: string | null, since: Date): Promise<UsageEntry[]> {
    return this.rows
      .filter(r => r.application === application && r.operation === operation && r.member === member && (r.decision === 'signed' || r.decision === 'would-sign') && Date.parse(r.at) >= since.getTime())
      .map(r => ({ at: r.at, amount: BigInt(r.amount!) }));
  }

  async findIntent(application: string, operation: string, orderId: string, attempt: number): Promise<IntentState | null> {
    const key = this.attemptKey({ application, operation, orderId, attempt });
    const entry = this.intents.get(key);
    if (!entry) return null;
    return { entry: this.copy(entry), signature: this.signatures.get(key) ?? null, redeliveries: this.redeliveries.filter(r => r.key === key).length, resigned: this.resigns.has(key) };
  }

  async intentAttempts(application: string, operation: string, orderId: string): Promise<{ attempt: number; decision: Decision }[]> {
    const order = this.orderKey({ application, operation, orderId });
    return [...this.intents.values()].filter(e => this.orderKey(e) === order).map(e => ({ attempt: e.attempt, decision: e.decision }));
  }

  async recordSignature(original: LedgerEntry, signature: StoredSignature): Promise<void> {
    if (this.failWrites || this.failSignatureWrite) throw new Error('ledger unavailable');
    const key = this.attemptKey(original);
    if (this.signatures.has(key)) throw new Error('a signature is already stored for this attempt');
    this.signatures.set(key, { ...signature });
  }

  async recordRedelivery(original: LedgerEntry, n: number, at: string): Promise<void> {
    if (this.failWrites) throw new Error('ledger unavailable');
    const key = this.attemptKey(original);
    if (this.redeliveries.some(r => r.key === key && r.n === n)) throw new Error('this re-delivery number is already recorded');
    this.redeliveries.push({ key, n, at });
  }

  async recordResign(original: LedgerEntry, _at: string): Promise<boolean> {
    if (this.failWrites) throw new Error('ledger unavailable');
    const key = this.attemptKey(original);
    if (this.resigns.has(key)) return false;
    this.resigns.add(key);
    return true;
  }
}
