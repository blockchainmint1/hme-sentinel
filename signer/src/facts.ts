// The facts source (amendment A6). One interface; this cut implements claims:
// statements the bridge serves with each work item over the pinned TLS
// connection. They are not signed: a signature made by a key the application
// holds would prove only that the application said it, which the connection
// already proves (ruling of 19 December, point 2). A claim is therefore the
// application's word. The engine re-checks every chain-anchored field with its
// own reads; the rest is bounded by the caps.
import { Refusal, parseUnits } from './bytes.ts';
import type { Config } from './config.ts';

export interface ApprovalFact { id: string; approver: string; channel: string; decidedAt: string; expiresAt: string }
export interface RetryConfirmation { id: string; confirmedBy: string; confirmedAt: string; forAttempt: number }
export interface PayoutFacts {
  kind: 'usdc-payout';
  network: string;
  payoutAddress: string;
  amountUnits: bigint;
  nonce: bigint;
  funding: { txid: string; inbox: string; tsdUnits: bigint }[];
  reservationId: string;
  approval: ApprovalFact | null;
  member: string | null;
}
export interface GasTopUpFacts {
  kind: 'txc-gas-topup';
  destination: string;
  amountSats: bigint;
  inputs: { txid: string; vout: number }[];
}
export type Facts = PayoutFacts | GasTopUpFacts;
export interface ResolvedFacts { source: 'claim' | 'database-row'; facts: Facts; expiresAt: string; retryConfirmation: RetryConfirmation | null }

export interface FactsRequest { operation: string; orderId: string; attempt: number; expiresAt: string; claim: unknown; now: Date }
export interface FactsSource { resolve(request: FactsRequest): Promise<ResolvedFacts> }

const ID = /^[A-Za-z0-9][A-Za-z0-9:_.-]{0,99}$/;
const TXID = /^[0-9a-f]{64}$/;
export const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

function exact(value: unknown, what: string, keys: string[], optional: string[] = []): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Refusal('claim-shape', what);
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) if (!keys.includes(key) && !optional.includes(key)) throw new Refusal('claim-shape', `${what}.${key}`);
  for (const key of keys) if (!(key in record)) throw new Refusal('claim-shape', `${what}.${key}`);
  return record;
}
function str(value: unknown, pattern: RegExp, what: string): string {
  if (typeof value !== 'string' || !pattern.test(value)) throw new Refusal('claim-shape', what);
  return value;
}
function instant(value: unknown, what: string): number {
  const at = Date.parse(str(value, INSTANT, what));
  if (!Number.isFinite(at)) throw new Refusal('claim-shape', what);
  return at;
}

function payoutFacts(value: unknown): PayoutFacts {
  const f = exact(value, 'facts', ['network', 'payoutAddress', 'amountUnits', 'nonce', 'funding', 'reservationId'], ['approval', 'member']);
  if (!Array.isArray(f['funding']) || f['funding'].length > 20) throw new Refusal('claim-shape', 'funding');
  let approval: ApprovalFact | null = null;
  if (f['approval'] !== undefined && f['approval'] !== null) {
    const a = exact(f['approval'], 'approval', ['id', 'approver', 'channel', 'decidedAt', 'expiresAt']);
    instant(a['decidedAt'], 'approval.decidedAt'); instant(a['expiresAt'], 'approval.expiresAt');
    approval = { id: str(a['id'], ID, 'approval.id'), approver: str(a['approver'], ID, 'approval.approver'), channel: str(a['channel'], ID, 'approval.channel'), decidedAt: a['decidedAt'] as string, expiresAt: a['expiresAt'] as string };
  }
  return {
    kind: 'usdc-payout',
    network: str(f['network'], /^[a-z][a-z0-9-]{1,39}$/, 'network'),
    payoutAddress: str(f['payoutAddress'], /^0x[0-9a-fA-F]{40}$/, 'payoutAddress').toLowerCase(),
    amountUnits: parseUnits(f['amountUnits'], 'amountUnits'),
    nonce: parseUnits(f['nonce'], 'nonce'),
    funding: f['funding'].map((entry, i) => {
      const e = exact(entry, `funding[${i}]`, ['txid', 'inbox', 'tsdUnits']);
      return { txid: str(e['txid'], TXID, 'funding.txid'), inbox: str(e['inbox'], /^[1-9A-HJ-NP-Za-km-z]{26,35}$/, 'funding.inbox'), tsdUnits: parseUnits(e['tsdUnits'], 'funding.tsdUnits') };
    }),
    reservationId: str(f['reservationId'], ID, 'reservationId'),
    approval,
    member: f['member'] === undefined || f['member'] === null ? null : str(f['member'], ID, 'member'),
  };
}

function gasFacts(value: unknown): GasTopUpFacts {
  const f = exact(value, 'facts', ['destination', 'amountSats', 'inputs']);
  if (!Array.isArray(f['inputs']) || f['inputs'].length < 1 || f['inputs'].length > 50) throw new Refusal('claim-shape', 'inputs');
  return {
    kind: 'txc-gas-topup',
    destination: str(f['destination'], /^[1-9A-HJ-NP-Za-km-z]{26,35}$/, 'destination'),
    amountSats: parseUnits(f['amountSats'], 'amountSats'),
    inputs: f['inputs'].map((entry, i) => {
      const e = exact(entry, `inputs[${i}]`, ['txid', 'vout']);
      if (typeof e['vout'] !== 'number' || !Number.isInteger(e['vout']) || e['vout'] < 0 || e['vout'] > 0xffffffff) throw new Refusal('claim-shape', 'vout');
      return { txid: str(e['txid'], TXID, 'inputs.txid'), vout: e['vout'] };
    }),
  };
}

function retryConfirmation(value: unknown): RetryConfirmation | null {
  if (value === null) return null;
  const c = exact(value, 'retryConfirmation', ['id', 'confirmedBy', 'confirmedAt', 'forAttempt']);
  instant(c['confirmedAt'], 'retryConfirmation.confirmedAt');
  if (typeof c['forAttempt'] !== 'number' || !Number.isInteger(c['forAttempt']) || c['forAttempt'] < 2 || c['forAttempt'] > 9) throw new Refusal('claim-shape', 'retryConfirmation.forAttempt');
  return { id: str(c['id'], ID, 'retryConfirmation.id'), confirmedBy: str(c['confirmedBy'], ID, 'retryConfirmation.confirmedBy'), confirmedAt: c['confirmedAt'] as string, forAttempt: c['forAttempt'] };
}

export class ClaimsFactsSource implements FactsSource {
  readonly config: Config;
  constructor(config: Config) { this.config = config; }

  async resolve(request: FactsRequest): Promise<ResolvedFacts> {
    const claim = exact(request.claim, 'claim', ['v', 'app', 'operation', 'reference', 'attempt', 'issuedAt', 'expiresAt', 'facts', 'retryConfirmation']);
    if (JSON.stringify(claim).length > 16_384) throw new Refusal('claim-shape', 'too large');
    if (claim['v'] !== 2) throw new Refusal('claim-version');
    // A claim written for another application is refused before its facts are read.
    if (claim['app'] !== this.config.applicationId) throw new Refusal('wrong-application');
    if (claim['operation'] !== request.operation || claim['reference'] !== request.orderId || claim['attempt'] !== request.attempt) throw new Refusal('claim-does-not-match-request');
    const issuedAt = instant(claim['issuedAt'], 'issuedAt'), expiresAt = instant(claim['expiresAt'], 'expiresAt');
    if (claim['expiresAt'] !== request.expiresAt) throw new Refusal('claim-does-not-match-request');
    const now = request.now.getTime();
    if (issuedAt > now + 60_000) throw new Refusal('claim-from-the-future');
    if (expiresAt <= now) throw new Refusal('claim-expired');
    if (expiresAt - issuedAt > this.config.claimMaxLifetimeSeconds * 1000 || expiresAt <= issuedAt) throw new Refusal('claim-lifetime-too-long');

    let facts: Facts;
    if (request.operation === 'usdc-payout') facts = payoutFacts(claim['facts']);
    else if (request.operation === 'txc-gas-topup') facts = gasFacts(claim['facts']);
    else throw new Refusal('claim-operation-unsupported');
    return { source: 'claim', facts, expiresAt: claim['expiresAt'] as string, retryConfirmation: retryConfirmation(claim['retryConfirmation']) };
  }
}
