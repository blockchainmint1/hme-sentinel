// Everything the engine reaches outside itself, as interfaces. Tests supply
// doubles; the Lambda entry supplies the AWS and RPC implementations.
import type { UsageEntry } from './caps.ts';

/** The signer's own chain reads, with credentials the application never holds. */
export interface ChainEvidence {
  txcPrevout(txid: string, vout: number): Promise<{ scriptHex: string; valueSats: bigint; confirmations: number } | null>;
  /** The amount of one token that one transaction credited to one receiving address. */
  omniTransfer(txid: string, receiver: string): Promise<{ valid: boolean; confirmations: number; propertyId: number; amountUnits: bigint } | null>;
  evmConfirmedNonce(network: string, address: string): Promise<bigint>;
}

export interface PauseSource { state(): Promise<'run' | 'paused-global' | 'paused-application' | 'unreadable'> }

/** Amendment A2. `wrapped-key` is reserved for a later, separately reviewed backend. */
export interface SignerBackend {
  readonly name: 'kms-native' | 'wrapped-key';
  /** Returns a DER ECDSA signature over exactly this 32-byte digest. */
  sign(keyRef: string, digest: Uint8Array): Promise<Uint8Array>;
}

export type Decision = 'signed' | 'refused' | 'would-sign' | 'would-refuse';

/** Amendment A3: present on every intent from the first version. */
export interface ApprovalRecord {
  source: 'chain-fact' | 'database-row' | 'collector' | 'claim';
  channel: string;
  reference: string | null;
  approver: string | null;
  intent: Record<string, string>;
  expiresAt: string;
  consumedBy: string;
}

/** What the bridge asserted, and over which connection (ruling of 19 December, point 2). */
export interface ClaimRecord { payload: unknown; peerCertSha256: string; receivedAt: string }

export interface LedgerEntry {
  application: string;
  operation: string;
  orderId: string;
  requestId: string;
  attempt: number;
  at: string;
  decision: Decision;
  reason: string;
  backend: string | null;
  keyRef: string | null;
  member: string | null;
  amount: string | null;
  decoded: Record<string, unknown> | null;
  digests: string[];
  fundingIds: string[];
  approval: ApprovalRecord | null;
  /** SHA-256 of the unsigned bytes handed in; a re-delivery must match it exactly. */
  unsignedSha256: string | null;
  claim: ClaimRecord | null;
}

export interface StoredSignature { signedTx: string; txId: string; at: string }
/** Everything the ledger holds about one order attempt that reached an intent row. */
export interface IntentState { entry: LedgerEntry; signature: StoredSignature | null; redeliveries: number; resigned: boolean }

export type IntentResult = 'recorded' | 'replayed-request' | 'order-already-signed' | 'funding-already-used';

/** Append-only. No method updates or deletes a row. */
export interface Ledger {
  seenRequest(application: string, requestId: string): Promise<boolean>;
  recordRefusal(entry: LedgerEntry): Promise<void>;
  /** Atomic: the request, the order attempt, each funding id and the cap usage, or none of them.
   *  A funding id may be claimed again only by the order that already holds it. */
  claimIntent(entry: LedgerEntry): Promise<IntentResult>;
  recordOutcome(entry: LedgerEntry, outcome: { status: 'signed' | 'signing-failed'; txId: string | null; detail: string | null; at: string }): Promise<void>;
  usage(application: string, operation: string, member: string | null, since: Date): Promise<UsageEntry[]>;
  findIntent(application: string, operation: string, orderId: string, attempt: number): Promise<IntentState | null>;
  /** Every attempt of this order that reached an intent row. */
  intentAttempts(application: string, operation: string, orderId: string): Promise<{ attempt: number; decision: Decision }[]>;
  /** The stored copy of a signature, as its own entry written once. Throws if one already exists. */
  recordSignature(original: LedgerEntry, signature: StoredSignature): Promise<void>;
  /** Re-delivery number `n` of the stored signature. Throws if that number already exists. */
  recordRedelivery(original: LedgerEntry, n: number, at: string): Promise<void>;
  /** The single permitted re-sign. False when one was already recorded for this attempt. */
  recordResign(original: LedgerEntry, at: string): Promise<boolean>;
}

export type Alert = (kind: string, detail: Record<string, unknown>) => void;
