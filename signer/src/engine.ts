// The decision engine. Order of work for every work item pulled from the bridge:
//   pause -> environment -> expiry -> (already decided? re-deliver the stored
//   bytes, never a second signature) -> classify -> facts -> decode the bytes
//   actually handed in -> compare field by field -> own chain evidence ->
//   approval -> caps -> attempt rule -> ledger row -> (live only) sign, verify
//   against the pinned key, assemble, store the signature in the ledger.
// Every refusal leaves a ledger row. If the ledger cannot be written, nothing is signed.
import { Refusal, fromHex, hex, equal } from './bytes.ts';
import type { Config, OperationRow } from './config.ts';
import { checkCaps, usageSince } from './caps.ts';
import { decode } from './decoders/index.ts';
import type { EvmErc20Decode } from './decoders/evm-erc20.ts';
import { assembleEvmSigned } from './decoders/evm-erc20.ts';
import type { TxcDecode } from './decoders/txc-p2pkh.ts';
import { assembleTxcSigned, p2pkhScript, txcSighashAll } from './decoders/txc-p2pkh.ts';
import { decodeP2pkhAddress } from './base58.ts';
import { ethAddress, hash160, lowS, parseDerSignature, recoveryBit, sha256Once, verifyDigest } from './ecdsa.ts';
import type { Signature } from './ecdsa.ts';
import { INSTANT } from './facts.ts';
import type { FactsSource, GasTopUpFacts, PayoutFacts, ResolvedFacts, RetryConfirmation } from './facts.ts';
import type { Alert, ApprovalRecord, ChainEvidence, IntentState, Ledger, LedgerEntry, PauseSource, SignerBackend } from './ports.ts';

export interface Deps {
  config: Config;
  facts: FactsSource;
  evidence: ChainEvidence;
  ledger: Ledger;
  pause: PauseSource;
  /** Absent in shadow mode: the runtime then has nothing it could sign with. */
  backend: SignerBackend | null;
  alert: Alert;
  now: () => Date;
}

export interface SignResponse {
  decision: LedgerEntry['decision'];
  reason: string;
  signedTx: string | null;
  txId: string | null;
  /** Where this decision sits in the signing ledger. */
  ledgerRef: string;
}

/** How the item reached the runtime: recorded with the claim, never used as a pin. */
export interface Transport { peerCertSha256: string; receivedAt: string }

interface Request { requestId: string; environment: string; operation: string; orderId: string; attempt: number; keyRef: string | null; unsignedTx: Uint8Array; expiresAt: string; claim: unknown }

interface Evaluation {
  keyRef: string;
  amount: bigint;
  member: string | null;
  decoded: Record<string, unknown>;
  digests: Uint8Array[];
  fundingIds: string[];
  approval: ApprovalRecord;
  retryConfirmation: RetryConfirmation | null;
  assemble(signatures: Signature[]): { signedTx: Uint8Array; txId: string };
}

const ID = /^[A-Za-z0-9][A-Za-z0-9:_.-]{0,99}$/;
const TSD_UNITS_PER_USDC_UNIT = 100n; // TSD has 8 decimals, USDC has 6.
/** A stored signature is handed out again at most this many times. */
export const MAX_REDELIVERIES = 3;
const RETRY_CONFIRMATION_MAX_AGE_MS = 3_600_000;

/** One work item as the bridge serves it, without the lease token. */
function parseRequest(input: unknown): Request {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) throw new Refusal('bad-request');
  const r = input as Record<string, unknown>;
  const required = ['workId', 'environment', 'operation', 'reference', 'attempt', 'unsignedTx', 'createdAt', 'expiresAt', 'claim'];
  for (const key of Object.keys(r)) if (!required.includes(key) && key !== 'keyRef') throw new Refusal('bad-request', key);
  for (const key of required) if (!(key in r)) throw new Refusal('bad-request', key);
  const id = (value: unknown, what: string): string => {
    if (typeof value !== 'string' || !ID.test(value)) throw new Refusal('bad-request', what);
    return value;
  };
  const instant = (value: unknown, what: string): string => {
    if (typeof value !== 'string' || !INSTANT.test(value) || !Number.isFinite(Date.parse(value))) throw new Refusal('bad-request', what);
    return value;
  };
  const attempt = r['attempt'];
  if (typeof attempt !== 'number' || !Number.isInteger(attempt) || attempt < 1 || attempt > 9) throw new Refusal('bad-request', 'attempt');
  if (typeof r['unsignedTx'] !== 'string' || r['unsignedTx'].length > 8192) throw new Refusal('bad-request', 'unsignedTx');
  instant(r['createdAt'], 'createdAt');
  return {
    requestId: id(r['workId'], 'workId'),
    environment: id(r['environment'], 'environment'),
    operation: id(r['operation'], 'operation'),
    orderId: id(r['reference'], 'reference'),
    attempt,
    keyRef: r['keyRef'] === undefined || r['keyRef'] === null ? null : id(r['keyRef'], 'keyRef'),
    unsignedTx: fromHex(r['unsignedTx']),
    expiresAt: instant(r['expiresAt'], 'expiresAt'),
    claim: r['claim'],
  };
}

function approvalRecord(resolved: ResolvedFacts, request: Request, intent: Record<string, string>, approval: PayoutFacts['approval']): ApprovalRecord {
  return {
    source: resolved.source,
    channel: approval ? approval.channel : 'none-required',
    reference: approval ? approval.id : null,
    approver: approval ? approval.approver : null,
    intent,
    expiresAt: approval ? approval.expiresAt : resolved.expiresAt,
    consumedBy: request.requestId,
  };
}

async function evaluatePayout(deps: Deps, request: Request, resolved: ResolvedFacts, facts: PayoutFacts): Promise<Evaluation> {
  const { config } = deps;
  const network = config.payout.networks[facts.network];
  if (!network) throw new Refusal('network-not-supported');
  const key = config.keys[network.keyRef]!;
  const tx = decode('evm-erc20-transfer', config.decoders, request.unsignedTx) as EvmErc20Decode;
  const own = '0x' + hex(ethAddress(key.publicKey));

  if (tx.chainId !== network.chainId) throw new Refusal('wrong-chain');
  if (tx.token !== network.usdcContract) throw new Refusal('wrong-token');
  if (tx.recipient !== facts.payoutAddress) throw new Refusal('wrong-destination');
  if (tx.recipient === own || tx.recipient === network.usdcContract || /^0x0{40}$/.test(tx.recipient)) throw new Refusal('destination-not-payable');
  if (tx.amount !== facts.amountUnits) throw new Refusal('wrong-amount');
  if (tx.nonce !== facts.nonce) throw new Refusal('wrong-nonce');
  if (tx.maxFeePerGas > network.maxFeePerGasWei) throw new Refusal('fee-above-ceiling');
  if (tx.gasLimit > network.maxGasLimit) throw new Refusal('gas-limit-above-ceiling');

  // Funding: every claimed TSD return is re-read on the signer's own node.
  if (facts.funding.length === 0) throw new Refusal('funding-missing');
  const fundingIds = facts.funding.map(f => `${f.txid}:${f.inbox}`);
  if (new Set(fundingIds).size !== fundingIds.length) throw new Refusal('funding-listed-twice');
  const claimedTotal = facts.funding.reduce((sum, f) => sum + f.tsdUnits, 0n);
  if (claimedTotal < tx.amount * TSD_UNITS_PER_USDC_UNIT) throw new Refusal('underfunded');
  const { tiers, above } = config.payout.fundingConfirmations;
  const needed = tiers.find(tier => claimedTotal <= tier.uptoTsdUnits)?.confirmations ?? above;
  let funded = 0n;
  for (const claimed of facts.funding) {
    decodeP2pkhAddress(claimed.inbox, config.txc.addressVersion);
    const seen = await deps.evidence.omniTransfer(claimed.txid, claimed.inbox);
    if (!seen) throw new Refusal('funding-missing');
    if (!seen.valid || seen.propertyId !== config.payout.omniPropertyId) throw new Refusal('funding-invalid');
    if (seen.confirmations < needed) throw new Refusal('funding-not-confirmed');
    if (seen.amountUnits !== claimed.tsdUnits) throw new Refusal('funding-amount-mismatch');
    funded += seen.amountUnits;
  }

  const now = deps.now().getTime();
  if (tx.amount > config.payout.approvalAboveUnits) {
    if (!facts.approval) throw new Refusal('missing-approval');
    const decidedAt = Date.parse(facts.approval.decidedAt), expiresAt = Date.parse(facts.approval.expiresAt);
    // Sixty minutes from the decision, time spent waiting in the queue included.
    if (expiresAt - decidedAt > config.payout.approvalMaxLifetimeSeconds * 1000) throw new Refusal('approval-lifetime-too-long');
    if (expiresAt <= now || decidedAt > now + 60_000) throw new Refusal('approval-expired');
  }
  if (tx.nonce < await deps.evidence.evmConfirmedNonce(facts.network, own)) throw new Refusal('stale-nonce');

  const intent = {
    asset: 'USDC', network: facts.network, chainId: tx.chainId.toString(), token: tx.token,
    amount: tx.amount.toString(), destination: tx.recipient, feeCeilingWei: tx.maxFeeWei.toString(),
  };
  return {
    keyRef: network.keyRef, amount: tx.amount, member: facts.member, fundingIds,
    decoded: { ...intent, family: tx.family, from: own, nonce: tx.nonce.toString(), maxFeePerGas: tx.maxFeePerGas.toString(), maxPriorityFeePerGas: tx.maxPriorityFeePerGas.toString(), gasLimit: tx.gasLimit.toString(), reservationId: facts.reservationId, fundedTsdUnits: funded.toString() },
    digests: [tx.digest], retryConfirmation: resolved.retryConfirmation,
    approval: approvalRecord(resolved, request, intent, facts.approval),
    assemble(signatures) {
      const signature = signatures[0]!;
      return assembleEvmSigned(request.unsignedTx, signature, recoveryBit(signature, tx.digest, key.publicKey));
    },
  };
}

async function evaluateGasTopUp(deps: Deps, request: Request, resolved: ResolvedFacts, facts: GasTopUpFacts): Promise<Evaluation> {
  const { config } = deps;
  const key = config.keys[config.txc.gasKeyRef]!;
  const tx = decode('txc-p2pkh', config.decoders, request.unsignedTx) as TxcDecode;
  const gasHash = hash160(key.publicKey), gasHashHex = hex(gasHash), gasScript = p2pkhScript(gasHash);
  const destinationHash = decodeP2pkhAddress(facts.destination, config.txc.addressVersion);
  if (equal(destinationHash, gasHash)) throw new Refusal('destination-not-payable');
  if (tx.locktime !== 0) throw new Refusal('txc-locktime');

  const toDestination = tx.outputs.filter(o => o.pubKeyHash === hex(destinationHash));
  const change = tx.outputs.filter(o => o.pubKeyHash === gasHashHex);
  if (toDestination.length !== 1) throw new Refusal('wrong-destination');
  if (toDestination.length + change.length !== tx.outputs.length || change.length > 1) throw new Refusal('unexpected-output');
  if (toDestination[0]!.valueSats !== facts.amountSats) throw new Refusal('wrong-amount');

  const claimed = new Set(facts.inputs.map(i => `${i.txid}:${i.vout}`));
  if (claimed.size !== tx.inputs.length || tx.inputs.some(i => !claimed.has(`${i.txid}:${i.vout}`))) throw new Refusal('wrong-input-set');
  let inputTotal = 0n;
  for (const input of tx.inputs) {
    const previous = await deps.evidence.txcPrevout(input.txid, input.vout);
    if (!previous) throw new Refusal('input-not-found');
    if (previous.scriptHex !== hex(gasScript)) throw new Refusal('input-not-gas-wallet');
    if (previous.confirmations < config.txc.inputMinConfirmations) throw new Refusal('input-not-confirmed');
    inputTotal += previous.valueSats;
  }
  const outputTotal = tx.outputs.reduce((sum, o) => sum + o.valueSats, 0n);
  const fee = inputTotal - outputTotal;
  if (fee <= 0n) throw new Refusal('fee-not-positive');
  if (fee > config.txc.maxFeeSats) throw new Refusal('fee-above-ceiling');

  const intent = { asset: 'TXC', network: 'texitcoin', amount: facts.amountSats.toString(), destination: facts.destination, feeCeilingSats: config.txc.maxFeeSats.toString() };
  return {
    keyRef: config.txc.gasKeyRef, amount: facts.amountSats, member: null, fundingIds: [],
    decoded: { ...intent, family: tx.family, feeSats: fee.toString(), changeSats: (change[0]?.valueSats ?? 0n).toString(), inputs: tx.inputs.map(i => `${i.txid}:${i.vout}`), version: tx.version },
    digests: tx.inputs.map((_, i) => txcSighashAll(tx, i, gasScript)), retryConfirmation: resolved.retryConfirmation,
    approval: approvalRecord(resolved, request, intent, null),
    assemble: signatures => assembleTxcSigned(tx, signatures, key.publicKey),
  };
}

function classify(deps: Deps, operation: string): OperationRow {
  const row = deps.config.operations[operation];
  if (!row) { deps.alert('unclassified-operation', { operation }); throw new Refusal('unknown-operation'); }
  if (row.status === 'never') { deps.alert('never-signed-operation-requested', { operation }); throw new Refusal('operation-never-signed'); }
  if (row.status !== 'enabled' || !row.caps) throw new Refusal('operation-not-enabled');
  return row;
}

async function evaluate(deps: Deps, request: Request, now: Date): Promise<Evaluation> {
  const resolved = await deps.facts.resolve({ operation: request.operation, orderId: request.orderId, attempt: request.attempt, expiresAt: request.expiresAt, claim: request.claim, now });
  return resolved.facts.kind === 'usdc-payout'
    ? evaluatePayout(deps, request, resolved, resolved.facts)
    : evaluateGasTopUp(deps, request, resolved, resolved.facts);
}

/** Live only: one KMS signature per digest, each checked against the pinned key before use. */
async function signAndAssemble(deps: Deps, evaluation: Evaluation): Promise<{ signedTx: string; txId: string }> {
  const key = deps.config.keys[evaluation.keyRef]!;
  if (!deps.backend || deps.backend.name !== key.backend) throw new Refusal('backend-unavailable');
  const signatures: Signature[] = [];
  for (const digest of evaluation.digests) {
    const signature = lowS(parseDerSignature(await deps.backend.sign(evaluation.keyRef, digest)));
    if (!verifyDigest(signature, digest, key.publicKey)) throw new Refusal('signature-does-not-match-pinned-key');
    signatures.push(signature);
  }
  const { signedTx, txId } = evaluation.assemble(signatures);
  return { signedTx: hex(signedTx), txId };
}

export const ledgerRef = (e: { application: string; operation: string; orderId: string; attempt: number }): string => `${e.application}/${e.operation}/${e.orderId}/${e.attempt}`;

export async function handleSignRequest(deps: Deps, input: unknown, transport?: Transport): Promise<SignResponse> {
  const { config, ledger } = deps;
  const shadow = config.mode === 'shadow';
  const startedAt = deps.now();
  const entry: LedgerEntry = {
    application: config.applicationId, operation: 'unparsed', orderId: 'unparsed', requestId: `unparsed:${startedAt.getTime()}`,
    attempt: 1, at: startedAt.toISOString(), decision: shadow ? 'would-refuse' : 'refused', reason: '', backend: null, keyRef: null,
    member: null, amount: null, decoded: null, digests: [], fundingIds: [], approval: null, unsignedSha256: null, claim: null,
  };
  const refuse = async (reason: string): Promise<SignResponse> => {
    entry.reason = reason;
    await ledger.recordRefusal(entry); // a failure here propagates: the runtime reports an error, never a signature
    return { decision: entry.decision, reason, signedTx: null, txId: null, ledgerRef: ledgerRef(entry) };
  };
  /** After an intent row exists the attempt is spent whatever happens: record the failure, never a silent retry. */
  const signingFailed = async (original: LedgerEntry, error: unknown): Promise<SignResponse> => {
    const detail = error instanceof Refusal ? error.code : 'signing-error';
    deps.alert('signing-failed-after-intent', { requestId: entry.requestId, orderId: entry.orderId, detail });
    await ledger.recordOutcome(original, { status: 'signing-failed', txId: null, detail, at: deps.now().toISOString() });
    return { decision: 'refused', reason: 'signing-failed', signedTx: null, txId: null, ledgerRef: ledgerRef(original) };
  };

  let request: Request;
  let evaluation: Evaluation;
  let existing: IntentState | null = null;
  try {
    request = parseRequest(input);
    Object.assign(entry, { operation: request.operation, orderId: request.orderId, requestId: request.requestId, attempt: request.attempt, unsignedSha256: hex(sha256Once(request.unsignedTx)) });
    if (transport) entry.claim = { payload: request.claim, peerCertSha256: transport.peerCertSha256, receivedAt: transport.receivedAt };

    const pause = await deps.pause.state();
    if (pause !== 'run') throw new Refusal(pause === 'unreadable' ? 'pause-switch-unreadable' : 'paused');
    // The bridge decides the environment from the identity key; an item of the other one is never worked on.
    if (request.environment !== config.environment) { deps.alert('wrong-environment-item', { requestId: entry.requestId }); throw new Refusal('wrong-environment'); }
    if (Date.parse(request.expiresAt) <= startedAt.getTime()) throw new Refusal('expired');

    existing = await ledger.findIntent(config.applicationId, request.operation, request.orderId, request.attempt);
    if (existing) {
      // This order attempt was decided before. The bytes must be the very same ones.
      if (existing.entry.unsignedSha256 !== entry.unsignedSha256) { deps.alert('redelivery-with-changed-bytes', { requestId: entry.requestId, orderId: entry.orderId }); throw new Refusal('redelivery-bytes-changed'); }
      if (existing.signature || existing.entry.decision !== 'signed') {
        if (existing.redeliveries >= MAX_REDELIVERIES) { deps.alert('redelivery-limit', { requestId: entry.requestId, orderId: entry.orderId }); throw new Refusal('redelivery-limit'); }
        await ledger.recordRedelivery(existing.entry, existing.redeliveries + 1, startedAt.toISOString());
        // The stored bytes go out again. KMS is not called and no second signature exists.
        return existing.signature
          ? { decision: 'signed', reason: 'redelivered', signedTx: existing.signature.signedTx, txId: existing.signature.txId, ledgerRef: ledgerRef(existing.entry) }
          : { decision: 'would-sign', reason: 'redelivered', signedTx: null, txId: null, ledgerRef: ledgerRef(existing.entry) };
      }
      // Recorded as signed but no signature was stored: a failure between the KMS call and the store.
      if (shadow) throw new Refusal('backend-unavailable');
      if (existing.resigned) { deps.alert('second-resign-refused', { requestId: entry.requestId, orderId: entry.orderId }); throw new Refusal('second-resign'); }
      evaluation = await evaluate(deps, request, startedAt);
      if (evaluation.keyRef !== existing.entry.keyRef) throw new Refusal('key-not-in-deployment');
      if (!(await ledger.recordResign(existing.entry, startedAt.toISOString()))) { deps.alert('second-resign-refused', { requestId: entry.requestId, orderId: entry.orderId }); throw new Refusal('second-resign'); }
    } else {
      if (await ledger.seenRequest(config.applicationId, request.requestId)) throw new Refusal('replayed-request');
      const row = classify(deps, request.operation);
      evaluation = await evaluate(deps, request, startedAt);
      Object.assign(entry, {
        keyRef: evaluation.keyRef, backend: config.keys[evaluation.keyRef]!.backend, member: evaluation.member,
        amount: evaluation.amount.toString(), decoded: evaluation.decoded, digests: evaluation.digests.map(hex),
        fundingIds: evaluation.fundingIds, approval: evaluation.approval,
      });
      if (request.keyRef !== null && request.keyRef !== evaluation.keyRef) throw new Refusal('key-not-in-deployment');

      checkCaps(row.caps!, await ledger.usage(config.applicationId, request.operation, evaluation.member, usageSince(startedAt)), startedAt, evaluation.amount);

      // Attempt rule: a later attempt is automatic only while no earlier one was signed.
      const prior = await ledger.intentAttempts(config.applicationId, request.operation, request.orderId);
      if (prior.some(p => p.attempt > request.attempt)) throw new Refusal('retry-out-of-sequence');
      if (prior.some(p => p.decision === 'signed')) {
        const confirmation = evaluation.retryConfirmation;
        const confirmedAt = confirmation ? Date.parse(confirmation.confirmedAt) : NaN;
        if (!confirmation || confirmation.forAttempt !== request.attempt || !(confirmedAt <= startedAt.getTime() + 60_000) || startedAt.getTime() - confirmedAt > RETRY_CONFIRMATION_MAX_AGE_MS) {
          throw new Refusal('retry-without-human-confirmation');
        }
      }
    }
  } catch (error) {
    if (error instanceof Refusal) {
      if (error.code === 'wrong-application') deps.alert('unpinned-caller', { requestId: entry.requestId });
      return refuse(error.code);
    }
    deps.alert('internal-error', { requestId: entry.requestId, message: error instanceof Error ? error.message : 'unknown' });
    return refuse('internal-error');
  }

  if (existing) {
    // The one permitted re-sign, over the identical bytes. It is not counted against the caps a second time.
    try {
      const signed = await signAndAssemble(deps, evaluation);
      const at = deps.now().toISOString();
      await ledger.recordSignature(existing.entry, { ...signed, at });
      await ledger.recordOutcome(existing.entry, { status: 'signed', txId: signed.txId, detail: 'resigned', at });
      return { decision: 'signed', reason: 'resigned', ...signed, ledgerRef: ledgerRef(existing.entry) };
    } catch (error) {
      return signingFailed(existing.entry, error);
    }
  }

  entry.decision = shadow ? 'would-sign' : 'signed';
  entry.reason = 'within-policy';
  const claimed = await ledger.claimIntent(entry);
  if (claimed !== 'recorded') {
    entry.decision = shadow ? 'would-refuse' : 'refused';
    return refuse(claimed === 'order-already-signed' ? 'already-signed-order' : claimed);
  }
  if (shadow) return { decision: 'would-sign', reason: entry.reason, signedTx: null, txId: null, ledgerRef: ledgerRef(entry) };

  // Live only. From here the attempt is spent in the ledger whatever happens.
  try {
    const signed = await signAndAssemble(deps, evaluation);
    const at = deps.now().toISOString();
    // The signature is stored before delivery is attempted, so a lost answer is repeated, never re-made.
    await ledger.recordSignature(entry, { ...signed, at });
    await ledger.recordOutcome(entry, { status: 'signed', txId: signed.txId, detail: null, at });
    return { decision: 'signed', reason: entry.reason, ...signed, ledgerRef: ledgerRef(entry) };
  } catch (error) {
    return signingFailed(entry, error);
  }
}
