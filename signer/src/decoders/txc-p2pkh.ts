// TEXITcoin family: an unsigned legacy transaction whose outputs are all plain
// pay-to-public-key-hash. Any other output script (including OP_RETURN, which
// carries Omni token instructions) is refused.
import { Refusal, concat, hex } from '../bytes.ts';
import { sha256d, encodeDerSignature } from '../ecdsa.ts';
import type { Signature } from '../ecdsa.ts';

export interface TxcInput { txid: string; vout: number; sequence: number }
export interface TxcOutput { valueSats: bigint; pubKeyHash: string }
export interface TxcDecode {
  family: 'txc-p2pkh';
  version: number;
  inputs: TxcInput[];
  outputs: TxcOutput[];
  locktime: number;
}

const MAX_INPUTS = 50, MAX_OUTPUTS = 4, MAX_MONEY = 21_000_000_000n * 100_000_000n;

class Reader {
  at = 0;
  readonly bytes: Uint8Array;
  constructor(bytes: Uint8Array) { this.bytes = bytes; }
  take(length: number): Uint8Array {
    if (this.at + length > this.bytes.length) throw new Refusal('txc-truncated');
    const out = this.bytes.slice(this.at, this.at + length);
    this.at += length;
    return out;
  }
  u32(): number { return Buffer.from(this.take(4)).readUInt32LE(0); }
  u64(): bigint { return Buffer.from(this.take(8)).readBigUInt64LE(0); }
  /** Only single-byte counts are possible within the limits above. */
  count(): number {
    const value = this.take(1)[0]!;
    if (value >= 0xfd) throw new Refusal('txc-count-too-large');
    return value;
  }
}

export function p2pkhScript(pubKeyHash: Uint8Array): Uint8Array {
  if (pubKeyHash.length !== 20) throw new Refusal('txc-hash-length');
  return concat(Uint8Array.of(0x76, 0xa9, 0x14), pubKeyHash, Uint8Array.of(0x88, 0xac));
}

export function decodeTxcP2pkh(raw: Uint8Array): TxcDecode {
  if (raw.length < 60 || raw.length > 4096) throw new Refusal('txc-size');
  const reader = new Reader(raw);
  const version = reader.u32();
  if (version !== 1 && version !== 2) throw new Refusal('txc-version');
  const inputCount = reader.count();
  // A zero here is the segregated-witness marker; this family has none.
  if (inputCount < 1 || inputCount > MAX_INPUTS) throw new Refusal('txc-input-count');
  const inputs: TxcInput[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < inputCount; i++) {
    const txid = hex(reader.take(32).reverse());
    const vout = reader.u32();
    if (reader.count() !== 0) throw new Refusal('txc-input-already-has-script');
    const sequence = reader.u32();
    const key = `${txid}:${vout}`;
    if (seen.has(key)) throw new Refusal('txc-duplicate-input');
    seen.add(key);
    inputs.push({ txid, vout, sequence });
  }
  const outputCount = reader.count();
  if (outputCount < 1 || outputCount > MAX_OUTPUTS) throw new Refusal('txc-output-count');
  const outputs: TxcOutput[] = [];
  for (let i = 0; i < outputCount; i++) {
    const valueSats = reader.u64();
    if (valueSats < 1n || valueSats > MAX_MONEY) throw new Refusal('txc-output-value');
    if (reader.count() !== 25) throw new Refusal('txc-output-not-p2pkh');
    const script = reader.take(25);
    if (script[0] !== 0x76 || script[1] !== 0xa9 || script[2] !== 0x14 || script[23] !== 0x88 || script[24] !== 0xac) {
      throw new Refusal('txc-output-not-p2pkh');
    }
    outputs.push({ valueSats, pubKeyHash: hex(script.slice(3, 23)) });
  }
  const locktime = reader.u32();
  if (reader.at !== raw.length) throw new Refusal('txc-trailing-bytes');
  return { family: 'txc-p2pkh', version, inputs, outputs, locktime };
}

function u32(value: number): Uint8Array { const b = Buffer.alloc(4); b.writeUInt32LE(value); return new Uint8Array(b); }
function u64(value: bigint): Uint8Array { const b = Buffer.alloc(8); b.writeBigUInt64LE(value); return new Uint8Array(b); }
function withLength(script: Uint8Array): Uint8Array {
  if (script.length >= 0xfd) throw new Refusal('txc-script-too-long');
  return concat(Uint8Array.of(script.length), script);
}

function serialize(tx: TxcDecode, inputScripts: Uint8Array[]): Uint8Array {
  const parts: Uint8Array[] = [u32(tx.version), Uint8Array.of(tx.inputs.length)];
  tx.inputs.forEach((input, i) => {
    parts.push(new Uint8Array(Buffer.from(input.txid, 'hex')).reverse(), u32(input.vout), withLength(inputScripts[i]!), u32(input.sequence));
  });
  parts.push(Uint8Array.of(tx.outputs.length));
  for (const output of tx.outputs) parts.push(u64(output.valueSats), withLength(p2pkhScript(new Uint8Array(Buffer.from(output.pubKeyHash, 'hex')))));
  parts.push(u32(tx.locktime));
  return concat(...parts);
}

/** Legacy SIGHASH_ALL digest for one input spending `previousScript`. */
export function txcSighashAll(tx: TxcDecode, inputIndex: number, previousScript: Uint8Array): Uint8Array {
  if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= tx.inputs.length) throw new Refusal('txc-input-index');
  const scripts = tx.inputs.map((_, i) => (i === inputIndex ? previousScript : new Uint8Array(0)));
  return sha256d(concat(serialize(tx, scripts), u32(1)));
}

export function assembleTxcSigned(tx: TxcDecode, signatures: Signature[], compressedPublicKey: Uint8Array): { signedTx: Uint8Array; txId: string } {
  if (signatures.length !== tx.inputs.length) throw new Refusal('txc-signature-count');
  const scripts = signatures.map(signature => {
    const der = concat(encodeDerSignature(signature), Uint8Array.of(0x01));
    return concat(withLength(der), withLength(compressedPublicKey));
  });
  const signedTx = serialize(tx, scripts);
  return { signedTx, txId: hex(sha256d(signedTx).reverse()) };
}

/** Round trip: the bytes handed in must be exactly what this decoder would write. */
export function isCanonicalTxc(raw: Uint8Array, tx: TxcDecode): boolean {
  const again = serialize(tx, tx.inputs.map(() => new Uint8Array(0)));
  return again.length === raw.length && again.every((byte, i) => byte === raw[i]);
}
