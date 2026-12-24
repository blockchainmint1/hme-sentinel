// Byte helpers. No dependency, no I/O.
export class Refusal extends Error {
  readonly code: string;
  constructor(code: string, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'Refusal';
    this.code = code;
  }
}

const HEX = /^(?:[0-9a-f]{2})*$/;

export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

/** Strict lowercase hex, no prefix, even length. */
export function fromHex(text: string): Uint8Array {
  if (typeof text !== 'string' || !HEX.test(text)) throw new Refusal('bad-hex');
  return new Uint8Array(Buffer.from(text, 'hex'));
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function bytesToBig(bytes: Uint8Array): bigint {
  return bytes.length === 0 ? 0n : BigInt('0x' + hex(bytes));
}

/** Big-endian. With no length: minimal encoding, zero is empty. */
export function bigToBytes(value: bigint, length?: number): Uint8Array {
  if (value < 0n) throw new Refusal('negative-integer');
  let text = value === 0n ? '' : value.toString(16);
  if (text.length % 2) text = '0' + text;
  const raw = new Uint8Array(Buffer.from(text, 'hex'));
  if (length === undefined) return raw;
  if (raw.length > length) throw new Refusal('integer-too-long');
  const out = new Uint8Array(length);
  out.set(raw, length - raw.length);
  return out;
}

/** Non-negative decimal integer string with no sign, spaces or leading zeros. */
export function parseUnits(text: unknown, what: string): bigint {
  if (typeof text !== 'string' || !/^(?:0|[1-9][0-9]{0,38})$/.test(text)) throw new Refusal('bad-integer', what);
  return BigInt(text);
}
