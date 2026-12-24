// Strict canonical RLP. Anything non-canonical is refused, never repaired.
import { Refusal, concat, bigToBytes, bytesToBig } from './bytes.ts';

export type RlpItem = Uint8Array | RlpItem[];

function readLength(input: Uint8Array, at: number, size: number): number {
  if (size < 1 || size > 4 || at + size > input.length) throw new Refusal('rlp-length');
  if (input[at] === 0) throw new Refusal('rlp-length-leading-zero');
  let value = 0;
  for (let i = 0; i < size; i++) value = value * 256 + input[at + i]!;
  if (value <= 55) throw new Refusal('rlp-length-not-minimal');
  return value;
}

function decodeAt(input: Uint8Array, at: number, depth: number): { item: RlpItem; next: number } {
  if (depth > 4) throw new Refusal('rlp-too-deep');
  if (at >= input.length) throw new Refusal('rlp-truncated');
  const prefix = input[at]!;
  if (prefix < 0x80) return { item: input.slice(at, at + 1), next: at + 1 };
  let start: number, length: number;
  const isList = prefix >= 0xc0;
  const base = isList ? 0xc0 : 0x80;
  if (prefix - base <= 55) { length = prefix - base; start = at + 1; }
  else { const size = prefix - base - 55; length = readLength(input, at + 1, size); start = at + 1 + size; }
  const end = start + length;
  if (end > input.length) throw new Refusal('rlp-truncated');
  if (!isList) {
    if (length === 1 && input[start]! < 0x80) throw new Refusal('rlp-single-byte-not-minimal');
    return { item: input.slice(start, end), next: end };
  }
  const items: RlpItem[] = [];
  let cursor = start;
  while (cursor < end) {
    const decoded = decodeAt(input, cursor, depth + 1);
    if (decoded.next > end) throw new Refusal('rlp-list-overrun');
    items.push(decoded.item);
    cursor = decoded.next;
  }
  return { item: items, next: end };
}

export function rlpDecode(input: Uint8Array): RlpItem {
  const { item, next } = decodeAt(input, 0, 0);
  if (next !== input.length) throw new Refusal('rlp-trailing-bytes');
  return item;
}

function header(length: number, base: number): Uint8Array {
  if (length <= 55) return Uint8Array.of(base + length);
  const size = bigToBytes(BigInt(length));
  return concat(Uint8Array.of(base + 55 + size.length), size);
}

export function rlpEncode(item: RlpItem): Uint8Array {
  if (item instanceof Uint8Array) {
    if (item.length === 1 && item[0]! < 0x80) return item;
    return concat(header(item.length, 0x80), item);
  }
  const body = concat(...item.map(rlpEncode));
  return concat(header(body.length, 0xc0), body);
}

/** A canonical unsigned integer of at most `maxBytes` bytes. */
export function rlpUint(item: RlpItem | undefined, maxBytes: number, what: string): bigint {
  if (!(item instanceof Uint8Array)) throw new Refusal('rlp-not-integer', what);
  if (item.length > maxBytes) throw new Refusal('rlp-integer-too-long', what);
  if (item.length > 0 && item[0] === 0) throw new Refusal('rlp-integer-leading-zero', what);
  return bytesToBig(item);
}
