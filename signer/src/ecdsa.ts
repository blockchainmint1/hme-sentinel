// DER ECDSA signatures as AWS KMS returns them, low-S normalisation, and
// recovery against a pinned public key. No private key is ever handled here.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { Refusal, concat, equal, bigToBytes, bytesToBig } from './bytes.ts';

export const CURVE_N: bigint = secp256k1.Point.CURVE().n;
const HALF_N = CURVE_N >> 1n;

export interface Signature { r: bigint; s: bigint }

function derInteger(der: Uint8Array, at: number): { value: bigint; next: number } {
  if (der[at] !== 0x02) throw new Refusal('der-integer-tag');
  const length = der[at + 1];
  if (length === undefined || length < 1 || length > 33) throw new Refusal('der-integer-length');
  const start = at + 2, end = start + length;
  if (end > der.length) throw new Refusal('der-truncated');
  const first = der[start]!;
  if (first & 0x80) throw new Refusal('der-integer-negative');
  if (first === 0 && length > 1 && !(der[start + 1]! & 0x80)) throw new Refusal('der-integer-not-minimal');
  return { value: bytesToBig(der.slice(start, end)), next: end };
}

/** Strict DER: SEQUENCE of two minimal positive INTEGERs, nothing else. No curve is assumed. */
export function parseDerIntegers(der: Uint8Array): Signature {
  if (der.length < 8 || der.length > 72 || der[0] !== 0x30) throw new Refusal('der-sequence');
  if (der[1] !== der.length - 2) throw new Refusal('der-length');
  const r = derInteger(der, 2);
  const s = derInteger(der, r.next);
  if (s.next !== der.length) throw new Refusal('der-trailing-bytes');
  if (r.value < 1n || s.value < 1n) throw new Refusal('der-out-of-range');
  return { r: r.value, s: s.value };
}

/** A secp256k1 signature as KMS returns it for the operating keys. */
export function parseDerSignature(der: Uint8Array): Signature {
  const { r, s } = parseDerIntegers(der);
  if (r >= CURVE_N || s >= CURVE_N) throw new Refusal('der-out-of-range');
  return { r, s };
}

export function lowS(signature: Signature): Signature {
  return signature.s > HALF_N ? { r: signature.r, s: CURVE_N - signature.s } : signature;
}

function derPositive(value: bigint): Uint8Array {
  const raw = bigToBytes(value);
  const body = raw[0]! & 0x80 ? concat(Uint8Array.of(0), raw) : raw;
  return concat(Uint8Array.of(0x02, body.length), body);
}

export function encodeDerSignature(signature: Signature): Uint8Array {
  const body = concat(derPositive(signature.r), derPositive(signature.s));
  return concat(Uint8Array.of(0x30, body.length), body);
}

function compact(signature: Signature): Uint8Array {
  return concat(bigToBytes(signature.r, 32), bigToBytes(signature.s, 32));
}

export function assertPublicKey(compressed: Uint8Array): void {
  if (compressed.length !== 33 || (compressed[0] !== 2 && compressed[0] !== 3)) throw new Refusal('public-key-format');
  try { secp256k1.Point.fromBytes(compressed); } catch { throw new Refusal('public-key-not-on-curve'); }
}

/** True only for a low-S signature that verifies over the 32-byte digest. */
export function verifyDigest(signature: Signature, digest: Uint8Array, compressedPublicKey: Uint8Array): boolean {
  if (digest.length !== 32 || signature.s > HALF_N) return false;
  try { return secp256k1.verify(compact(signature), digest, compressedPublicKey, { prehash: false }); }
  catch { return false; }
}

/** Ethereum y-parity: the recovery bit that yields exactly the pinned key. */
export function recoveryBit(signature: Signature, digest: Uint8Array, compressedPublicKey: Uint8Array): 0 | 1 {
  const parsed = secp256k1.Signature.fromBytes(compact(signature), 'compact');
  for (const bit of [0, 1] as const) {
    try {
      if (equal(parsed.addRecoveryBit(bit).recoverPublicKey(digest).toBytes(true), compressedPublicKey)) return bit;
    } catch { /* try the other bit */ }
  }
  throw new Refusal('signature-does-not-recover-pinned-key');
}

export function sha256Once(data: Uint8Array): Uint8Array { return sha256(data); }
export function keccak256(data: Uint8Array): Uint8Array { return keccak_256(data); }
export function sha256d(data: Uint8Array): Uint8Array { return sha256(sha256(data)); }
export function hash160(data: Uint8Array): Uint8Array { return ripemd160(sha256(data)); }

export function ethAddress(compressedPublicKey: Uint8Array): Uint8Array {
  const uncompressed = secp256k1.Point.fromBytes(compressedPublicKey).toBytes(false);
  return keccak_256(uncompressed.slice(1)).slice(12);
}
