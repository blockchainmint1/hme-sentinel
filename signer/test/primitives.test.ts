import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ethers } from 'ethers';
import { fromHex, hex, Refusal } from '../src/bytes.ts';
import { rlpDecode, rlpEncode } from '../src/rlp.ts';
import { CURVE_N, encodeDerSignature, ethAddress, lowS, parseDerSignature, recoveryBit, verifyDigest } from '../src/ecdsa.ts';
import { decodeP2pkhAddress } from '../src/base58.ts';
import { txcAddress } from './harness.ts';

const refused = (code: string) => (error: unknown) => error instanceof Refusal && error.code === code;

test('RLP round-trips the Ethereum reference vectors', () => {
  for (const [encoded, value] of [['80', ''], ['00', '00'], ['7f', '7f'], ['8180', '80'], ['83646f67', '646f67']] as const) {
    assert.equal(hex(rlpDecode(fromHex(encoded)) as Uint8Array), value);
    assert.equal(hex(rlpEncode(fromHex(value))), encoded);
  }
  assert.deepEqual(rlpDecode(fromHex('c0')), []);
  const long = new Uint8Array(60).fill(1);
  assert.deepEqual(rlpDecode(rlpEncode([long, [long]])), [long, [long]]);
});

test('RLP refuses every non-canonical form', () => {
  assert.throws(() => rlpDecode(fromHex('8100')), refused('rlp-single-byte-not-minimal'));
  assert.throws(() => rlpDecode(fromHex('b801aa')), refused('rlp-length-not-minimal'));
  assert.throws(() => rlpDecode(fromHex('b90001' + 'aa')), refused('rlp-length-leading-zero'));
  assert.throws(() => rlpDecode(fromHex('83646f')), refused('rlp-truncated'));
  assert.throws(() => rlpDecode(fromHex('8000')), refused('rlp-trailing-bytes'));
  assert.throws(() => rlpDecode(fromHex('c28100')), refused('rlp-single-byte-not-minimal'));
});

test('DER parsing is strict and low-S normalisation gives the canonical twin', () => {
  const secret = secp256k1.utils.randomSecretKey(), publicKey = secp256k1.getPublicKey(secret, true);
  const digest = ethers.getBytes(ethers.keccak256('0x1234'));
  const compact = secp256k1.sign(digest, secret, { prehash: false });
  const low = { r: BigInt('0x' + hex(compact.slice(0, 32))), s: BigInt('0x' + hex(compact.slice(32))) };
  const high = { r: low.r, s: CURVE_N - low.s };
  assert.deepEqual(parseDerSignature(encodeDerSignature(low)), low);
  assert.deepEqual(lowS(parseDerSignature(encodeDerSignature(high))), low);
  assert.equal(verifyDigest(low, digest, publicKey), true);
  assert.equal(verifyDigest(high, digest, publicKey), false, 'a high-S signature is never accepted');
  assert.equal(verifyDigest(low, digest, secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), true)), false);

  // The recovery bit must make Ethereum recover exactly the pinned key's address.
  const bit = recoveryBit(low, digest, publicKey);
  const recovered = ethers.recoverAddress(digest, { r: ethers.toBeHex(low.r, 32), s: ethers.toBeHex(low.s, 32), yParity: bit });
  assert.equal(recovered.toLowerCase(), '0x' + hex(ethAddress(publicKey)));
  assert.equal(ethers.computeAddress('0x' + hex(publicKey)).toLowerCase(), '0x' + hex(ethAddress(publicKey)));

  const der = encodeDerSignature(low);
  const anyDer = (error: unknown) => error instanceof Refusal && error.code.startsWith('der-');
  assert.throws(() => parseDerSignature(Uint8Array.of(...der, 0)), anyDer);
  assert.throws(() => parseDerSignature(der.slice(0, -1)), anyDer);
  assert.throws(() => parseDerSignature(fromHex('3007020101020101' + '00')), refused('der-trailing-bytes'));
  assert.throws(() => parseDerSignature(fromHex('30070201010202' + '0001')), refused('der-integer-not-minimal'));
  assert.throws(() => parseDerSignature(fromHex('3006020181020101')), refused('der-integer-negative'));
  assert.throws(() => parseDerSignature(fromHex('3006020100020101')), refused('der-out-of-range'));
});

test('known vector: fixed DER signature normalises to the expected low-S value', () => {
  // r = 1, s = n - 1 (high). Low-S twin is s = 1.
  const der = encodeDerSignature({ r: 1n, s: CURVE_N - 1n });
  assert.equal(hex(der), '3026020101022100fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140');
  assert.deepEqual(lowS(parseDerSignature(der)), { r: 1n, s: 1n });
});

test('address decoding checks the checksum and the network', () => {
  const hash = new Uint8Array(20).fill(7), address = txcAddress(hash);
  assert.equal(hex(decodeP2pkhAddress(address, 0x42)), hex(hash));
  assert.throws(() => decodeP2pkhAddress(address, 0x30), refused('address-wrong-network'));
  const broken = address.slice(0, -1) + (address.endsWith('1') ? '2' : '1');
  assert.throws(() => decodeP2pkhAddress(broken, 0x42), refused('address-checksum'));
});
