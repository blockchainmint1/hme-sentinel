import test from 'node:test';
import assert from 'node:assert/strict';
import * as bitcoin from 'bitcoinjs-lib';
import * as ecc from '@bitcoinerlab/secp256k1';
import { ethers } from 'ethers';
import { fromHex, hex, Refusal } from '../src/bytes.ts';
import { decode } from '../src/decoders/index.ts';
import { decodeEvmErc20Transfer, assembleEvmSigned } from '../src/decoders/evm-erc20.ts';
import { decodeTxcP2pkh, txcSighashAll, assembleTxcSigned, p2pkhScript } from '../src/decoders/txc-p2pkh.ts';
import { hash160, lowS, parseDerSignature, recoveryBit, ethAddress } from '../src/ecdsa.ts';
import { FakeKms, testKey, payoutTx, RECIPIENT, USDC_ETH, world, gasTx, GAS_INPUT_TXID } from './harness.ts';

const refused = (code: string) => (error: unknown) => error instanceof Refusal && error.code === code;
const ALL = ['evm-erc20-transfer', 'txc-p2pkh'];

test('EVM decoder reads exactly what ethers wrote', () => {
  const raw = fromHex(payoutTx({ amount: 123_456_789n, nonce: 41 }));
  const tx = decodeEvmErc20Transfer(raw);
  assert.deepEqual(
    { chainId: tx.chainId, nonce: tx.nonce, token: tx.token, recipient: tx.recipient, amount: tx.amount, gasLimit: tx.gasLimit, maxFeePerGas: tx.maxFeePerGas },
    { chainId: 1n, nonce: 41n, token: USDC_ETH, recipient: RECIPIENT, amount: 123_456_789n, gasLimit: 90_000n, maxFeePerGas: 30_000_000_000n },
  );
  assert.equal('0x' + hex(tx.digest), ethers.Transaction.from('0x' + hex(raw)).unsignedHash);
  assert.equal(tx.maxFeeWei, 90_000n * 30_000_000_000n);
});

test('EVM decoder refuses anything that is not one plain token transfer', () => {
  const iface = new ethers.Interface(['function approve(address,uint256)', 'function transfer(address,uint256)']);
  assert.throws(() => decodeEvmErc20Transfer(fromHex(payoutTx({ data: iface.encodeFunctionData('approve', [RECIPIENT, 1n]) }))), refused('evm-not-transfer'));
  assert.throws(() => decodeEvmErc20Transfer(fromHex(payoutTx({ value: 1n }))), refused('evm-value-not-zero'));
  assert.throws(() => decodeEvmErc20Transfer(fromHex(payoutTx({ data: iface.encodeFunctionData('transfer', [RECIPIENT, 1n]) + '00' }))), refused('evm-calldata-length'));
  assert.throws(() => decodeEvmErc20Transfer(fromHex(payoutTx({ data: '0xa9059cbb' + '01'.padStart(24, '0') + RECIPIENT.slice(2) + '1'.padStart(64, '0') }))), refused('evm-recipient-padding'));
  const legacy = ethers.Transaction.from({ type: 0, chainId: 1, nonce: 1, to: USDC_ETH, gasPrice: 1n, gasLimit: 90_000n, data: iface.encodeFunctionData('transfer', [RECIPIENT, 1n]) });
  assert.throws(() => decodeEvmErc20Transfer(fromHex(legacy.unsignedSerialized.slice(2))), refused('evm-not-eip1559'));
  const withList = ethers.Transaction.from({ type: 2, chainId: 1, nonce: 1, to: USDC_ETH, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n, gasLimit: 90_000n, data: iface.encodeFunctionData('transfer', [RECIPIENT, 1n]), accessList: [{ address: RECIPIENT, storageKeys: [] }] });
  assert.throws(() => decodeEvmErc20Transfer(fromHex(withList.unsignedSerialized.slice(2))), refused('evm-access-list'));
  const signed = fromHex(payoutTx());
  assert.throws(() => decodeEvmErc20Transfer(Uint8Array.of(...signed, 0)), refused('rlp-trailing-bytes'));
  assert.throws(() => decode('evm-erc20-transfer', ['txc-p2pkh'], signed), refused('decoder-not-enabled'));
  assert.throws(() => decode('solana-transfer', ALL, signed), refused('decoder-not-enabled'));
});

test('EVM signature from a KMS-style DER answer yields a transaction ethers accepts', async () => {
  for (const highS of [false, true]) {
    const key = testKey(2), kms = new FakeKms([key]);
    kms.highS = highS;
    const raw = fromHex(payoutTx());
    const tx = decodeEvmErc20Transfer(raw);
    const signature = lowS(parseDerSignature(await kms.signDigest(key.arn, tx.digest)));
    const { signedTx, txId } = assembleEvmSigned(raw, signature, recoveryBit(signature, tx.digest, key.publicKey));
    const parsed = ethers.Transaction.from('0x' + hex(signedTx));
    assert.equal(parsed.from!.toLowerCase(), '0x' + hex(ethAddress(key.publicKey)));
    assert.equal(parsed.hash, txId);
    assert.equal(parsed.unsignedSerialized, '0x' + hex(raw), 'signing changed no reviewed field');
  }
});

test('TXC decoder reads exactly what bitcoinjs wrote and computes the same digest', () => {
  const w = world();
  const raw = fromHex(gasTx(w));
  const tx = decodeTxcP2pkh(raw);
  assert.deepEqual(tx.inputs, [{ txid: GAS_INPUT_TXID, vout: 0, sequence: 0xffffffff }]);
  assert.deepEqual(tx.outputs.map(o => o.valueSats), [500_000n, 9_400_000n]);
  const script = p2pkhScript(hash160(w.keys.gas.publicKey));
  const reference = bitcoin.Transaction.fromBuffer(Buffer.from(raw)).hashForSignature(0, script, bitcoin.Transaction.SIGHASH_ALL);
  assert.equal(hex(txcSighashAll(tx, 0, script)), hex(reference));
});

test('TXC decoder refuses token instructions, witness data, signed inputs and stray bytes', () => {
  const w = world();
  const opReturn = bitcoin.script.compile([bitcoin.opcodes['OP_RETURN']!, Buffer.from('6f6d6e69000000000000002700000000000f4240', 'hex')]);
  assert.throws(() => decodeTxcP2pkh(fromHex(gasTx(w, { extraScript: opReturn }))), refused('txc-output-not-p2pkh'));
  const good = fromHex(gasTx(w));
  assert.throws(() => decodeTxcP2pkh(Uint8Array.of(...good, 0)), refused('txc-trailing-bytes'));
  const witness = Uint8Array.of(...good.slice(0, 4), 0x00, 0x01, ...good.slice(4));
  assert.throws(() => decodeTxcP2pkh(witness), refused('txc-input-count'));
  const signed = bitcoin.Transaction.fromBuffer(Buffer.from(good));
  signed.setInputScript(0, Buffer.from('51', 'hex'));
  assert.throws(() => decodeTxcP2pkh(new Uint8Array(signed.toBuffer())), refused('txc-input-already-has-script'));
  const twice = new bitcoin.Transaction();
  twice.addInput(Buffer.alloc(32, 1), 0); twice.addInput(Buffer.alloc(32, 1), 0);
  twice.addOutput(p2pkhScript(new Uint8Array(20)), 1n);
  assert.throws(() => decodeTxcP2pkh(new Uint8Array(twice.toBuffer())), refused('txc-duplicate-input'));
});

test('TXC signature assembles into a transaction whose input script verifies', async () => {
  const w = world();
  w.kms.highS = true;
  const raw = fromHex(gasTx(w));
  const tx = decodeTxcP2pkh(raw);
  const script = p2pkhScript(hash160(w.keys.gas.publicKey));
  const digest = txcSighashAll(tx, 0, script);
  const signature = lowS(parseDerSignature(await w.kms.signDigest(w.keys.gas.arn, digest)));
  const { signedTx, txId } = assembleTxcSigned(tx, [signature], w.keys.gas.publicKey);
  const parsed = bitcoin.Transaction.fromBuffer(Buffer.from(signedTx));
  assert.equal(parsed.getId(), txId);
  const chunks = bitcoin.script.decompile(parsed.ins[0]!.script)!;
  const decoded = bitcoin.script.signature.decode(chunks[0] as Uint8Array);
  assert.equal(decoded.hashType, bitcoin.Transaction.SIGHASH_ALL);
  assert.equal(hex(chunks[1] as Uint8Array), hex(w.keys.gas.publicKey));
  assert.equal(ecc.verify(digest, w.keys.gas.publicKey, decoded.signature, true), true, 'strict low-S verification');
  assert.equal(hex(parsed.outs[0]!.script), hex(bitcoin.Transaction.fromBuffer(Buffer.from(raw)).outs[0]!.script));
});
