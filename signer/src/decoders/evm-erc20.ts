// EVM family: an unsigned EIP-1559 transaction that is exactly one ERC-20
// transfer(address,uint256). Anything else is refused; nothing is "partly decoded".
import { Refusal, concat, equal, hex, bytesToBig, bigToBytes } from '../bytes.ts';
import { rlpDecode, rlpEncode, rlpUint } from '../rlp.ts';
import type { RlpItem } from '../rlp.ts';
import { keccak256 } from '../ecdsa.ts';
import type { Signature } from '../ecdsa.ts';

const TRANSFER_SELECTOR = Uint8Array.of(0xa9, 0x05, 0x9c, 0xbb);

export interface EvmErc20Decode {
  family: 'evm-erc20-transfer';
  chainId: bigint;
  nonce: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gasLimit: bigint;
  /** 0x-prefixed lowercase. */
  token: string;
  recipient: string;
  amount: bigint;
  /** gasLimit * maxFeePerGas: the most this transaction can spend on fees. */
  maxFeeWei: bigint;
  digest: Uint8Array;
}

function fields(raw: Uint8Array): RlpItem[] {
  if (raw.length < 2 || raw.length > 512 || raw[0] !== 0x02) throw new Refusal('evm-not-eip1559');
  const decoded = rlpDecode(raw.slice(1));
  if (decoded instanceof Uint8Array || decoded.length !== 9) throw new Refusal('evm-field-count');
  if (!equal(concat(Uint8Array.of(0x02), rlpEncode(decoded)), raw)) throw new Refusal('evm-not-canonical');
  return decoded;
}

export function decodeEvmErc20Transfer(raw: Uint8Array): EvmErc20Decode {
  const [chainId, nonce, tip, maxFee, gasLimit, to, value, data, accessList] = fields(raw);
  if (!(to instanceof Uint8Array) || to.length !== 20) throw new Refusal('evm-to');
  if (!(value instanceof Uint8Array) || value.length !== 0) throw new Refusal('evm-value-not-zero');
  if (!Array.isArray(accessList) || accessList.length !== 0) throw new Refusal('evm-access-list');
  if (!(data instanceof Uint8Array) || data.length !== 68) throw new Refusal('evm-calldata-length');
  if (!equal(data.slice(0, 4), TRANSFER_SELECTOR)) throw new Refusal('evm-not-transfer');
  if (!equal(data.slice(4, 16), new Uint8Array(12))) throw new Refusal('evm-recipient-padding');
  const decode: EvmErc20Decode = {
    family: 'evm-erc20-transfer',
    chainId: rlpUint(chainId, 8, 'chainId'),
    nonce: rlpUint(nonce, 8, 'nonce'),
    maxPriorityFeePerGas: rlpUint(tip, 16, 'maxPriorityFeePerGas'),
    maxFeePerGas: rlpUint(maxFee, 16, 'maxFeePerGas'),
    gasLimit: rlpUint(gasLimit, 8, 'gasLimit'),
    token: '0x' + hex(to),
    recipient: '0x' + hex(data.slice(16, 36)),
    amount: bytesToBig(data.slice(36, 68)),
    maxFeeWei: 0n,
    digest: keccak256(raw),
  };
  if (decode.maxPriorityFeePerGas > decode.maxFeePerGas) throw new Refusal('evm-tip-above-max-fee');
  decode.maxFeeWei = decode.gasLimit * decode.maxFeePerGas;
  return decode;
}

/** The broadcastable transaction: the reviewed fields plus yParity, r, s. */
export function assembleEvmSigned(raw: Uint8Array, signature: Signature, yParity: 0 | 1): { signedTx: Uint8Array; txId: string } {
  const items = fields(raw);
  const signedTx = concat(Uint8Array.of(0x02), rlpEncode([
    ...items, yParity ? Uint8Array.of(1) : new Uint8Array(0), bigToBytes(signature.r), bigToBytes(signature.s),
  ]));
  return { signedTx, txId: '0x' + hex(keccak256(signedTx)) };
}
