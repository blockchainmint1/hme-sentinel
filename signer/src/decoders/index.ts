// One decoder module per family. A family returns a full decode or throws a
// Refusal; there is no partial result. A deployment enables families by name.
import { Refusal } from '../bytes.ts';
import { decodeEvmErc20Transfer } from './evm-erc20.ts';
import type { EvmErc20Decode } from './evm-erc20.ts';
import { decodeTxcP2pkh, isCanonicalTxc } from './txc-p2pkh.ts';
import type { TxcDecode } from './txc-p2pkh.ts';

export type Decoded = EvmErc20Decode | TxcDecode;
export type Family = Decoded['family'];
export const FAMILIES: readonly Family[] = ['evm-erc20-transfer', 'txc-p2pkh'];

export function decode(family: string, enabled: readonly string[], raw: Uint8Array): Decoded {
  if (!enabled.includes(family)) throw new Refusal('decoder-not-enabled', family);
  switch (family) {
    case 'evm-erc20-transfer': return decodeEvmErc20Transfer(raw);
    case 'txc-p2pkh': {
      const tx = decodeTxcP2pkh(raw);
      if (!isCanonicalTxc(raw, tx)) throw new Refusal('txc-not-canonical');
      return tx;
    }
    default: throw new Refusal('decoder-unknown', family);
  }
}
