// Base58Check decoding for legacy P2PKH addresses.
import { Refusal, equal } from './bytes.ts';
import { sha256d } from './ecdsa.ts';

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function decodeP2pkhAddress(address: unknown, version: number): Uint8Array {
  if (typeof address !== 'string' || address.length < 26 || address.length > 35) throw new Refusal('address-format');
  let value = 0n;
  for (const char of address) {
    const digit = ALPHABET.indexOf(char);
    if (digit < 0) throw new Refusal('address-format');
    value = value * 58n + BigInt(digit);
  }
  let leading = 0;
  while (address[leading] === '1') leading++;
  let text = value === 0n ? '' : value.toString(16);
  if (text.length % 2) text = '0' + text;
  const body = Buffer.from(text, 'hex');
  const bytes = new Uint8Array(leading + body.length);
  bytes.set(body, leading);
  if (bytes.length !== 25) throw new Refusal('address-length');
  if (!equal(sha256d(bytes.slice(0, 21)).slice(0, 4), bytes.slice(21))) throw new Refusal('address-checksum');
  if (bytes[0] !== version) throw new Refusal('address-wrong-network');
  return bytes.slice(1, 21);
}
