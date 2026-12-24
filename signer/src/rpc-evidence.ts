// The signer's own chain reads. Endpoints and credentials come from the
// signer's own secret; the application never holds them. Every failure throws,
// which the engine turns into a refusal: no evidence, no signature.
import type { Config } from './config.ts';
import type { ChainEvidence } from './ports.ts';

export interface RpcSecret { txc: { url: string; username: string; password: string }; evm: Record<string, { url: string }> }
type Fetch = (url: string, init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export function parseRpcSecret(text: string, config: Config): RpcSecret {
  const secret = JSON.parse(text) as RpcSecret;
  const https = (url: unknown): string => {
    if (typeof url !== 'string' || new URL(url).protocol !== 'https:') throw new Error('RPC endpoints must be https');
    return url;
  };
  https(secret?.txc?.url);
  if (typeof secret.txc.username !== 'string' || typeof secret.txc.password !== 'string') throw new Error('TXC RPC credentials missing');
  for (const network of Object.keys(config.payout.networks)) https(secret?.evm?.[network]?.url);
  return secret;
}

/** Exact decimal-to-units conversion for values a node reports with up to 8 decimals. */
export function decimalToUnits(value: unknown): bigint {
  const text = typeof value === 'number' ? value.toFixed(8) : value;
  if (typeof text !== 'string' || !/^\d{1,12}(?:\.\d{1,8})?$/.test(text)) throw new Error('Unreadable amount from node');
  const [whole, fraction = ''] = text.split('.');
  return BigInt(whole!) * 100_000_000n + BigInt(fraction.padEnd(8, '0'));
}

export class RpcEvidence implements ChainEvidence {
  readonly config: Config;
  readonly secret: RpcSecret;
  readonly fetch: Fetch;
  constructor(config: Config, secret: RpcSecret, fetchImpl: Fetch = fetch as unknown as Fetch) { this.config = config; this.secret = secret; this.fetch = fetchImpl; }

  private async call(url: string, method: string, params: unknown[], auth?: string): Promise<unknown> {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (auth) headers['authorization'] = auth;
    const response = await this.fetch(url, { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(8000) });
    const body = await response.json() as { result?: unknown; error?: { code?: number } | null };
    if (body?.error) return { rpcError: body.error.code ?? 0 };
    if (!response.ok || !body || !('result' in body)) throw new Error(`RPC ${method} failed with status ${response.status}`);
    return body.result;
  }
  private txc(method: string, params: unknown[]): Promise<unknown> {
    const { url, username, password } = this.secret.txc;
    return this.call(url, method, params, 'Basic ' + Buffer.from(`${username}:${password}`).toString('base64'));
  }

  async txcPrevout(txid: string, vout: number) {
    // Third argument false: an unconfirmed output in the mempool does not count.
    const result = await this.txc('gettxout', [txid, vout, false]) as { rpcError?: number; value?: unknown; confirmations?: unknown; scriptPubKey?: { hex?: unknown } } | null;
    if (result === null) return null; // spent or never existed
    if (result.rpcError !== undefined) throw new Error('TXC node refused gettxout');
    const { confirmations, scriptPubKey } = result;
    if (typeof confirmations !== 'number' || !Number.isInteger(confirmations) || typeof scriptPubKey?.hex !== 'string') throw new Error('Unreadable gettxout answer');
    return { scriptHex: scriptPubKey.hex.toLowerCase(), valueSats: decimalToUnits(result.value), confirmations };
  }

  async omniTransfer(txid: string, receiver: string) {
    const r = await this.txc('omni_gettransaction', [txid]) as Record<string, unknown> | null;
    if (r === null) return null;
    if (r['rpcError'] !== undefined) {
      if (r['rpcError'] === -5) return null; // the node's "no such transaction"
      throw new Error('TXC node refused omni_gettransaction');
    }
    if (typeof r['txid'] !== 'string' || r['txid'].toLowerCase() !== txid) throw new Error('Node answered for a different transaction');
    const confirmations = Number(r['confirmations']);
    const invalid = { valid: false, confirmations: 0, propertyId: 0, amountUnits: 0n };
    if (r['valid'] !== true || !Number.isInteger(confirmations) || confirmations < 0) return invalid;
    // Simple send: token, receiver and amount are at the top level.
    if (Number(r['type_int']) === 0) {
      if (r['referenceaddress'] !== receiver) return invalid;
      return { valid: true, confirmations, propertyId: Number(r['propertyid']), amountUnits: decimalToUnits(r['amount']) };
    }
    // Send to many: exactly one receiver line may name this address; never infer from a total.
    const lines = r['receivers'] ?? r['recipients'];
    if (Number(r['type_int']) === 7 && Array.isArray(lines)) {
      const mine = (lines as Record<string, unknown>[]).filter(line => line?.['address'] === receiver);
      if (mine.length !== 1 || mine[0]!['propertyid'] == null) return invalid;
      if (r['propertyid'] != null && Number(r['propertyid']) !== Number(mine[0]!['propertyid'])) return invalid;
      return { valid: true, confirmations, propertyId: Number(mine[0]!['propertyid']), amountUnits: decimalToUnits(mine[0]!['amount']) };
    }
    return invalid;
  }

  async evmConfirmedNonce(network: string, address: string): Promise<bigint> {
    const endpoint = this.secret.evm[network], expected = this.config.payout.networks[network];
    if (!endpoint || !expected) throw new Error('No RPC endpoint for this network');
    const quantity = (value: unknown): bigint => {
      if (typeof value !== 'string' || !/^0x(0|[1-9a-f][0-9a-f]{0,15})$/.test(value)) throw new Error('Unreadable EVM RPC answer');
      return BigInt(value);
    };
    // The endpoint must be the chain the policy names, or its nonce means nothing.
    if (quantity(await this.call(endpoint.url, 'eth_chainId', [])) !== expected.chainId) throw new Error('RPC endpoint is on the wrong chain');
    return quantity(await this.call(endpoint.url, 'eth_getTransactionCount', [address, 'latest']));
  }
}
