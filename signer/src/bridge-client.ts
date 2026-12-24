// The only way work reaches the runtime: it calls the bridge (ruling of 19
// December). The runtime has no inbound endpoint. Every request is signed with
// the deployment's identity key; the bridge holds only the public half.
// The host comes from the reviewed policy and nothing in a response can change it.
import { randomBytes } from 'node:crypto';
import { concat, bigToBytes, hex } from './bytes.ts';
import { parseDerIntegers, sha256Once } from './ecdsa.ts';
import type { Config } from './config.ts';
import type { KmsSignPort } from './backends.ts';

export const WORK_PATH = '/api/public/signer/v1/work';
export const RESULTS_PATH = '/api/public/signer/v1/results';
export const PROTOCOL = 'HME-SIGNER-V1';

export interface HttpsRequest { host: string; path: string; method: 'GET' | 'POST'; headers: Record<string, string>; body: string }
export interface HttpsResponse { status: number; body: string; peerCertSha256: string }
/** One TLS request to exactly `host`, certificate checked against the public roots, redirects never followed. */
export type HttpsPort = (request: HttpsRequest) => Promise<HttpsResponse>;

/** Signs with the identity key. Returns the 64-byte r||s form. */
export interface IdentitySigner { sign(message: Uint8Array): Promise<Uint8Array> }

export class PullError extends Error {
  readonly code: string;
  constructor(code: string) { super(code); this.name = 'PullError'; this.code = code; }
}

/** What the identity key signs. The bridge rebuilds this string from the request it received. */
export function canonicalRequest(method: string, path: string, body: string, timestamp: string, nonce: string, keyId: string): string {
  return [PROTOCOL, method, path, hex(sha256Once(new TextEncoder().encode(body))), timestamp, nonce, keyId].join('\n');
}

export class KmsIdentitySigner implements IdentitySigner {
  readonly kms: KmsSignPort;
  readonly keyArn: string;
  constructor(kms: KmsSignPort, keyArn: string) { this.kms = kms; this.keyArn = keyArn; }
  async sign(message: Uint8Array): Promise<Uint8Array> {
    const { r, s } = parseDerIntegers(await this.kms.signDigest(this.keyArn, sha256Once(message)));
    return concat(bigToBytes(r, 32), bigToBytes(s, 32));
  }
}

export interface ResultBody { v: 1; workId: string; leaseToken: string; decision: string; reason: string; signedTx: string | null; txId: string | null; ledgerRef: string }

export class BridgeClient {
  readonly config: Config;
  readonly https: HttpsPort;
  readonly identity: IdentitySigner;
  readonly now: () => Date;
  readonly nonce: () => string;
  constructor(config: Config, https: HttpsPort, identity: IdentitySigner, now: () => Date, nonce: () => string = () => randomBytes(16).toString('hex')) {
    this.config = config; this.https = https; this.identity = identity; this.now = now; this.nonce = nonce;
  }

  private async call(method: 'GET' | 'POST', path: string, body: string): Promise<HttpsResponse> {
    // Two fixed paths on one fixed host. Nothing else can be asked for.
    if (path !== WORK_PATH && path !== RESULTS_PATH) throw new PullError('path-not-allowed');
    const timestamp = Math.floor(this.now().getTime() / 1000).toString(), nonce = this.nonce();
    const { identityKeyId, host } = this.config.bridge;
    const signature = hex(await this.identity.sign(new TextEncoder().encode(canonicalRequest(method, path, body, timestamp, nonce, identityKeyId))));
    const headers: Record<string, string> = { 'x-signer-key-id': identityKeyId, 'x-signer-timestamp': timestamp, 'x-signer-nonce': nonce, 'x-signer-signature': signature, accept: 'application/json' };
    if (method === 'POST') headers['content-type'] = 'application/json';
    const response = await this.https({ host, path, method, headers, body });
    // A redirect is an answer from somewhere that wants the runtime to go elsewhere. It never does.
    if (response.status >= 300 && response.status < 400) throw new PullError('redirect-refused');
    if (!/^[0-9a-f]{64}$/.test(response.peerCertSha256)) throw new PullError('peer-certificate-unreadable');
    return response;
  }

  async fetchWork(): Promise<{ items: unknown[]; peerCertSha256: string; receivedAt: string }> {
    const response = await this.call('GET', WORK_PATH, '');
    if (response.status !== 200) throw new PullError(`work-status-${response.status}`);
    let parsed: unknown;
    try { parsed = JSON.parse(response.body); } catch { throw new PullError('work-not-json'); }
    const record = parsed as { v?: unknown; items?: unknown };
    if (typeof parsed !== 'object' || parsed === null || record.v !== 1 || !Array.isArray(record.items) || record.items.length > 10 || Object.keys(parsed).length !== 2) throw new PullError('work-shape');
    return { items: record.items, peerCertSha256: response.peerCertSha256, receivedAt: this.now().toISOString() };
  }

  /** True when the bridge stored the decision. False when it refused it (not leased to us, or already answered). */
  async postResult(result: ResultBody): Promise<boolean> {
    const response = await this.call('POST', RESULTS_PATH, JSON.stringify(result));
    if (response.status === 200) return true;
    if (response.status === 409) return false;
    throw new PullError(`results-status-${response.status}`);
  }
}
