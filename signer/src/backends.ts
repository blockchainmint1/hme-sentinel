// Signer backends (amendment A2). Only the KMS-native backend exists: the key
// never leaves KMS and this process never holds key material.
import { Refusal } from './bytes.ts';
import type { Config } from './config.ts';
import type { SignerBackend } from './ports.ts';

export interface KmsSignPort { signDigest(keyArn: string, digest: Uint8Array): Promise<Uint8Array> }

export class KmsNativeSigner implements SignerBackend {
  readonly name = 'kms-native' as const;
  readonly config: Config;
  readonly kms: KmsSignPort;
  constructor(config: Config, kms: KmsSignPort) { this.config = config; this.kms = kms; }

  async sign(keyRef: string, digest: Uint8Array): Promise<Uint8Array> {
    const key = this.config.keys[keyRef];
    if (!key || key.backend !== this.name) throw new Refusal('key-not-in-deployment');
    if (digest.length !== 32) throw new Refusal('digest-length');
    return this.kms.signDigest(key.kmsKeyArn, digest);
  }
}
