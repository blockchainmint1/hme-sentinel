// The only place a signature is requested. The key stays in KMS.
import { KMSClient, SignCommand } from '@aws-sdk/client-kms';
import type { KmsSignPort } from '../backends.ts';

export class AwsKms implements KmsSignPort {
  readonly client: Pick<KMSClient, 'send'>;
  constructor(region: string, client?: Pick<KMSClient, 'send'>) { this.client = client ?? new KMSClient({ region, maxAttempts: 1 }); }

  async signDigest(keyArn: string, digest: Uint8Array): Promise<Uint8Array> {
    // One attempt, no automatic retry: a second signature needs a person.
    const result = await this.client.send(new SignCommand({ KeyId: keyArn, Message: digest, MessageType: 'DIGEST', SigningAlgorithm: 'ECDSA_SHA_256' }));
    if (!result.Signature || result.KeyId !== keyArn || result.SigningAlgorithm !== 'ECDSA_SHA_256') throw new Error('Unexpected KMS signing answer');
    return new Uint8Array(result.Signature);
  }
}
