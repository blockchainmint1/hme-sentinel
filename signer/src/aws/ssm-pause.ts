// The pause switches: two settings in the signer account that only the
// administrator can change. Read on every request, never cached. Anything
// other than both reading exactly "run" stops signing.
import { SSMClient, GetParametersCommand } from '@aws-sdk/client-ssm';
import type { Config } from '../config.ts';
import type { PauseSource } from '../ports.ts';

export class SsmPause implements PauseSource {
  readonly client: Pick<SSMClient, 'send'>;
  readonly names: Config['pauseParameters'];
  constructor(config: Config, client?: Pick<SSMClient, 'send'>) {
    this.client = client ?? new SSMClient({ region: config.region });
    this.names = config.pauseParameters;
  }

  async state(): Promise<'run' | 'paused-global' | 'paused-application' | 'unreadable'> {
    try {
      const result = await this.client.send(new GetParametersCommand({ Names: [this.names.global, this.names.application] }));
      const value = (name: string) => result.Parameters?.find(p => p.Name === name)?.Value;
      const global = value(this.names.global), application = value(this.names.application);
      if (global === undefined || application === undefined || (result.InvalidParameters?.length ?? 0) > 0) return 'unreadable';
      if (global !== 'run') return 'paused-global';
      if (application !== 'run') return 'paused-application';
      return 'run';
    } catch {
      return 'unreadable';
    }
  }
}
