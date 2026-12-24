// Lambda entry. Configuration comes from the function's environment, set at install
// time and never from the event.
import { configFromEnv, handle } from './core.mjs';
import { awsPorts } from './aws.mjs';

const config = configFromEnv(process.env);
if (!process.env.SENTINEL_ALERT_TOPIC_ARN) throw new Error('sentinel config: SENTINEL_ALERT_TOPIC_ARN is required');
const ports = awsPorts({
  app: config.app,
  alertTopicArn: process.env.SENTINEL_ALERT_TOPIC_ARN,
  notifyTopicArn: process.env.SENTINEL_NOTIFY_TOPIC_ARN || null,
});

export async function handler(event) {
  const result = await handle(event, ports, config, new Date());
  const routine = result.action === 'none' && !result.incomplete && ['watching', 'stood-down', 'waiting', 'window passed'].includes(result.reason);
  if (!routine) console.log(JSON.stringify({ sentinel: config.app, ...result }));
  // Unfinished work is a failed run: the function-error alarm is the signal, and every tick tries again.
  if (result.incomplete) throw new Error(`sentinel incomplete: ${result.incomplete.join('; ').slice(0, 500)}`);
  return result;
}
