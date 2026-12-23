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
  if (result.action !== 'none' || result.reason === 'disarmed') console.log(JSON.stringify({ sentinel: config.app, ...result }));
  return result;
}
