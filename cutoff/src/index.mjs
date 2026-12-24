// Lambda entry. Configuration comes from the function's environment, set at install
// time and never from the event.
import { configFromEnv, handle } from './core.mjs';
import { awsPorts } from './aws.mjs';

const config = configFromEnv(process.env);
if (!process.env.SENTINEL_ALERT_TOPIC_ARN) throw new Error('sentinel config: SENTINEL_ALERT_TOPIC_ARN is required');
if (!process.env.SENTINEL_STATE_TABLE) throw new Error('sentinel config: SENTINEL_STATE_TABLE is required');
const ports = awsPorts({
  app: config.app,
  alertTopicArn: process.env.SENTINEL_ALERT_TOPIC_ARN,
  notifyTopicArn: process.env.SENTINEL_NOTIFY_TOPIC_ARN || null,
  stateTable: process.env.SENTINEL_STATE_TABLE,
});

export async function handler(event) {
  const result = await handle(event, ports, config, new Date());
  const routine = result.action === 'none' && !result.incomplete && ['watching', 'stood-down', 'waiting', 'window passed'].includes(result.reason);
  if (!routine) console.log(JSON.stringify({ sentinel: config.app, ...result }));
  if (event?.sentinel === 'tick') {
    // One line per finished tick, read by CloudWatch as two metrics. An alarm outside this function
    // fires if TickCompleted stops arriving, and another while UnfinishedWork is above zero. A tick
    // that owes work is therefore a normal run, not a failed one; every later tick tries again.
    // Written straight to standard output as one bare JSON line: console.log may add a prefix,
    // and a prefixed line is not read as a metric.
    process.stdout.write(`${JSON.stringify({
      _aws: { Timestamp: Date.now(), CloudWatchMetrics: [{ Namespace: 'HMESentinel', Dimensions: [['App']], Metrics: [{ Name: 'TickCompleted', Unit: 'Count' }, { Name: 'UnfinishedWork', Unit: 'Count' }] }] },
      App: config.app, TickCompleted: 1, UnfinishedWork: result.incomplete ? result.incomplete.length : 0,
    })}\n`);
    return result;
  }
  // A tripwire or manual sever that could not finish is a failed run, so its caller sees it.
  if (result.incomplete) throw new Error(`sentinel incomplete: ${result.incomplete.join('; ').slice(0, 500)}`);
  return result;
}
