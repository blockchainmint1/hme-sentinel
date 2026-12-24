// Lambda entry. Started only by the schedule rule, once a minute. There is no
// function URL, API Gateway route or any other inbound endpoint (amendment A7):
// the runtime calls the bridge for work and is never called by it.
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { SecretsManagerClient, GetSecretValueCommand } from '@aws-sdk/client-secrets-manager';
import { loadConfig } from './config.ts';
import { ClaimsFactsSource } from './facts.ts';
import { KmsNativeSigner } from './backends.ts';
import { RpcEvidence, parseRpcSecret } from './rpc-evidence.ts';
import { AwsKms } from './aws/kms.ts';
import { DynamoLedger } from './aws/dynamo-ledger.ts';
import { SsmPause } from './aws/ssm-pause.ts';
import { BridgeClient, KmsIdentitySigner } from './bridge-client.ts';
import { nodeHttps } from './https-node.ts';
import { runLoop } from './poller.ts';
import type { PollDeps, RunSummary } from './poller.ts';

let runtime: Promise<PollDeps> | null = null;

async function start(): Promise<PollDeps> {
  const read = (name: string) => fs.readFileSync(new URL(`./${name}`, import.meta.url), 'utf8');
  const policyText = read('policy.json'), deploymentText = read('deployment.json');
  const config = loadConfig(JSON.parse(policyText), JSON.parse(deploymentText));
  const secret = await new SecretsManagerClient({ region: config.region }).send(new GetSecretValueCommand({ SecretId: config.rpcSecretName }));
  if (!secret.SecretString) throw new Error('RPC secret is empty');
  const sha = (text: string) => createHash('sha256').update(text).digest('hex');
  console.log(JSON.stringify({ signerStart: true, application: config.applicationId, environment: config.environment, mode: config.mode, bridgeHost: config.bridge.host, identityKeyId: config.bridge.identityKeyId, policySha256: sha(policyText), deploymentSha256: sha(deploymentText) }));
  const kms = new AwsKms(config.region);
  const now = () => new Date();
  return {
    engine: {
      config,
      facts: new ClaimsFactsSource(config),
      evidence: new RpcEvidence(config, parseRpcSecret(secret.SecretString, config)),
      ledger: new DynamoLedger(config),
      pause: new SsmPause(config),
      // Shadow mode builds no backend for the operating keys; its role also carries no kms:Sign on them.
      backend: config.mode === 'live' ? new KmsNativeSigner(config, kms) : null,
      alert: (kind, detail) => console.error(JSON.stringify({ signerAlert: true, application: config.applicationId, kind, ...detail })),
      now,
    },
    // The identity key signs requests to the bridge in both modes. It cannot sign a transaction.
    client: new BridgeClient(config, nodeHttps(config.bridge.host), new KmsIdentitySigner(kms, config.bridge.identityKeyArn), now),
    sleep: ms => new Promise(resolve => setTimeout(resolve, ms)),
  };
}

/** The function's timeout, in the operator tool, is 55 seconds. Runs are planned to end by 50. */
const RUN_MS = 50_000;
/** Kept back at the end of a run to finish the item in hand and report. No pass or item starts inside it. */
const RESERVE_MS = 10_000;
const INTERVAL_MS = 10_000;

export async function handler(event: unknown, context?: { getRemainingTimeInMillis?: () => number }): Promise<RunSummary> {
  // The run's deadline is fixed first, so that slow start-up is counted against it, not added to it.
  const invoked = Date.now();
  const remaining = context?.getRemainingTimeInMillis?.();
  // Lambda says how long is left; five seconds of that are never planned for. Without it, plan from now.
  const deadline = typeof remaining === 'number' && Number.isFinite(remaining) ? Math.min(invoked + RUN_MS, invoked + remaining - 5_000) : invoked + RUN_MS;
  // Only the schedule rule starts a run; anything else, including an HTTP-shaped event, is refused.
  const e = event as { source?: unknown; 'detail-type'?: unknown } | null;
  if (typeof e !== 'object' || e === null || e.source !== 'aws.events' || e['detail-type'] !== 'Scheduled Event') throw new Error('Not a schedule event');
  runtime ??= start();
  let deps: PollDeps;
  try { deps = await runtime; } catch (error) { runtime = null; throw error; }
  const startupMs = Date.now() - invoked;
  const summary = await runLoop(deps, { deadline, reserveMs: RESERVE_MS, intervalMs: INTERVAL_MS });
  // Written before returning, inside the time the reserve keeps back.
  console.log(JSON.stringify({ signerRun: true, application: deps.engine.config.applicationId, ...summary, startupMs, runMs: Date.now() - invoked }));
  return summary;
}
