// The AWS side of the ports. Uses only the SDK clients that ship with the Lambda
// nodejs22.x runtime, so the deployed bundle has no third-party dependency.
import { KMSClient, DisableKeyCommand, ScheduleKeyDeletionCommand } from '@aws-sdk/client-kms';
import { IAMClient, ListAccessKeysCommand, UpdateAccessKeyCommand } from '@aws-sdk/client-iam';
import { SSMClient, GetParameterCommand, PutParameterCommand } from '@aws-sdk/client-ssm';
import { SNSClient, PublishCommand } from '@aws-sdk/client-sns';
import { randomBytes } from 'node:crypto';
import { STATUS } from './core.mjs';

export function awsPorts({ app, alertTopicArn, notifyTopicArn }) {
  const kms = new KMSClient({});
  const iam = new IAMClient({});
  const ssm = new SSMClient({});
  const sns = new SNSClient({});
  const base = `/sentinel/${app}`;

  const getParam = async (name) => {
    try {
      const r = await ssm.send(new GetParameterCommand({ Name: name }));
      return r.Parameter?.Value ?? null;
    } catch (e) {
      if (e?.name === 'ParameterNotFound') return null;
      throw e;
    }
  };

  return {
    newId: () => randomBytes(6).toString('hex'),

    async readState() {
      const raw = await getParam(`${base}/state`);
      if (raw === null) return { status: STATUS.watching };
      const state = JSON.parse(raw); // unreadable state must fail the run, not read as "watching"
      if (!Object.values(STATUS).includes(state?.status)) throw new Error('sentinel state has an unknown status');
      return state;
    },
    async writeState(state) {
      // Standard parameters hold 4 KB; keep the stored error list short.
      const trimmed = { ...state, errors: (state.errors ?? []).slice(0, 5).map((s) => s.slice(0, 200)) };
      await ssm.send(new PutParameterCommand({ Name: `${base}/state`, Value: JSON.stringify(trimmed), Type: 'String', Overwrite: true }));
    },
    // Anything but the exact word "armed" counts as disarmed, including a missing setting.
    readArmed: async () => (await getParam(`${base}/armed`)) ?? 'missing',
    readAllClear: async () => (await getParam(`${base}/all-clear`))?.trim() ?? null,

    disableKey: (arn) => kms.send(new DisableKeyCommand({ KeyId: arn })),
    scheduleKeyDeletion: (arn, days) => kms.send(new ScheduleKeyDeletionCommand({ KeyId: arn, PendingWindowInDays: days })),
    async deactivateAccessKeys(userName) {
      const r = await iam.send(new ListAccessKeysCommand({ UserName: userName }));
      for (const k of r.AccessKeyMetadata ?? []) {
        if (k.Status === 'Active') await iam.send(new UpdateAccessKeyCommand({ UserName: userName, AccessKeyId: k.AccessKeyId, Status: 'Inactive' }));
      }
    },
    setPause: (name) => ssm.send(new PutParameterCommand({ Name: name, Value: 'stop', Type: 'String', Overwrite: true })),

    alert: (subject, body) => sns.send(new PublishCommand({ TopicArn: alertTopicArn, Subject: subject.slice(0, 100), Message: `${subject}\n\n${JSON.stringify(body, null, 2)}` })),
    async notify(message) {
      if (!notifyTopicArn) return;
      await sns.send(new PublishCommand({ TopicArn: notifyTopicArn, Message: JSON.stringify(message) }));
    },
  };
}
