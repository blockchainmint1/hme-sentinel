// The AWS side of the ports. Uses only the SDK clients that ship with the Lambda
// nodejs22.x runtime, so the deployed bundle has no third-party dependency.
import { KMSClient, DescribeKeyCommand, DisableKeyCommand, ScheduleKeyDeletionCommand } from '@aws-sdk/client-kms';
import { IAMClient, ListAccessKeysCommand, UpdateAccessKeyCommand } from '@aws-sdk/client-iam';
import { SSMClient, GetParameterCommand, PutParameterCommand } from '@aws-sdk/client-ssm';
import { SNSClient, PublishCommand } from '@aws-sdk/client-sns';
import { DynamoDBClient, GetItemCommand, TransactWriteItemsCommand } from '@aws-sdk/client-dynamodb';
import { versionedState } from './core.mjs';
import { randomBytes } from 'node:crypto';

export function awsPorts({ app, alertTopicArn, notifyTopicArn, stateTable }) {
  const kms = new KMSClient({});
  const iam = new IAMClient({});
  const ssm = new SSMClient({});
  const sns = new SNSClient({});
  const ddb = new DynamoDBClient({});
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

    // The record is one item, replaced only if its revision is still the one that was read.
    // Each replacement also adds a history item that is never overwritten.
    ...versionedState({
      async get() {
        const r = await ddb.send(new GetItemCommand({ TableName: stateTable, Key: { pk: { S: 'state' } }, ConsistentRead: true }));
        if (!r.Item) return null;
        const rev = Number(r.Item.rev?.N);
        if (!Number.isInteger(rev) || rev < 1) throw new Error('sentinel state has no valid revision');
        return { rev, value: JSON.parse(r.Item.body?.S ?? '') }; // unreadable state fails the run; core.mjs validates the rest
      },
      async put(value, expectedRev, newRev) {
        const body = { S: JSON.stringify(value) }, at = { S: new Date().toISOString() };
        await ddb.send(new TransactWriteItemsCommand({ TransactItems: [
          { Put: {
            TableName: stateTable, Item: { pk: { S: 'state' }, rev: { N: String(newRev) }, body, at },
            ...(expectedRev === 0
              ? { ConditionExpression: 'attribute_not_exists(pk)' }
              : { ConditionExpression: 'rev = :r', ExpressionAttributeValues: { ':r': { N: String(expectedRev) } } }),
          } },
          { Put: { TableName: stateTable, Item: { pk: { S: `history#${String(newRev).padStart(10, '0')}#${at.S}` }, rev: { N: String(newRev) }, body, at }, ConditionExpression: 'attribute_not_exists(pk)' } },
        ] }));
      },
    }),
    // Anything but the exact word "armed" counts as disarmed, including a missing setting.
    readArmed: async () => (await getParam(`${base}/armed`)) ?? 'missing',
    readAllClear: async () => (await getParam(`${base}/all-clear`))?.trim() ?? null,

    async keyStatus(arn) {
      const m = (await kms.send(new DescribeKeyCommand({ KeyId: arn }))).KeyMetadata;
      return { state: m?.KeyState ?? 'unknown', pendingDeletion: m?.KeyState === 'PendingDeletion', deletionDate: m?.DeletionDate ? new Date(m.DeletionDate).toISOString() : null };
    },
    async disableKey(arn) {
      try { await kms.send(new DisableKeyCommand({ KeyId: arn })); }
      catch (e) {
        // A key already pending deletion cannot be disabled again; it is at least as unusable.
        if (e?.name !== 'KMSInvalidStateException') throw e;
        const s = await this.keyStatus(arn);
        if (s.state !== 'Disabled' && !s.pendingDeletion) throw e;
      }
    },
    async scheduleKeyDeletion(arn, days) {
      const r = await kms.send(new ScheduleKeyDeletionCommand({ KeyId: arn, PendingWindowInDays: days }));
      return r.DeletionDate ? new Date(r.DeletionDate).toISOString() : null;
    },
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
