// The signing ledger in DynamoDB. Append-only by construction: this file uses
// PutItem (always with "must not already exist"), GetItem, Query and a write
// transaction made of those. It never calls UpdateItem or DeleteItem, and the
// runtime role is not given them.
//
// Keys (pk / sk):
//   <app>#ORDER#<operation>#<order>   REFUSAL#<time>#<request> | INTENT#<attempt> | OUTCOME#<attempt>#<time>
//                                     | SIGNATURE#<attempt> | REDELIVERED#<attempt>#<n> | RESIGN#<attempt>
//   <app>#REQUEST#<request>           REQUEST
//   <app>#FUNDING#<funding id>        FUNDING   (attribute `owner` = the order key that holds it)
//   <app>#USAGE#<operation>#<member or ->#<UTC day>   <time>#<request>
// The stored copy of a signature is its own entry, written once: the intent row
// is never edited, so the runtime role needs no UpdateItem.
import { DynamoDBClient, GetItemCommand, PutItemCommand, QueryCommand, TransactWriteItemsCommand } from '@aws-sdk/client-dynamodb';
import type { AttributeValue, TransactWriteItem } from '@aws-sdk/client-dynamodb';
import type { UsageEntry } from '../caps.ts';
import type { Config } from '../config.ts';
import type { Decision, IntentResult, IntentState, Ledger, LedgerEntry, StoredSignature } from '../ports.ts';

type Item = Record<string, AttributeValue>;
const NEW = 'attribute_not_exists(pk)';
const isConditional = (error: unknown): boolean => error instanceof Error && error.name === 'ConditionalCheckFailedException';

export class DynamoLedger implements Ledger {
  readonly client: Pick<DynamoDBClient, 'send'>;
  readonly table: string;
  constructor(config: Config, client?: Pick<DynamoDBClient, 'send'>) {
    this.client = client ?? new DynamoDBClient({ region: config.region });
    this.table = config.ledgerTable;
  }

  private order(e: { application: string; operation: string; orderId: string }): string { return `${e.application}#ORDER#${e.operation}#${e.orderId}`; }
  private item(pk: string, sk: string, kind: string, entry: LedgerEntry, extra: Record<string, string> = {}): Item {
    const item: Item = { pk: { S: pk }, sk: { S: sk }, kind: { S: kind }, at: { S: entry.at }, requestId: { S: entry.requestId }, body: { S: JSON.stringify(entry) } };
    for (const [key, value] of Object.entries(extra)) item[key] = { S: value };
    return item;
  }
  private requestItem(entry: LedgerEntry): Item { return this.item(`${entry.application}#REQUEST#${entry.requestId}`, 'REQUEST', 'request', entry); }

  async seenRequest(application: string, requestId: string): Promise<boolean> {
    const result = await this.client.send(new GetItemCommand({ TableName: this.table, ConsistentRead: true, Key: { pk: { S: `${application}#REQUEST#${requestId}` }, sk: { S: 'REQUEST' } }, ProjectionExpression: 'pk' }));
    return result.Item !== undefined;
  }

  async recordRefusal(entry: LedgerEntry): Promise<void> {
    await this.client.send(new PutItemCommand({ TableName: this.table, ConditionExpression: NEW, Item: this.item(this.order(entry), `REFUSAL#${entry.at}#${entry.requestId}`, 'refusal', entry) }));
    try {
      await this.client.send(new PutItemCommand({ TableName: this.table, ConditionExpression: NEW, Item: this.requestItem(entry) }));
    } catch (error) {
      if (!isConditional(error)) throw error; // already marked: this refusal is itself about a replay
    }
  }

  async claimIntent(entry: LedgerEntry): Promise<IntentResult> {
    const order = this.order(entry);
    const day = entry.at.slice(0, 10);
    const steps: { result: IntentResult; write: TransactWriteItem }[] = [
      { result: 'replayed-request', write: { Put: { TableName: this.table, ConditionExpression: NEW, Item: this.requestItem(entry) } } },
      { result: 'order-already-signed', write: { Put: { TableName: this.table, ConditionExpression: NEW, Item: this.item(order, `INTENT#${entry.attempt}`, 'intent', entry) } } },
    ];
    for (const id of entry.fundingIds) {
      const key = { pk: { S: `${entry.application}#FUNDING#${id}` }, sk: { S: 'FUNDING' } };
      const held = await this.client.send(new GetItemCommand({ TableName: this.table, ConsistentRead: true, Key: key, ProjectionExpression: 'pk' }));
      // Unused: claim it. Already held: only the same order may rely on it (a later attempt of that order).
      steps.push({ result: 'funding-already-used', write: held.Item
        ? { ConditionCheck: { TableName: this.table, Key: key, ConditionExpression: '#owner = :owner', ExpressionAttributeNames: { '#owner': 'owner' }, ExpressionAttributeValues: { ':owner': { S: order } } } }
        : { Put: { TableName: this.table, ConditionExpression: NEW, Item: this.item(key.pk.S, 'FUNDING', 'funding', entry, { owner: order }) } } });
    }
    steps.push({ result: 'replayed-request', write: { Put: { TableName: this.table, ConditionExpression: NEW, Item: this.item(`${entry.application}#USAGE#${entry.operation}#${entry.member ?? '-'}#${day}`, `${entry.at}#${entry.requestId}`, 'usage', entry, { amount: entry.amount ?? '0' }) } } });
    try {
      await this.client.send(new TransactWriteItemsCommand({ TransactItems: steps.map(step => step.write) }));
      return 'recorded';
    } catch (error) {
      const reasons = (error as { name?: string; CancellationReasons?: { Code?: string }[] }).CancellationReasons;
      if (!(error instanceof Error) || error.name !== 'TransactionCanceledException' || !reasons) throw error;
      const failed = reasons.findIndex(reason => reason.Code === 'ConditionalCheckFailed');
      // A cancellation for any other cause (throttling, conflict) is an error, not a verdict.
      if (failed < 0 || reasons.some(reason => reason.Code !== 'None' && reason.Code !== 'ConditionalCheckFailed')) throw error;
      return steps[failed]!.result;
    }
  }

  async recordOutcome(entry: LedgerEntry, outcome: { status: 'signed' | 'signing-failed'; txId: string | null; detail: string | null; at: string }): Promise<void> {
    await this.client.send(new PutItemCommand({
      TableName: this.table, ConditionExpression: NEW,
      Item: { pk: { S: this.order(entry) }, sk: { S: `OUTCOME#${entry.attempt}#${outcome.at}` }, kind: { S: 'outcome' }, at: { S: outcome.at }, requestId: { S: entry.requestId }, body: { S: JSON.stringify(outcome) } },
    }));
  }

  async usage(application: string, operation: string, member: string | null, since: Date): Promise<UsageEntry[]> {
    const entries: UsageEntry[] = [];
    const sinceIso = since.toISOString();
    for (let day = Date.UTC(since.getUTCFullYear(), since.getUTCMonth(), since.getUTCDate()); day <= Date.now() + 86_400_000; day += 86_400_000) {
      let start: Item | undefined;
      do {
        const page = await this.client.send(new QueryCommand({
          TableName: this.table, ConsistentRead: true, ExclusiveStartKey: start,
          KeyConditionExpression: 'pk = :pk AND sk >= :since',
          ExpressionAttributeValues: { ':pk': { S: `${application}#USAGE#${operation}#${member ?? '-'}#${new Date(day).toISOString().slice(0, 10)}` }, ':since': { S: sinceIso } },
        }));
        for (const item of page.Items ?? []) {
          const at = item['at']?.S, amount = item['amount']?.S;
          if (!at || !amount || !/^[0-9]+$/.test(amount)) throw new Error('Unreadable usage row in the signing ledger');
          entries.push({ at, amount: BigInt(amount) });
        }
        start = page.LastEvaluatedKey;
      } while (start);
    }
    return entries;
  }

  private async get(pk: string, sk: string): Promise<Item | undefined> {
    return (await this.client.send(new GetItemCommand({ TableName: this.table, ConsistentRead: true, Key: { pk: { S: pk }, sk: { S: sk } } }))).Item;
  }
  private async prefixed(pk: string, prefix: string): Promise<Item[]> {
    const items: Item[] = [];
    let start: Item | undefined;
    do {
      const page = await this.client.send(new QueryCommand({
        TableName: this.table, ConsistentRead: true, ExclusiveStartKey: start,
        KeyConditionExpression: 'pk = :pk AND begins_with(sk, :prefix)', ExpressionAttributeValues: { ':pk': { S: pk }, ':prefix': { S: prefix } },
      }));
      items.push(...(page.Items ?? []));
      start = page.LastEvaluatedKey;
    } while (start);
    return items;
  }
  private body<T>(item: Item): T {
    const text = item['body']?.S;
    if (!text) throw new Error('Unreadable row in the signing ledger');
    return JSON.parse(text) as T;
  }

  async findIntent(application: string, operation: string, orderId: string, attempt: number): Promise<IntentState | null> {
    const pk = this.order({ application, operation, orderId });
    const intent = await this.get(pk, `INTENT#${attempt}`);
    if (!intent) return null;
    const signature = await this.get(pk, `SIGNATURE#${attempt}`);
    return {
      entry: this.body<LedgerEntry>(intent),
      signature: signature ? this.body<StoredSignature>(signature) : null,
      redeliveries: (await this.prefixed(pk, `REDELIVERED#${attempt}#`)).length,
      resigned: (await this.get(pk, `RESIGN#${attempt}`)) !== undefined,
    };
  }

  async intentAttempts(application: string, operation: string, orderId: string): Promise<{ attempt: number; decision: Decision }[]> {
    return (await this.prefixed(this.order({ application, operation, orderId }), 'INTENT#')).map(item => {
      const entry = this.body<LedgerEntry>(item);
      return { attempt: entry.attempt, decision: entry.decision };
    });
  }

  private note(original: LedgerEntry, sk: string, kind: string, at: string, body: unknown): PutItemCommand {
    return new PutItemCommand({ TableName: this.table, ConditionExpression: NEW, Item: { pk: { S: this.order(original) }, sk: { S: sk }, kind: { S: kind }, at: { S: at }, requestId: { S: original.requestId }, body: { S: JSON.stringify(body) } } });
  }

  async recordSignature(original: LedgerEntry, signature: StoredSignature): Promise<void> {
    await this.client.send(this.note(original, `SIGNATURE#${original.attempt}`, 'signature', signature.at, signature));
  }

  async recordRedelivery(original: LedgerEntry, n: number, at: string): Promise<void> {
    await this.client.send(this.note(original, `REDELIVERED#${original.attempt}#${n}`, 'redelivered', at, { n, at, original: `INTENT#${original.attempt}` }));
  }

  async recordResign(original: LedgerEntry, at: string): Promise<boolean> {
    try { await this.client.send(this.note(original, `RESIGN#${original.attempt}`, 'resigned', at, { at, original: `INTENT#${original.attempt}` })); return true; }
    catch (error) { if (isConditional(error)) return false; throw error; }
  }
}
