# Drill

Prove the cutoff end to end on a throwaway key, in a test account, before it goes near a real one. About 45 minutes. Costs well under a dollar.

**The cutoff stays disarmed for the whole drill.** The drill shows that a tripwire is detected, and shows both outcomes of a manual sever. It does not show an automatic cut: record that as **untested**.

**Status:** these steps have not yet been run against AWS. Expect to correct commands on the first pass, and record what happened.

**Stop rule:** if any step errors, prints `STOP`, or any expected result does not appear in the time given, stop. Do not go on to the next test, and do not run an uncertain step again. Go to *Clean up*, and record what you saw.

Run in CloudShell as an administrator, alone, in an account that holds nothing real. Every name the drill creates carries this run's number. Clean-up removes only what this run recorded creating, and leaves the evidence in place.

The checks are done by `drill/drill.py`. It only reads from AWS, and it exits with `STOP` on anything missing, malformed, unexpected or unreadable. `python3 drill/selftest.py` tests it offline.

## 1. Pin the code and the account

Use the full commit named in the reviewer's clearance, not the tip of the branch.

```bash
git clone https://github.com/blockchainmint1/hme-sentinel && cd hme-sentinel && git checkout --detach THE-CLEARED-COMMIT && git rev-parse HEAD && cd cutoff && npm test && python3 drill/selftest.py
```

Expected: the same commit printed back, every test passing, and the self-test passing.

```bash
export AWS_PAGER=""; aws sts get-caller-identity --query '[Account,Arn]' --output text; echo "region ${AWS_REGION:-$AWS_DEFAULT_REGION}"
```

Check the account and region are the test ones before going on. Then confirm the account holds nothing the drill could matter to. These only read:

```bash
aws kms list-keys --query 'Keys[].KeyId' --output text; aws kms list-aliases --query 'Aliases[?!starts_with(AliasName, `alias/aws/`)].[AliasName,TargetKeyId]' --output text; aws lambda list-functions --query 'Functions[].FunctionName' --output text; aws iam list-users --query 'Users[].UserName' --output text; aws dynamodb list-tables --query TableNames --output text
```

Every key (with or without an alias), function, user and table listed there is out of scope and must not be touched. If any of them is funded or live and you cannot rule out an effect on it, stop and use a separate throwaway account. Never loosen an account guardrail to get the drill through.

Then start this run's record. It holds names and identifiers only, never a credential:

```bash
RUN=$(date +%s); APP="drill-$RUN"; REC=~/sentinel-$APP.env; ACCOUNT=$(aws sts get-caller-identity --query Account --output text) && printf 'RUN=%s\nAPP=%s\nACCOUNT=%s\nREGION=%s\n' "$RUN" "$APP" "$ACCOUNT" "${AWS_REGION:-$AWS_DEFAULT_REGION}" > "$REC" && cat "$REC"
```

**If CloudShell times out**, get the names back like this, and nothing else:

```bash
REC=~/sentinel-drill-THE-RUN-NUMBER.env; python3 drill/drill.py validate-record "$REC" && source "$REC" && REC=~/sentinel-$APP.env && export AWS_PAGER="" && aws sts get-caller-identity --query '[Account,Arn]' --output text && echo "expected account $ACCOUNT, region $REGION; now ${AWS_REGION:-$AWS_DEFAULT_REGION}"
```

Go on only if the account and region match the record.

## 2. Confirm events will be delivered

```bash
for t in $(aws cloudtrail describe-trails --query 'trailList[].TrailARN' --output text); do aws cloudtrail get-trail-status --name "$t" --query IsLogging --output text; aws cloudtrail get-event-selectors --trail-name "$t" --output json; done
```

Expected: at least one trail with `true`, management events included, read and write (`All`), and `kms.amazonaws.com` not excluded. If not, stop: Test 1 cannot work.

## 3. Create the throwaway resources

Each command stops on a name that already exists, and on a lookup that fails: a failed lookup is never read as "free".

```bash
KEY=$(aws kms create-key --description "sentinel $APP throwaway" --query KeyMetadata.Arn --output text) && echo "KEY=$KEY" >> "$REC" && echo "$KEY"
```

```bash
USER_ARN=$(aws iam create-user --user-name "sentinel-$APP" --query User.Arn --output text) && echo "USER_ARN=$USER_ARN" >> "$REC" && AKID=$(aws iam create-access-key --user-name "sentinel-$APP" --query AccessKey.AccessKeyId --output text) && echo "AKID=$AKID" >> "$REC" && echo "$USER_ARN $AKID"
```

```bash
T=$(aws sns list-topics --query "Topics[?ends_with(TopicArn, ':sentinel-$APP')].TopicArn" --output text) && [ -z "$T" ] && TOPIC=$(aws sns create-topic --name "sentinel-$APP" --query TopicArn --output text) && echo "TOPIC=$TOPIC" >> "$REC" && aws sns subscribe --topic-arn "$TOPIC" --protocol email --notification-endpoint YOUR-EMAIL
```

Confirm the subscription from the email, then check it:

```bash
aws sns list-subscriptions-by-topic --topic-arn "$TOPIC" --query 'Subscriptions[].SubscriptionArn' --output text
```

Expected: a full ARN, not `PendingConfirmation`.

```bash
cat > ~/sentinel-$APP.json <<EOF
[
  { "ParameterKey": "AppName", "ParameterValue": "$APP" },
  { "ParameterKey": "KeyArns", "ParameterValue": "$KEY" },
  { "ParameterKey": "DestroyKeyArns", "ParameterValue": "$KEY" },
  { "ParameterKey": "AllowedKeyUserArns", "ParameterValue": "arn:aws:iam::$ACCOUNT:user/sentinel-$APP" },
  { "ParameterKey": "CallerUserName", "ParameterValue": "sentinel-$APP" },
  { "ParameterKey": "AlertTopicArn", "ParameterValue": "$TOPIC" },
  { "ParameterKey": "WindowSeconds", "ParameterValue": "120" },
  { "ParameterKey": "GuardDutyMinSeverity", "ParameterValue": "0" }
]
EOF
./install/install.sh "$APP" ~/sentinel-$APP.json "$ACCOUNT" --create-only 2>&1 | tee ~/sentinel-$APP.install.log; grep '^STACK_ID=' ~/sentinel-$APP.install.log >> "$REC"; source "$REC"; echo "stack id: ${STACK_ID:-NONE}"
```

`--create-only` confirms the stack, the record table, the queue, the function, the role, the log group and the settings path are all unused before creating anything, creates a new stack, and never updates one.

Expected: seven `free:` lines, `Installed. Not armed by this script.`, an armed setting of `missing`, `function URL: none`, and a `CodeSha256` equal to both `install/CODE-SHA256` and the hash named in the clearance.

**If the installer stopped:** `stack id: NONE` means nothing was created; stop here. A stack id means a stack exists, possibly part-built. Run the next block to see exactly what it holds, then go to *Clean up*. Do not delete anything by name.

Record what the stack actually created, by its id:

```bash
python3 drill/drill.py resources "$STACK_ID" | tee /dev/stderr | grep -E '^[A-Z_]+=' >> "$REC"; source "$REC"; cat "$REC"
```

Expected: `STACK_STATUS=CREATE_COMPLETE`, and `TABLE`, `TABLE_ARN`, `TABLE_ID`, `QUEUE_URL`, `FUNCTION`, `ROLE` and `LOG_GROUP` now in the record. These identifiers, not names derived from the run number, are what later steps use.

## 4. Check what the function is allowed to do, before testing it

```bash
aws iam get-role-policy --role-name "$ROLE" --policy-name cutoff --query PolicyDocument --output json; aws iam list-role-policies --role-name "$ROLE" --output text; aws iam list-attached-role-policies --role-name "$ROLE" --output text
```

Confirm, reading Effect, Action and Resource of every statement:

- `kms:DisableKey`, `kms:DescribeKey` and `kms:ScheduleKeyDeletion` name only the one throwaway key.
- There is no `kms:EnableKey`, `kms:CancelKeyDeletion`, `kms:Decrypt`, `kms:Sign` or `kms:*`.
- The IAM actions name only the throwaway user.
- `dynamodb:GetItem` and `dynamodb:PutItem` name only `TABLE_ARN` from the record. There is no `dynamodb:DeleteItem` and no `ssm:PutParameter`.
- `cutoff` is the only inline policy and nothing is attached.

```bash
aws kms get-key-policy --key-id "$KEY" --policy-name default --query Policy --output text; aws kms list-grants --key-id "$KEY" --query 'Grants[].GranteePrincipal' --output text; aws lambda get-policy --function-name "$FUNCTION" --query Policy --output text
```

Expected: the default key policy, no grants, and a function policy that lets only `events.amazonaws.com` invoke, each statement tied to one of this stack's rules. Beyond that, anyone in the account whose own permissions include `lambda:InvokeFunction` can invoke it; for the drill that must be you alone.

## Test 0: both metrics arrive, and the four alarms are quiet

Wait six minutes after the install, then:

```bash
python3 drill/drill.py metrics "$APP" "$STACK_ID" "$TOPIC"
```

Expected: a line per minute showing `TickCompleted=1.0` and `UnfinishedWork=0.0` side by side; `metrics: ... the last three consecutive`; then the four alarms of this stack, each `OK`, enabled, and notifying this drill's topic, with their state history. The missed-tick alarm will show one alarm and one recovery from the minutes before the code was installed.

`STOP` here means the outside watch is not proven: a missing series, a gap, or an alarm that is not `OK`. Do not go on to any sever.

## Test 1: a tripwire is detected and, disarmed, only alerts

Your administrator login is not on the allowed list, so using the key is a tripwire.

```bash
date -u +%FT%TZ; aws kms generate-data-key --key-id "$KEY" --key-spec AES_256 --query KeyId --output text
```

Expected within five minutes: an email saying a tripwire fired while DISARMED, naming `GenerateDataKey` and your login. Note the `eventId` in it, then match it:

```bash
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=GenerateDataKey --max-results 5 --query 'Events[].[EventId,EventTime,Username]' --output text
```

Expected: the same event id, at the time you ran the command. (Event history can lag by up to 15 minutes.) Installing can produce other DISARMED emails; only the one that matches counts.

```bash
aws kms describe-key --key-id "$KEY" --query KeyMetadata.KeyState --output text; python3 drill/drill.py record "$TABLE"
```

Expected: `Enabled`, and `no record (watching)`: nothing was cut and no incident exists.

## Test 2: manual sever, timely all-clear

A manual sever works while disarmed. That makes permission to invoke this function a destructive permission.

```bash
aws lambda invoke --function-name "$FUNCTION" --cli-binary-format raw-in-base64-out --payload '{"sentinel":"sever","reason":"drill test 2"}' /dev/stdout
```

Expected: `"action":"severed"` with an `id` and a `deadline` two minutes out, and `"StatusCode": 200` with **no** `FunctionError` line. A `FunctionError` means a step is still owed: stop, and read the key state and the record before deciding anything. Do not run it again. A SEVERED email with the same id. Give the all-clear at once:

```bash
ID=THE-ID; echo "ID=$ID" >> "$REC"; aws ssm put-parameter --name "/sentinel/$APP/all-clear" --value "$ID" --type String --overwrite && python3 drill/drill.py wait-record "$TABLE" --status stood-down --id "$ID" --timeout 240
```

Expected within four minutes: the record reaching `stood-down` for your id, and an "all-clear accepted" email. The wait stops at once on a failed read, on another incident's id, or if the incident goes anywhere but stood-down.

Then wait until five minutes after the deadline and check:

```bash
aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text; aws iam list-access-keys --user-name "sentinel-$APP" --query 'AccessKeyMetadata[].[AccessKeyId,Status]' --output text; python3 drill/drill.py record "$TABLE" --status stood-down --id "$ID"
```

Expected: `Disabled` with no deletion date; the recorded access key, `Inactive`; the record still `stood-down` for the same id; and a history line saying every revision is present and the latest is identical to the current record.

## Restore, as an administrator would

```bash
aws kms enable-key --key-id "$KEY"; aws kms describe-key --key-id "$KEY" --query KeyMetadata.KeyState --output text
```

Expected: `Enabled`. Possibly a DISARMED email for the `EnableKey` call. Leave the record and the all-clear as they are: Test 3 shows that an old all-clear does not cover a new cutoff.

## Test 3: manual sever, no all-clear, destroy

```bash
aws lambda invoke --function-name "$FUNCTION" --cli-binary-format raw-in-base64-out --payload '{"sentinel":"sever","reason":"drill test 3"}' /dev/stdout
```

Expected: `"action":"severed"` with a **different** id, and no `FunctionError`. Do nothing but watch:

```bash
ID3=THE-NEW-ID; [ "$ID3" != "$ID" ] && echo "ID3=$ID3" >> "$REC" && python3 drill/drill.py wait-record "$TABLE" --status destroying --id "$ID3" --timeout 300 && python3 drill/drill.py wait-key "$KEY" --state PendingDeletion --timeout 120 && sleep 70 && python3 drill/drill.py check-destroy "$TABLE" "$KEY" "$ID3"
```

Expected: the record reaching `destroying` for the new id; the key reaching `PendingDeletion`; then `destroy: key pending deletion, same instant in KMS and in the record, same incident`, with the deletion seven days out and the history intact. A DESTROY email listing the key and the date.

Now write the all-clear for this id, too late:

```bash
aws ssm put-parameter --name "/sentinel/$APP/all-clear" --value "$ID3" --type String --overwrite && sleep 130 && python3 drill/drill.py check-destroy "$TABLE" "$KEY" "$ID3" && python3 drill/drill.py record "$TABLE" --status destroying --id "$ID3"
```

Expected: an email saying the all-clear came after deletion began and the cutoff is NOT stood down. A fresh read showing the same incident still `destroying`, with `lateClear` set, and the key still pending deletion on the same date.

## Test 4: close the incident by reset

A reset needs both the all-clear holding the incident id (written above) and an invoke naming the same id. It changes no key.

```bash
aws lambda invoke --function-name "$FUNCTION" --cli-binary-format raw-in-base64-out --payload "{\"sentinel\":\"reset\",\"id\":\"$ID3\",\"reason\":\"drill over\"}" /dev/stdout; python3 drill/drill.py record "$TABLE" --status watching; aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text
```

Expected: `"action":"reset"` with the key's state read back; the record `watching` at the next revision with its history intact; a "closed by reset" email; and the key unchanged, still `PendingDeletion`.

## Test 0 again

```bash
python3 drill/drill.py metrics "$APP" "$STACK_ID" "$TOPIC"
```

Expected: ticks every minute throughout, with `UnfinishedWork=0.0`, and all four alarms `OK`. If unfinished work showed above zero at any minute, record which.

## Record

For each test: the incident id, the times, every email received (subject and time), every block's output, and anything unexpected. Automatic cut while armed: **untested**. Stale-write refusal: **not exercised**, by design; the drill has one writer.

## Clean up

Only what this run recorded creating. Load and check the record first:

```bash
python3 drill/drill.py validate-record "$REC" && source "$REC" && cat "$REC" && aws sts get-caller-identity --query Account --output text
```

Go on only if the account printed is `ACCOUNT` in the record. Skip any step whose identifier is not in the record: that thing was not created.

```bash
python3 drill/drill.py resources "$STACK_ID" && aws sqs get-queue-attributes --queue-url "$QUEUE_URL" --attribute-names ApproximateNumberOfMessages --query Attributes --output text
```

Expected: the stack's resources, and `0` messages. If the queue holds messages, they are evidence of an undelivered event: stop and keep everything.

```bash
aws cloudformation delete-stack --stack-name "$STACK_ID" && aws cloudformation wait stack-delete-complete --stack-name "$STACK_ID" && echo "stack gone"
```

The record table, the undelivered-event queue and the log group are kept by the stack on purpose. **Do not delete them here.** They are this run's evidence, named in the record; removing them is a separate, later step once the evidence has been copied out and the identifiers checked again.

```bash
K=$(aws iam list-access-keys --user-name "sentinel-$APP" --query 'AccessKeyMetadata[].AccessKeyId' --output text) && [ "$K" = "$AKID" ] && aws iam delete-access-key --user-name "sentinel-$APP" --access-key-id "$AKID" && aws iam delete-user --user-name "sentinel-$APP" && echo "user gone"
```

If that printed nothing, the user holds a credential this run did not create: stop and look before deleting anything.

```bash
aws sns delete-topic --topic-arn "$TOPIC"; aws ssm delete-parameter --name "/sentinel/$APP/all-clear"
```

The `armed` setting was never created; leave it alone.

```bash
aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text; aws dynamodb describe-table --table-name "$TABLE" --query 'Table.[TableId,TableStatus]' --output text; aws logs describe-log-groups --log-group-name-prefix "$LOG_GROUP" --query 'logGroups[].logGroupName' --output text
```

Expected: the key `PendingDeletion` (it removes itself); the table with the `TABLE_ID` in the record, still there; the log group still there. If the drill stopped early and the key is `Enabled` or `Disabled`, schedule it yourself: `aws kms schedule-key-deletion --key-id "$KEY" --pending-window-in-days 7`.

Keep the record file, the install log, the emails and every output private.

## If install fails

- **Reserved concurrency refused:** a new account with a low Lambda concurrency limit cannot reserve one execution. Record the error; the template needs that property made optional.
- **Stack rolls back:** `aws cloudformation describe-stack-events --stack-name "$STACK_ID" --query 'StackEvents[?ResourceStatus==`CREATE_FAILED`].[LogicalResourceId,ResourceStatusReason]' --output table`
