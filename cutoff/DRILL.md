# Drill

Prove the cutoff end to end on a throwaway key, in a test account, before it goes near a real one. About 40 minutes. Costs well under a dollar.

**The cutoff stays disarmed for the whole drill.** The drill shows that a tripwire is detected, and shows both outcomes of a manual sever. It does not show an automatic cut: record that as **untested**.

**Status:** these steps have not yet been run against AWS. Expect to correct commands on the first pass, and record what happened.

**Stop rule:** if any step errors, or any expected result does not appear in the time given, stop. Do not go on to the next test. Go to *Clean up*, and record what you saw.

Run in CloudShell as an administrator, in an account that holds nothing real. Every name the drill creates carries this run's number, and clean-up deletes only what this run recorded.

## 1. Pin the code and the account

Use the full commit named in the reviewer's clearance, not the tip of the branch.

```bash
git clone https://github.com/blockchainmint1/hme-sentinel && cd hme-sentinel && git checkout --detach THE-CLEARED-COMMIT && git rev-parse HEAD && cd cutoff && npm test
```

Expected: the same commit printed back, and every test passing.

```bash
export AWS_PAGER=""; aws sts get-caller-identity --query '[Account,Arn]' --output text; echo "region ${AWS_REGION:-$AWS_DEFAULT_REGION}"
```

Check the account and region are the test ones before going on. Then confirm the account holds nothing the drill could matter to. These only read:

```bash
aws kms list-aliases --query 'Aliases[?!starts_with(AliasName, `alias/aws/`)].[AliasName,TargetKeyId]' --output text; aws lambda list-functions --query 'Functions[].FunctionName' --output text; aws iam list-users --query 'Users[].UserName' --output text
```

Every key, function and user listed there is out of scope and must not be touched. If any of them is funded or live and you cannot rule out an effect on it, stop and use a separate throwaway account. Never loosen an account guardrail to get the drill through.

Then start this run's record. It holds names and identifiers only, never a credential:

```bash
RUN=$(date +%s); APP="drill-$RUN"; REC=~/sentinel-$APP.env; ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
printf 'RUN=%s\nAPP=%s\nACCOUNT=%s\n' "$RUN" "$APP" "$ACCOUNT" > "$REC"; cat "$REC"
```

If CloudShell times out later, `source` that file to get the names back, and run the identity command above again before doing anything else.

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
N=$(aws ssm get-parameters-by-path --path "/sentinel/$APP" --query 'length(Parameters)' --output text) && [ "$N" = "0" ] && S=$(aws cloudformation describe-stacks --stack-name "hme-sentinel-$APP-cutoff" 2>&1 || true) && case "$S" in *"does not exist"*) echo "FREE: settings path and stack name are unused";; *) echo "STOP: could not confirm the stack name is unused";; esac
```

Go on only if that printed `FREE`. The installer must create a new stack here, never update one.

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
./install/install.sh "$APP" ~/sentinel-$APP.json "$ACCOUNT"; STACK_ID=$(aws cloudformation describe-stacks --stack-name "hme-sentinel-$APP-cutoff" --query 'Stacks[0].StackId' --output text) && TABLE="hme-sentinel-$APP-cutoff-record" && printf 'STACK_ID=%s\nTABLE=%s\n' "$STACK_ID" "$TABLE" >> "$REC"; cat "$REC"
```

Expected: `Installed. Not armed by this script.`, an armed setting of `missing`, `function URL: none`, and a `CodeSha256` equal to both `install/CODE-SHA256` and the hash named in the clearance. The stack id is recorded even if the install failed part-way, so clean-up can remove what was created.

## 4. Check what the function is allowed to do, before testing it

```bash
ROLE="hme-sentinel-$APP-cutoff"; aws iam get-role-policy --role-name "$ROLE" --policy-name cutoff --query PolicyDocument --output json; aws iam list-role-policies --role-name "$ROLE" --output text; aws iam list-attached-role-policies --role-name "$ROLE" --output text
```

Confirm, reading Effect, Action and Resource of every statement:

- `kms:DisableKey`, `kms:DescribeKey` and `kms:ScheduleKeyDeletion` name only the one throwaway key.
- There is no `kms:EnableKey`, `kms:CancelKeyDeletion`, `kms:Decrypt`, `kms:Sign` or `kms:*`.
- The IAM actions name only the throwaway user.
- `dynamodb:GetItem` and `dynamodb:PutItem` name only this stack's record table. There is no `ssm:PutParameter` unless a pause setting was configured (the drill has none).
- `cutoff` is the only inline policy and nothing is attached.

```bash
aws kms get-key-policy --key-id "$KEY" --policy-name default --query Policy --output text; aws kms list-grants --key-id "$KEY" --query 'Grants[].GranteePrincipal' --output text; aws lambda get-policy --function-name "$ROLE" --query Policy --output text
```

Expected: the default key policy, no grants, and a function policy that lets only `events.amazonaws.com` invoke, each statement tied to one of this stack's rules. Beyond that, anyone in the account whose own permissions include `lambda:InvokeFunction` can invoke it; for the drill that must be you alone.

## Test 0: ticks arrive, and the outside alarms are quiet

Wait five minutes after the install, then:

```bash
aws cloudwatch get-metric-statistics --namespace HMESentinel --metric-name TickCompleted --dimensions Name=App,Value="$APP" --start-time "$(date -u -d '-5 minutes' +%FT%TZ)" --end-time "$(date -u +%FT%TZ)" --period 60 --statistics Sum --query 'length(Datapoints)' --output text; aws cloudwatch describe-alarms --alarm-name-prefix "hme-sentinel-$APP-cutoff" --query 'MetricAlarms[].[AlarmName,StateValue]' --output text
```

Expected: at least three data points, and all four alarms `OK` (the missed-tick alarm may have fired once during the install and then cleared). If there are no data points, the function's metric lines are not being read as metrics: stop and record that.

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
aws kms describe-key --key-id "$KEY" --query KeyMetadata.KeyState --output text; aws dynamodb get-item --table-name "$TABLE" --key '{"pk":{"S":"state"}}' --consistent-read --query Item.body.S --output text
```

Expected: `Enabled`, and `None` for the record: nothing was cut and no incident exists.

## Test 2: manual sever, timely all-clear

A manual sever works while disarmed. That makes permission to invoke this function a destructive permission.

```bash
aws lambda invoke --function-name "hme-sentinel-$APP-cutoff" --cli-binary-format raw-in-base64-out --payload '{"sentinel":"sever","reason":"drill test 2"}' /dev/stdout
```

Expected: `"action":"severed"` with an `id` and a `deadline` two minutes out, and `"StatusCode": 200` with **no** `FunctionError` line. A `FunctionError` means a step is still owed: stop, and read the key state and the state setting before deciding anything. Do not simply run it again. A SEVERED email with the same id. Give the all-clear at once:

```bash
ID=THE-ID; aws ssm put-parameter --name "/sentinel/$APP/all-clear" --value "$ID" --type String --overwrite
```

```bash
for i in $(seq 1 12); do S=$(aws dynamodb get-item --table-name "$TABLE" --key '{"pk":{"S":"state"}}' --consistent-read --query Item.body.S --output text); case "$S" in *'"status":"stood-down"'*) echo "stood down"; break;; esac; sleep 15; done; echo "$S"
```

Expected within three minutes: `stood down`, the state carrying your id, and an "all-clear accepted" email. Then wait until five minutes after the deadline and check:

```bash
aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text; aws iam list-access-keys --user-name "sentinel-$APP" --query 'AccessKeyMetadata[].Status' --output text
```

Expected: `Disabled` with no deletion date, and `Inactive`.

## Restore, as an administrator would

```bash
aws kms enable-key --key-id "$KEY"; aws kms describe-key --key-id "$KEY" --query KeyMetadata.KeyState --output text
```

Expected: `Enabled`. Possibly a DISARMED email for the `EnableKey` call. Leave the state and the all-clear as they are: Test 3 shows that an old all-clear does not cover a new cutoff.

## Test 3: manual sever, no all-clear, destroy

```bash
aws lambda invoke --function-name "hme-sentinel-$APP-cutoff" --cli-binary-format raw-in-base64-out --payload '{"sentinel":"sever","reason":"drill test 3"}' /dev/stdout
```

Expected: `"action":"severed"` with a **different** id, and no `FunctionError`. Do nothing.

```bash
for i in $(seq 1 20); do K=$(aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text); case "$K" in PendingDeletion*) break;; esac; sleep 15; done; echo "$K"; aws dynamodb get-item --table-name "$TABLE" --key '{"pk":{"S":"state"}}' --consistent-read --query Item.body.S --output text; aws dynamodb scan --table-name "$TABLE" --select COUNT --query Count --output text
```

Expected within five minutes: `PendingDeletion` with a date seven days out; a record of `destroying` whose `deletion` entry holds that same date; a count well above one, since every write also leaves a history item; and a DESTROY email listing the key and the date. Now write the all-clear for this id, too late:

```bash
ID3=THE-NEW-ID; aws ssm put-parameter --name "/sentinel/$APP/all-clear" --value "$ID3" --type String --overwrite
```

Expected within two minutes: an email saying the all-clear came after deletion began and the cutoff is NOT stood down. The state stays `destroying`.

## Record

For each test: the incident id, the times, every email received, the key state, the access-key status, the deletion date, and anything unexpected. Automatic cut while armed: **untested**.

## Clean up

Only what this run recorded. Run `source "$REC"; cat "$REC"` first, check every line, and check the identity command still shows the test account.

```bash
aws cloudformation delete-stack --stack-name "$STACK_ID" && aws cloudformation wait stack-delete-complete --stack-name "$STACK_ID" && echo "stack gone"
```

```bash
K=$(aws iam list-access-keys --user-name "sentinel-$APP" --query 'AccessKeyMetadata[].AccessKeyId' --output text) && [ "$K" = "$AKID" ] && aws iam delete-access-key --user-name "sentinel-$APP" --access-key-id "$AKID" && aws iam delete-user --user-name "sentinel-$APP" && echo "user gone"
```

```bash
aws sns delete-topic --topic-arn "$TOPIC"; aws ssm delete-parameter --name "/sentinel/$APP/all-clear"
```

If the user command printed nothing, the user holds a credential this run did not create: stop and look before deleting anything. The `armed` setting was never created; leave it alone.

```bash
aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text
```

Expected: `PendingDeletion`; the key removes itself. If the drill stopped early and the key is `Enabled` or `Disabled`, schedule it yourself: `aws kms schedule-key-deletion --key-id "$KEY" --pending-window-in-days 7`.

The log group `/aws/lambda/hme-sentinel-$APP-cutoff` and the record table `$TABLE` are kept on purpose, as the drill's record; confirm both are still there. When the table's contents have been copied out, remove it: `aws dynamodb update-table --table-name "$TABLE" --no-deletion-protection-enabled` then `aws dynamodb delete-table --table-name "$TABLE"`. Keep the record, the emails and the outputs private.

## If install fails

- **Reserved concurrency refused:** a new account with a low Lambda concurrency limit cannot reserve one execution. Record the error; the template needs that property made optional.
- **Stack rolls back:** `aws cloudformation describe-stack-events --stack-name "hme-sentinel-$APP-cutoff" --query 'StackEvents[?ResourceStatus==`CREATE_FAILED`].[LogicalResourceId,ResourceStatusReason]' --output table`
