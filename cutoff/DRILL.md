# Drill

Prove the cutoff end to end on a throwaway key, in a test account, before it goes near a real one. About 45 minutes. Costs well under a dollar.

**The cutoff stays disarmed for the whole drill.** The drill shows that a tripwire is detected, and shows both outcomes of a manual sever. It does not show an automatic cut: record that as **untested**.

**Status:** these steps have not yet been run against AWS. Expect to correct commands on the first pass, and record what happened.

**Stop rule:** if any step errors, prints `STOP`, or any expected result does not appear in the time given, stop. Do not go on to the next test, and do not run an uncertain step again. Go to *Clean up*, and record what you saw. Check the result of every command, including each one on a line that holds several.

Three results are expected along the way and are not a reason to stop. Each is a read that changes nothing:

| Where | Result | What it means | What to do |
|---|---|---|---|
| Test 0, `metrics` | `NOT FRESH` | The newest samples are not shown yet. Neither healthy nor failed | Wait two minutes, run the same check once more. Still `NOT FRESH`: stop |
| Test 2, reading the all-clear before writing it | `ParameterNotFound` | The setting does not exist yet, which is what the test needs | Continue. Any other error on that read, such as a denied or failed call: stop |
| Final check, `coverage` | `PENDING` | The interval's last minutes are not settled yet. Nothing was judged | Wait two minutes and run it again |

Nothing else is repeated. A command that changes something is never run a second time when its result is unclear.

**A missing identifier never means "nothing was created".** A create request can succeed without its answer arriving. If an identifier you expected is not in the record, do not create again and do not delete by a guessed name: stop and reconcile from the install log, the stack's events and CloudTrail.

Run in a fresh CloudShell session as an administrator, alone, with no other person or process writing in the account, in an account that holds nothing real. Every name the drill creates carries this run's number. Clean-up removes only what this run recorded creating, and leaves the evidence in place.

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

Every key (with or without an alias), function, user and table listed there is out of scope and must not be touched. A listing cannot show that a key is unfunded or that nothing live depends on the account: confirm that from what you know of the account. If any of them is funded or live and you cannot rule out an effect on it, stop and use a separate throwaway account. Never loosen an account guardrail to get the drill through.

Then start this run's record. It holds names and identifiers only, never a credential:

```bash
RUN=$(date +%s); APP="drill-$RUN"; REC=~/sentinel-$APP.env; ls ~/sentinel-$APP.* 2>/dev/null; ACCOUNT=$(aws sts get-caller-identity --query Account --output text) && printf 'RUN=%s\nAPP=%s\nACCOUNT=%s\nREGION=%s\n' "$RUN" "$APP" "$ACCOUNT" "${AWS_REGION:-$AWS_DEFAULT_REGION}" > "$REC" && cat "$REC"
```

Expected: no file listed before the record is printed. If one is listed, a run with this number already exists: stop.

**Loading the record.** The record is never read into the shell directly. Every load goes through the checker, which accepts only the names this drill writes, each once, each in its expected shape, each belonging to this run and account, and all the names the phase should have by then. Before each load, read the file yourself and compare each value with what the creating command printed.

**If CloudShell times out**, get the names back like this, and nothing else. Use the phase you had reached: `start`, `created`, `stack`, `resources`, `test2` or `test3`.

```bash
REC=~/sentinel-drill-THE-RUN-NUMBER.env; cat "$REC"; V=$(python3 drill/drill.py validate-record "$REC" --phase THE-PHASE --export) && eval "$V" && export AWS_PAGER="" && aws sts get-caller-identity --query '[Account,Arn]' --output text && echo "expected account $ACCOUNT, region $REGION; now ${AWS_REGION:-$AWS_DEFAULT_REGION}"
```

Go on only if the account and region match the record. Do not repeat a write you are unsure about.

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

Then check the record holds the four new identifiers, each matching what was printed above:

```bash
cat "$REC"; python3 drill/drill.py validate-record "$REC" --phase created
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
```

Run the installer on its own line, so that its own result is the one you see:

```bash
set -o pipefail; ./install/install.sh "$APP" ~/sentinel-$APP.json "$ACCOUNT" --create-only 2>&1 | tee ~/sentinel-$APP.install.log; echo "installer status: $?"
```

`--create-only` confirms the stack, the record table, the queue, the function, the role, the log group and the settings path are all unused before creating anything, creates a new stack, and never updates one.

Expected: `installer status: 0`; seven `free:` lines (stack, table, queue, function, role, log group, settings path); `Installed. Not armed by this script.`; an armed setting of `missing`; `function URL: none`; and a `CodeSha256` equal to both `install/CODE-SHA256` and the hash named in the clearance.

Look for the stack id before recording it:

```bash
grep -c '^STACK_ID=' ~/sentinel-$APP.install.log; grep '^STACK_ID=' ~/sentinel-$APP.install.log
```

Expected: `1`, and one line.

- **Status not 0, or not exactly one id:** stop testing. The stack may exist. Do not run the installer again. Go to *Clean up* and follow its rule for a missing identifier.
- **Status 0 and exactly one id:** record and load it.

```bash
grep '^STACK_ID=' ~/sentinel-$APP.install.log >> "$REC"; cat "$REC"; V=$(python3 drill/drill.py validate-record "$REC" --phase stack --export) && eval "$V" && echo "loaded for stack"
```

Record what the stack actually created, by its id. First look at it:

```bash
set -o pipefail; python3 drill/drill.py resources "$STACK_ID" | tee ~/sentinel-$APP.resources.txt; echo "status: $?"
```

Expected: `status: 0`, `STACK_STATUS=CREATE_COMPLETE`, and `TABLE`, `TABLE_ARN`, `TABLE_ID`, `QUEUE_URL`, `FUNCTION`, `ROLE` and `LOG_GROUP`. Read the whole listing: every resource belongs to this stack. Then record and load:

```bash
grep -E '^[A-Z_]+=' ~/sentinel-$APP.resources.txt >> "$REC"; cat "$REC"; V=$(python3 drill/drill.py validate-record "$REC" --phase resources --export) && eval "$V" && echo "loaded for resources"
```

These identifiers, not names derived from the run number, are what later steps use. Ownership is never inferred from a name.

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
- Both key lists in the function's settings hold exactly the one new key: `aws lambda get-function-configuration --function-name "$FUNCTION" --query 'Environment.Variables.[SENTINEL_KEYS,SENTINEL_DESTROY_KEYS]' --output text` prints the drill key twice and nothing else.

```bash
aws kms get-key-policy --key-id "$KEY" --policy-name default --query Policy --output text; aws kms list-grants --key-id "$KEY" --query 'Grants[].GranteePrincipal' --output text; aws lambda get-policy --function-name "$FUNCTION" --query Policy --output text
```

Expected: the default key policy, no grants, and a function policy that lets only `events.amazonaws.com` invoke, each statement tied to one of this stack's rules. Beyond that, anyone in the account whose own permissions include `lambda:InvokeFunction` can invoke it; for the drill that must be you alone.

## Test 0: both metrics arrive, and the four alarms are quiet

Wait six minutes after the install, then:

```bash
python3 drill/drill.py metrics "$APP" "$STACK_ID" "$TOPIC"
```

Expected: a line per minute showing `TickCompleted=1.0` and `UnfinishedWork=0.0` side by side; `latest sample HH:MMZ; window ended HH:MMZ; allowance 2 minutes`, then `metrics: ... the last three consecutive and fresh`; then the four alarms, each named by its place in the stack, each `OK`, enabled, watching its own metric on this run's own resource, and notifying only this drill's topic, with their state history.

The check requires complete data, both metrics in the same minutes, three consecutive healthy minutes, and the newest of them within the last two finished minutes. Do not rely on its last line alone:

- Compare the printed minutes with `date -u +%H:%M`.
- Read the four alarm lines against this table.

| Alarm | Watches | On | Missing data |
|---|---|---|---|
| MissedTickAlarm | HMESentinel / TickCompleted | App = this run's `APP` | breaching |
| UnfinishedWorkAlarm | HMESentinel / UnfinishedWork | App = this run's `APP` | ignore |
| FunctionErrorAlarm | AWS/Lambda / Errors | FunctionName = `FUNCTION` | notBreaching |
| DeliveryFailureAlarm | AWS/SQS / ApproximateNumberOfMessagesVisible | QueueName = the end of `QUEUE_URL` | notBreaching |

The missed-tick alarm may show one alarm and one recovery from the minutes before the code was installed, or it may not. Either is fine. Do not force an alarm.

`NOT FRESH` means the recent minutes are silent or not yet shown: it is pending, not a healthy result and not a failed test. Wait two minutes and run the check once more; if it is still not fresh, stop. Any other `STOP` here means the outside watch is not proven: a missing, partial or stale series, a gap, or an alarm that is not `OK` or not watching what it should. Do not go on to any sever.

This check shows recent health only: three fresh healthy minutes. It does not show that every minute of the drill was watched. That is what the final check is for.

Once Test 0 has passed, fix the start of the test interval. Installation ends here and the tests begin:

```bash
[ ! -e ~/sentinel-$APP.from ] && date -u +%Y-%m-%dT%H:%MZ > ~/sentinel-$APP.from; cat ~/sentinel-$APP.from
```

Expected: one UTC minute, such as `2026-01-31T12:10Z`. It is written once and never replaced.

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

Expected: the command itself succeeds; `"action":"severed"` with an `id` and a `deadline` two minutes out, and `"StatusCode": 200` with **no** `FunctionError` line. A `FunctionError` means a step is still owed: stop, and read the key state and the record before deciding anything. Do not run it again. A SEVERED email with the same id. Give the all-clear at once:

```bash
ID=THE-ID; aws ssm get-parameter --name "/sentinel/$APP/all-clear" --query 'Parameter.[Value,Version]' --output text
```

Expected: a `ParameterNotFound` error: the setting does not exist yet. Anything else: stop. Then write it, refusing to replace anything:

```bash
aws ssm put-parameter --name "/sentinel/$APP/all-clear" --value "$ID" --type String --no-overwrite --query Version --output text
```

Expected: `1`. Then record the id and watch:

```bash
echo "ID=$ID" >> "$REC"; V=$(python3 drill/drill.py validate-record "$REC" --phase test2 --export) && eval "$V" && echo "loaded for test2" && python3 drill/drill.py wait-record "$TABLE" --status stood-down --id "$ID" --timeout 240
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
ID3=THE-NEW-ID; [ "$ID3" != "$ID" ] && echo "ID3=$ID3" >> "$REC" && V=$(python3 drill/drill.py validate-record "$REC" --phase test3 --export) && eval "$V" && echo "loaded for test3" && python3 drill/drill.py wait-record "$TABLE" --status destroying --id "$ID3" --timeout 300 && python3 drill/drill.py wait-key "$KEY" --state PendingDeletion --timeout 120 && sleep 70 && python3 drill/drill.py check-destroy "$TABLE" "$KEY" "$ID3"
```

Expected: the record reaching `destroying` for the new id; the key reaching `PendingDeletion`; then `destroy: key pending deletion, same instant in KMS and in the record, same incident`, with `claims 1`, the deletion seven days out and the history intact. A DESTROY email listing the key and the date.

Now write the all-clear for this id, too late. First confirm the setting still holds Test 2's value:

```bash
aws ssm get-parameter --name "/sentinel/$APP/all-clear" --query 'Parameter.[Value,Version]' --output text
```

Expected: Test 2's id and `1`. Then replace it:

```bash
aws ssm put-parameter --name "/sentinel/$APP/all-clear" --value "$ID3" --type String --overwrite --query Version --output text
```

Expected: `2`. Then:

```bash
sleep 130; python3 drill/drill.py check-destroy "$TABLE" "$KEY" "$ID3" && python3 drill/drill.py record "$TABLE" --status destroying --id "$ID3" --late-clear
```

Expected: an email saying the all-clear came after deletion began and the cutoff is NOT stood down. A fresh read showing the same incident still `destroying`, with `"lateClear": true`, and the key still pending deletion on the same date. The check stops if the late-clear mark is missing.

## Test 4: close the incident by reset

**Only for this exact, fully reconciled result.** If anything in the drill was unexpected or uncertain, do not reset: go to *Clean up*. A reset is never the way out of a failed drill.

A reset needs both the all-clear holding the incident id (written above) and an invoke naming the same id. It changes no key. It closes only an incident with nothing left open: every step done, every key read back and agreeing with the record.

Check that first, and note the revision it prints:

```bash
python3 drill/drill.py reconciled "$TABLE" "$KEY" "$ID3"
```

Expected: `reconciled: nothing halted, nothing owed, one claim, key pending deletion on the recorded date`, and `REV=` with a number. Then reset:

```bash
aws lambda invoke --function-name "$FUNCTION" --cli-binary-format raw-in-base64-out --payload "{\"sentinel\":\"reset\",\"id\":\"$ID3\",\"reason\":\"drill over\"}" /dev/stdout
```

Expected: `"action":"reset"` with the key's state read back, `"StatusCode": 200` and no `FunctionError`. Then, with THE-NEXT-REVISION being the noted revision plus one:

```bash
python3 drill/drill.py record "$TABLE" --status watching --reset-of "$ID3" --rev THE-NEXT-REVISION; aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text
```

Expected: the record `watching` at exactly the next revision, a clean reset of this incident with nothing resolved or waived, its history intact; a "closed by reset" email; and the key unchanged, still `PendingDeletion` on the same date. Do not cancel the deletion or change the key.

## Final check: every minute of the test interval

Wait three minutes after Test 4, then reconcile the whole interval, from the minute fixed after Test 0 to two minutes ago:

```bash
date -u +%Y-%m-%dT%H:%MZ; python3 drill/drill.py coverage "$APP" --from "$(cat ~/sentinel-$APP.from)" --export ~/sentinel-$APP.coverage.json
```

Expected: one line for every minute of the interval, each `TickCompleted=1.0  UnfinishedWork=0.0`; the interval's two ends and its count of expected minutes; eight lines, each ending `none` (missing, duplicate, outside and abnormal for the ticks; missing, duplicate, outside and above zero for unfinished work); and `coverage: all N expected minutes present once in both metrics`.

- `PENDING`: nothing was judged. Wait two minutes and run it again.
- `NOT COVERED`: the minutes at fault are listed. Do not run it again for a better answer. Record the list as the result: an unbroken watch over the drill is then **not shown**. The export is written either way and is never overwritten.

Then the alarms, as in Test 0:

```bash
python3 drill/drill.py metrics "$APP" "$STACK_ID" "$TOPIC"
```

Expected: all four alarms `OK`. This second command covers only the last ten minutes; the claim about the whole interval rests on `coverage` alone.

## Record

The two times that bound the run: the installation's start (`RUN`, as a time) and the test interval's start (`~/sentinel-$APP.from`), with the interval's end as `coverage` printed it. The coverage export, `~/sentinel-$APP.coverage.json`, whatever it says. For each test: the incident id, the times, every email received (subject and time), every block's output, and anything unexpected. Automatic cut while armed: **untested**. Stale-write refusal: **not exercised**, by design; the drill has one writer.

## Clean up

Only what this run recorded creating. Read the record, then load it for the phase you reached:

```bash
cat "$REC"; V=$(python3 drill/drill.py validate-record "$REC" --phase THE-PHASE --export) && eval "$V" && aws sts get-caller-identity --query Account --output text && echo "record says $ACCOUNT, $REGION; now ${AWS_REGION:-$AWS_DEFAULT_REGION}"
```

Go on only if the account and region match the record.

**If an identifier is missing from the record**, that thing's existence is unconfirmed, not ruled out. Do not delete anything by a guessed name and do not create again. Look in the install log, in the stack's events (`aws cloudformation describe-stack-events --stack-name hme-sentinel-$APP-cutoff`) and in CloudTrail for what this run created. If the evidence is incomplete, stop and keep everything for review.

```bash
python3 drill/drill.py resources "$STACK_ID" && aws sqs get-queue-attributes --queue-url "$QUEUE_URL" --attribute-names ApproximateNumberOfMessages --query Attributes --output text
```

Expected: the stack's resources, and `0` messages. If the count is not `0`, or cannot be read, keep the stack and the queue and stop: messages there are evidence of an undelivered event.

```bash
aws cloudformation delete-stack --stack-name "$STACK_ID" && aws cloudformation wait stack-delete-complete --stack-name "$STACK_ID" && echo "stack gone"
```

After the stack is gone, the record table, the undelivered-event queue and the log group are kept on purpose. **Do not delete them here.** They are this run's evidence, named in the record; removing them is a separate, later step once the evidence has been copied out and the identifiers checked again.

```bash
K=$(aws iam list-access-keys --user-name "sentinel-$APP" --query 'AccessKeyMetadata[].AccessKeyId' --output text) && [ "$K" = "$AKID" ] && aws iam delete-access-key --user-name "sentinel-$APP" --access-key-id "$AKID" && aws iam delete-user --user-name "sentinel-$APP" && echo "user gone"
```

If that printed nothing, the user holds a credential this run did not create: stop and look before deleting anything.

```bash
aws sns delete-topic --topic-arn "$TOPIC"
```

Remove the all-clear only if this run created it and it still holds the last value this run wrote:

```bash
aws ssm get-parameter --name "/sentinel/$APP/all-clear" --query 'Parameter.[Value,Version]' --output text
```

If that prints the last id you wrote, with the version you saw when you wrote it:

```bash
aws ssm delete-parameter --name "/sentinel/$APP/all-clear"
```

Otherwise leave it alone. The `armed` setting was never created; never touch it.

```bash
aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text; aws dynamodb describe-table --table-name "$TABLE" --query 'Table.[TableId,TableStatus]' --output text; aws logs describe-log-groups --log-group-name-prefix "$LOG_GROUP" --query 'logGroups[].logGroupName' --output text
```

Expected: the key `PendingDeletion` (it removes itself); the table with the `TABLE_ID` in the record, still there; the log group still there. If the drill stopped early and the key is `Enabled` or `Disabled`, first match the key's full ARN, account and region against its creation output and CloudTrail, and confirm the record shows no deletion request claimed or in flight. Only then schedule it yourself: `aws kms schedule-key-deletion --key-id "$KEY" --pending-window-in-days 7`. If in any doubt, leave it and send the outputs.

Keep the record file, the install log, the resources listing, the emails and every output private. Leave out of anything you send: credentials, secret access keys, data keys, session tokens and the subscription-confirmation link.

## If install fails

- **Reserved concurrency refused:** a new account with a low Lambda concurrency limit cannot reserve one execution. Record the error; the template needs that property made optional.
- **Stack rolls back:** `aws cloudformation describe-stack-events --stack-name "$STACK_ID" --query 'StackEvents[?ResourceStatus==`CREATE_FAILED`].[LogicalResourceId,ResourceStatusReason]' --output table`
