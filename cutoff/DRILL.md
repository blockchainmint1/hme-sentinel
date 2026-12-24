# Drill

Prove the cutoff end to end on a throwaway key, in a test account, before it goes near a real one. About 30 minutes. Costs well under a dollar.

**Status:** these steps have not yet been run against AWS. Every command has been checked for syntax against the AWS CLI offline, except `lambda invoke`, whose `--cli-binary-format` flag exists only in AWS CLI v2 (which CloudShell has). Expect to correct them on the first pass, and record what happened.

Run in CloudShell as an administrator. Every command is for the throwaway resources it creates; none names a real key.

## Set up

```bash
git clone https://github.com/blockchainmint1/hme-sentinel && cd hme-sentinel/cutoff && npm test
```

```bash
KEY=$(aws kms create-key --description "sentinel drill throwaway" --query KeyMetadata.Arn --output text); echo "$KEY"
```

```bash
aws iam create-user --user-name sentinel-drill-app --query User.Arn --output text && aws iam create-access-key --user-name sentinel-drill-app --query AccessKey.Status --output text
```

```bash
TOPIC=$(aws sns create-topic --name sentinel-drill --query TopicArn --output text); aws sns subscribe --topic-arn "$TOPIC" --protocol email --notification-endpoint YOUR-EMAIL
```

Confirm the subscription from the email before going on.

```bash
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
cat > /tmp/drill.json <<EOF
[
  { "ParameterKey": "AppName", "ParameterValue": "drill" },
  { "ParameterKey": "KeyArns", "ParameterValue": "$KEY" },
  { "ParameterKey": "DestroyKeyArns", "ParameterValue": "$KEY" },
  { "ParameterKey": "AllowedKeyUserArns", "ParameterValue": "arn:aws:iam::$ACCOUNT:user/sentinel-drill-app" },
  { "ParameterKey": "CallerUserName", "ParameterValue": "sentinel-drill-app" },
  { "ParameterKey": "AlertTopicArn", "ParameterValue": "$TOPIC" },
  { "ParameterKey": "WindowSeconds", "ParameterValue": "120" },
  { "ParameterKey": "GuardDutyMinSeverity", "ParameterValue": "0" }
]
EOF
./install/install.sh drill /tmp/drill.json
```

Expected: `Installed. Not armed by this script.` and an armed setting of `missing`.

## Test 1: disarmed, a tripwire only alerts

Your administrator login is not on the allowed list, so using the key is a tripwire.

```bash
aws kms generate-data-key --key-id "$KEY" --key-spec AES_256 --query KeyId --output text
```

Expected within a few minutes: an email saying a tripwire fired while DISARMED. Then:

```bash
aws kms describe-key --key-id "$KEY" --query KeyMetadata.KeyState --output text
```

Expected: `Enabled`. If no email arrives, the foreign-key-use rule is not receiving events; stop and record that.

## Test 2: armed, sever, then all-clear

```bash
aws ssm put-parameter --name /sentinel/drill/armed --value armed --type String --overwrite
```

```bash
aws kms generate-data-key --key-id "$KEY" --key-spec AES_256 --query KeyId --output text
```

Expected: a SEVERED email carrying a cutoff id and a deadline two minutes out. Give the all-clear at once, with that id:

```bash
aws ssm put-parameter --name /sentinel/drill/all-clear --value THE-ID --type String --overwrite
```

Expected: an "all-clear accepted" email within a minute. Then check all three:

```bash
aws kms describe-key --key-id "$KEY" --query KeyMetadata.KeyState --output text; aws iam list-access-keys --user-name sentinel-drill-app --query 'AccessKeyMetadata[].Status' --output text; aws ssm get-parameter --name /sentinel/drill/state --query Parameter.Value --output text
```

Expected: `Disabled`, `Inactive`, and a state of `stood-down`. Wait five more minutes and confirm the key is still `Disabled`, not `PendingDeletion`.

## Restore

Disarm first, because re-enabling a key is itself a tripwire.

```bash
aws ssm put-parameter --name /sentinel/drill/armed --value disarmed --type String --overwrite
```

```bash
aws kms enable-key --key-id "$KEY"; aws ssm delete-parameter --name /sentinel/drill/state; aws ssm delete-parameter --name /sentinel/drill/all-clear
```

Expected: a DISARMED email for the enable-key call, and nothing cut.

## Test 3: manual sever, no all-clear, destroy

A manual sever works while disarmed.

```bash
aws lambda invoke --function-name hme-sentinel-drill-cutoff --cli-binary-format raw-in-base64-out --payload '{"sentinel":"sever","reason":"drill"}' /dev/stdout
```

Expected: a SEVERED email. Do nothing for three minutes. Then:

```bash
aws kms describe-key --key-id "$KEY" --query 'KeyMetadata.[KeyState,DeletionDate]' --output text
```

Expected: `PendingDeletion` with a date seven days out, and a DESTROY email.

## Test 4: the function cannot undo anything

Read the role's policy and confirm it has no `kms:EnableKey`, `kms:CancelKeyDeletion`, `kms:Decrypt` or `kms:Sign`, and can write only its own state setting.

```bash
aws iam get-role-policy --role-name hme-sentinel-drill-cutoff --policy-name cutoff --query 'PolicyDocument.Statement[].[Sid,Action]' --output json
```

## Clean up

```bash
aws cloudformation delete-stack --stack-name hme-sentinel-drill-cutoff
```

```bash
for k in $(aws iam list-access-keys --user-name sentinel-drill-app --query 'AccessKeyMetadata[].AccessKeyId' --output text); do aws iam delete-access-key --user-name sentinel-drill-app --access-key-id "$k"; done; aws iam delete-user --user-name sentinel-drill-app
```

```bash
aws sns delete-topic --topic-arn "$TOPIC"; for p in armed state; do aws ssm delete-parameter --name /sentinel/drill/$p; done
```

Leave the throwaway key in `PendingDeletion`; it removes itself.

## If install fails

- **Reserved concurrency refused:** a new account with a low Lambda concurrency limit cannot reserve one execution. Record the error; the template needs that property made optional.
- **Stack rolls back:** `aws cloudformation describe-stack-events --stack-name hme-sentinel-drill-cutoff --query 'StackEvents[?ResourceStatus==`CREATE_FAILED`].[LogicalResourceId,ResourceStatusReason]' --output table`
