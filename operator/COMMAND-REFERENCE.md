# AWS command reference — signer operator

`aws-contracts.py` captures the actual operator scripts, validates every mutation against installed botocore models, and submits each unique argument set only to a loopback HTTP server through the real AWS CLI with dummy credentials. This proves local parameter contracts, not live service acceptance or permissions.

## 23 mutation types

| Service | Operations | Boundary |
|---|---|---|
| KMS | create-key, create-alias | One P-256 single-Region identity key per deployment; no import, sign or delete command |
| IAM | update-assume-role-policy, put-role-policy | Existing placeholder only; exact function trust; one reviewed inline policy |
| DynamoDB | create-table, update-continuous-backups, put-resource-policy | One on-demand ledger, deletion protection, PITR, restricted readers |
| SSM | put-parameter | Only creates a missing Standard pause setting; existing value is never overwritten |
| Secrets Manager | create-secret, put-resource-policy | One RPC secret with no initial value; runtime/admin read boundary |
| SNS | create-topic, set-topic-attributes | `signer-alerts`, account-conditioned EventBridge publishing |
| Logs | create-log-group, put-retention-policy, put-metric-filter | One Lambda log group, 30 days, failed-pull metric |
| Lambda | create-function, update-function-code, update-function-configuration, put-function-concurrency, add-permission | Node 22, 55 seconds, concurrency one, schedule-only invoke; no URL operation |
| EventBridge | put-rule, put-targets | One schedule plus seven change alerts; every target response checked for zero failures |
| CloudWatch | put-metric-alarm | Five-minute failed-pull and immediate function-error alarms |

All other AWS calls are reads. No write is automatically retried. `awsWrite` requires an empty successful response for operations documented as silent; body-returning operations must be valid JSON. Identity, table, function, schedule, role, secret and public-key read-backs are saved without RPC secret values.

## Important CLI contract

AWS CLI v2 rejects `create-function --code ZipFile=fileb://...`; this package uses its required `--zip-file fileb://...` option. The validator maps that convenience option back to `Code.ZipFile` for botocore model validation. This case is covered by a real-CLI loopback check.
