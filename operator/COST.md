# Signer running-cost line

Estimates below use us-east-1 public prices read from AWS's own pricing pages for this review, a 30-day month, 256 MB Lambda, one run per minute lasting about 50 seconds, and five empty-work pulls per run. They are planning estimates, not a bill quote. Free tier, taxes, log volume, backup size and actual traffic can change the result.

## Monthly estimate

| Item | One production deployment | Staging + production shadows together |
|---|---:|---:|
| Identity keys | $1.00 | $2.00 |
| RPC secrets | $0.40 | $0.80 |
| Identity signatures, 216,000 per deployment | $3.24 | $6.48 |
| Lambda requests, 43,200 per deployment | $0.01 | $0.02 |
| Lambda duration, 540,000 GB-seconds per deployment, before free tier | $9.00 | $18.00 |
| **Subtotal before free tier and small usage lines** | **$13.65** | **$27.30** |

AWS states that each customer-managed KMS key costs $1/month and gives an ECC P-256 example of $0.15 per 10,000 signing requests: [AWS KMS pricing](https://aws.amazon.com/kms/pricing/). Secrets Manager's own examples use $0.40 per secret/month and $0.05 per 10,000 API calls: [Secrets Manager pricing](https://aws.amazon.com/secrets-manager/pricing/). Lambda lists one million requests and 400,000 GB-seconds/month in its free tier; the duration estimate uses $0.0000166667 per x86 GB-second: [Lambda pricing](https://aws.amazon.com/lambda/pricing/).

The two-shadow subtotal is why staging should not be left running unnecessarily after acceptance. Production steady state is roughly **$10–15/month before small variable lines**, consistent with the earlier planning range. Applying the full Lambda free tier could lower the estimate, but this note does not assume how much is available across the organization's accounts.

Additional lines:

- About eight payouts/day add roughly 240 result-request signatures/month, about $0.004 at the ECC rate. Refusals still need signed work pulls; retries, failures and busier traffic add usage.
- DynamoDB is on demand, so reads, writes, storage and point-in-time recovery depend on actual ledger size and request count: [DynamoDB pricing](https://aws.amazon.com/dynamodb/pricing/).
- CloudWatch log ingestion/storage and any alarms beyond the free allowance vary with failures and existing account usage. The pricing page lists ten standard-resolution alarm metrics in the free tier: [CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/).
- Standard SSM parameters have no additional charge: [Systems Manager pricing](https://aws.amazon.com/systems-manager/pricing/).
- Default-bus AWS service events and the small SNS email volume are expected to be minor; actual delivery and event usage remain on the bill: [EventBridge pricing](https://aws.amazon.com/eventbridge/pricing/).
- The six existing operating keys already cost about $6/month and are not new operator-package charges. Counting those plus both identity keys and both RPC secrets gives $8.80/month of fixed key/secret storage during the two-shadow period.

No VPC, NAT gateway, function URL, API Gateway or provisioned DynamoDB capacity is created, avoiding those fixed charges.
