# Signer operator

The install blocks for the signer in `../signer`. The administrator runs them in AWS CloudShell, one block at a time, each ending in a read-back. Nothing here is run during development: the tests drive the same code against a local stand-in for the AWS CLI.

**Status: review only.** No block has run against AWS.

| Block | What it does |
|---|---|
| 0 | Reads the operating keys' public halves from the key manifest. Changes nothing |
| 1 | Identity key, runtime role, ledger table, pause settings, RPC secret (empty) |
| 2 | The function in shadow mode: it can sign pull requests but not transactions. The alert topic, the alert rules and the three alarms are created here. Schedule off |
| 3 | Checks the alert email is confirmed and the RPC secret is set, then turns the schedule on. It creates no alarm |
| 4 | Live mode. Production only. Needs a clearance file with the expected text and a typed confirmation. The file's hash is recorded in the read-back after the change; it is **not** compared with an approved value beforehand. Binding the clearance to the package, account and environment before any change is still to do |

**Before block 3**, read `readback-2.json` from block 2. It should show: `alertRules`, one rule per kind of change watched; `alertEmail`, the topic the alarms notify and whether its email is confirmed; `failedPullAlarm` (five one-minute periods, missing data counts as failing); `undeliveredResultAlarm` (three one-minute periods in which the bridge did not accept a decision); `functionErrorAlarm`; and `schedule` with state `DISABLED`. A failure setting up any alarm stops block 2, not block 3.

`./staging.sh <block> <workdir> <key-manifest-dir-or-dash>` and `./production.sh …` refuse to run outside CloudShell.

## What is yours, not ours

Two files describe a deployment and are deliberately not in this repository:

- **The policy file** (`function/policy.json` in a built package): hosts, enabled operations and limits. `../signer/config/example.policy.json` shows the shape with example values.
- **The deployment file** (`deployment.json` beside `operator.mjs` in a built package): the two account numbers, the administrator session the blocks insist on, and the alert address. `example.deployment.json` shows the shape.

`node package.mjs /tmp/<fresh-directory> <policy.json> <deployment.json> <approved.json>` builds the release package, with both files inside it and a `SHA256SUMS` over everything. `approved.json` holds the SHA-256 of each file as approved outside this repository; the build stops if either differs, or if either is one of the examples. There is no default: leaving a file out is an error.

`node package.mjs /tmp/<fresh-directory> --example` builds from the examples for rehearsal. That package is marked, and `staging.sh` and `production.sh` refuse to run from it. They also refuse if a test override is set in the shell.

## Checks

```
node --test --test-concurrency=1 operator.test.mjs
python3 aws-contracts.py
```

The second checks every AWS command the blocks issue against the AWS CLI's own command model, offline. It needs the AWS CLI installed.

## Rules of this folder

- Every change to AWS is one call with no automatic retry, followed by a read-back.
- No block reads, prints or stores a private key, an access key or the RPC secret's value.
- A block stops if the signed-in session is not the named administrator in the named account.
- Going live needs the clearance file and the typed confirmation, in production only.
- The account and administrator the blocks insist on come from `deployment.json` in the package. Whoever approves a package must approve that file's hash, held somewhere other than the package.

## Known limit

Resource names and the three key roles are still fixed for one application (`tsd-…`). A second application needs these made settings first.
