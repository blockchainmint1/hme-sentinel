# Signer operator

The install blocks for the signer in `../signer`. The administrator runs them in AWS CloudShell, one block at a time, each ending in a read-back. Nothing here is run during development: the tests drive the same code against a local stand-in for the AWS CLI.

**Status: review only.** No block has run against AWS.

| Block | What it does |
|---|---|
| 0 | Reads the operating keys' public halves from the key manifest. Changes nothing |
| 1 | Identity key, runtime role, ledger table, pause settings, RPC secret (empty) |
| 2 | The function in shadow mode: it can sign pull requests but not transactions. Schedule off |
| 3 | Alert rules and alarms, then the schedule on, only once the alert email is confirmed |
| 4 | Live mode. Production only, and only with a clearance file whose hash is checked |

`./staging.sh <block> <workdir> <key-manifest-dir-or-dash>` and `./production.sh …` refuse to run outside CloudShell.

## What is yours, not ours

Two files describe a deployment and are deliberately not in this repository:

- **The policy file** (`function/policy.json` in a built package): hosts, enabled operations and limits. `../signer/config/example.policy.json` shows the shape with example values.
- **The deployment file** (`deployment.json` beside `operator.mjs` in a built package): the two account numbers, the administrator session the blocks insist on, and the alert address. `example.deployment.json` shows the shape.

`node package.mjs /tmp/<fresh-directory> <policy.json> <deployment.json>` builds the package to hand over, with both files inside it and a `SHA256SUMS` over everything. With no files named it builds from the examples, which is what the tests use.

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

## Known limit

Resource names and the three key roles are still fixed for one application (`tsd-…`). A second application needs these made settings first.
