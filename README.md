# HME Sentinel

A signing service for applications that hold keys on behalf of their users, built so that the application can decide what should be signed but cannot sign, and so that the service cuts its own access to the keys when something looks wrong.

**Status: early.** Everything here has offline tests only. Nothing has been run against AWS, the code as it stands in this repository has not been independently reviewed, and it protects nothing yet. Do not rely on this for real keys today.

## The idea

- **The application proposes, Sentinel disposes.** Keys live in AWS KMS in an account the application has no credentials for. Sentinel pulls proposed transactions, decodes them itself, checks them against its own evidence and its limits, records the decision, and only then asks KMS for a signature.
- **A tripwire cuts the connection.** If the keys are used by anything unexpected, or the rules around them change, Sentinel disables the keys. The target is within seconds of the event reaching it; that is a design target, not a measurement. No end-to-end time has been measured yet, and how long AWS takes to deliver the triggering event is outside Sentinel's control. For keys whose owners hold their own copy, it goes further: with no all-clear inside a set window, the service's copies are put beyond use for good.

## What is here

| Path | What it is |
|---|---|
| [`signer/`](signer/) | The signer: pulls work, decodes and checks it, applies limits, writes the ledger, asks KMS to sign |
| [`operator/`](operator/) | The install blocks an administrator runs to set the signer up in an AWS account |
| [`cutoff/`](cutoff/) | The tripwire cutoff: one small function, its install template and its tests |
| [`docs/design.md`](docs/design.md) | The target design and what it does and does not protect against |

## Licence

Not yet chosen. Until a licence is added, all rights are reserved.

## Reporting a problem

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting on this repository.
