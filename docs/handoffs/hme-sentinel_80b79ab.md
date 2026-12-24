# Handoff: hme-sentinel at 80b79ab

24 December 2026. From the developer. This repository is public, so this page names no account, host or limit and quotes no audit report. The cutoff's review history and the proposed drill cover sheet are private; see "Private attachments".

| | |
|---|---|
| Repository | `blockchainmint1/hme-sentinel` |
| Branch | `review-5-gaps` |
| **Implementation commit to review** | `80b79abee409590a91392d28a2775fbca02541d3` |
| Base | `main` at `94927c62df62ca4b4c070c21b0ddcf28c0d2f4d1` (the revision first audited) |
| Commits since base | `e8628e1` (cutoff reset, installer and drill checks), `025e865` (findings F1 to F5), `80b79ab` (three signer tests; nothing under `cutoff/`) |
| Comparison | https://github.com/blockchainmint1/hme-sentinel/compare/94927c6...80b79ab |
| Cutoff bundle hash | `MExD9pR74gPXKY0VIJxkSStPUTYG3yuW27ScMYv0UGQ=` (`cutoff/install/CODE-SHA256`) |
| Signer function hash, example build | `node operator/package.mjs <new empty folder> --example`, then `function/index.mjs` in `SHA256SUMS` |
| Dependencies | Lockfiles in `signer/` and `operator/`; `cutoff/` has no runtime dependency beyond the AWS SDK in the Lambda runtime |

A later commit adds this file. The commit to review is the one above.

## Scope asked

1. Re-review of F1 to F5 at `80b79ab` (already closed at source level at `025e865`), with the correction under "Interrupted runs".
2. A separate decision on one supervised, disarmed, cutoff-only rehearsal, per `cutoff/DRILL.md` at this commit.

Not asked: arming, any production installation, signer acceptance, approval of any signer fingerprint.

## Status

Offline only. Nothing has been deployed or run against AWS at any revision. No rehearsal is being run.

## Test results (developer's; not independently reproduced)

| Suite | Command | Result |
|---|---|---|
| Signer | `cd signer && npm test` | 66 of 66 |
| Signer typecheck | `npm run typecheck` | clean |
| Operator | `cd operator && node --test` | 10 of 10 |
| Operator CLI contract check, offline | `python3 operator/aws-contracts.py` | PASS |
| Cutoff | `cd cutoff && npm test` | 55 of 55 |
| Drill tool self-test | `python3 cutoff/drill/selftest.py` | 54 of 54 |

## Responses by finding

## F1 (your finding 1), high: polling past the invocation budget

`signer/src/poller.ts` `runLoop`, `signer/src/handler.ts`.

- The deadline is fixed at the first line of the handler, before start-up, as the earlier of 50 seconds from invocation and Lambda's reported remaining time less 5 seconds. Start-up is counted against it.
- A 10-second reserve is kept at the end. No pull starts in it, and inside a pass no further item starts in it. Items left are counted as `notReached` and logged; the bridge offers them again.
- The next pass is timed from the clock. A pass that overruns its interval is followed at once only while the reserve is intact.
- A run with no time for one pass makes none and raises `no-time-for-a-pass`.

Timing traces from the tests (milliseconds; `work` is how long each pass took):

| Case | Pass starts | Ends | Passes | Stopped by |
|---|---|---|---|---|
| Negligible work | 0, 10000, 20000, 30000, 40000 | 40000 | 5 | schedule |
| First pass takes 42 s (your example) | 0 | 42000 | 1 | time |
| Passes of 25 s then 14 s | 0, 25000, 39000 | 39000 | 3 | schedule |
| Passes of 25 s then 15.001 s | 0, 25000 | 40001 | 2 | time |
| Every pass takes 10 s | 0, 10000, 20000, 30000, 40000 | 50000 | 5 | time |
| Start-up took 28 s | 28000, 38000 | 38000 | 2 | schedule |
| Start-up took 40.001 s | none | 40001 | 0 | time |

**What this does not bound.** One item already started is not interrupted. If a single decision or delivery takes longer than the 10-second reserve plus Lambda's 5 spare seconds, the run can be cut off before its summary. Whether a decision was recorded by then depends on where the cut falls; see "Interrupted runs" below. Bounding a single item needs per-call timeouts on the evidence and KMS calls. **Not implemented.**

## F2 (your finding 2), high: healthy ticks from an outdated window

`cutoff/drill/drill.py` `cmd_metrics`.

- The reporting-delay allowance is explicit: `FRESH_MINUTES = 2`. The newest sample must be from one of the last two finished minutes.
- The check prints `latest sample HH:MMZ; window ended HH:MMZ; allowance 2 minutes`.
- An older newest sample stops with `NOT FRESH`, worded as silent-or-pending and not a healthy result, and prints no healthy line.
- Both series must be `Complete`; partial data, a continued answer, and repeated or misaligned timestamps stop.

| Case, for a window ending 12:10 | Result |
|---|---|
| Healthy only at 12:00, 12:01, 12:02 (your example) | `NOT FRESH`, exit 1 |
| Sequence ending 12:09 | passes |
| Sequence ending 12:08, just inside | passes |
| Sequence ending 12:07, just outside | `NOT FRESH`, exit 1 |
| Partial data | stops |

The self-test builds these relative to the current minute, not at a fixed 12:10.

## F3 (your finding 3), medium: summaries omit failed delivery

`signer/src/poller.ts`, `operator/operator.mjs` `ensureAlerts`.

Each run's summary now counts separately: `acknowledged`, `redelivered` (acknowledged results that repeated an earlier decision), `refusedPosts`, `failedPosts`, `undecided`, `notReached`, `failedPulls`, plus `stoppedBy`, `startupMs` and `runMs`. Every pulled item lands in exactly one of acknowledged, refused, failed, undecided or not reached.

Sample summaries from the tests, identical pull counts:

```
bridge stored it      {"signerRun":true,"application":"tsd","passes":1,"pulled":1,"acknowledged":1,"redelivered":0,"refusedPosts":0,"failedPosts":0,"undecided":0,"notReached":0,"failedPulls":0,"stoppedBy":"schedule"}
bridge refused it     {"signerRun":true,"application":"tsd","passes":1,"pulled":1,"acknowledged":0,"redelivered":0,"refusedPosts":1,"failedPosts":0,"undecided":0,"notReached":0,"failedPulls":0,"stoppedBy":"schedule"}
delivery failed       {"signerRun":true,"application":"tsd","passes":1,"pulled":1,"acknowledged":0,"redelivered":0,"refusedPosts":0,"failedPosts":1,"undecided":0,"notReached":0,"failedPulls":0,"stoppedBy":"schedule"}
later retry succeeded {"signerRun":true,"application":"tsd","passes":1,"pulled":1,"acknowledged":1,"redelivered":1,"refusedPosts":0,"failedPosts":0,"undecided":0,"notReached":0,"failedPulls":0,"stoppedBy":"schedule"}
```

The live handler's line also carries `startupMs` and `runMs`.

**Operational signal.** A new metric filter counts `result-delivery-failed` and `result-refused-by-bridge` log lines, and a new alarm, `tsd-signer-results-undelivered-three-minutes`, fires on three consecutive one-minute periods with at least one. Missing data does not fire it. One isolated failure does not alarm; it shows in that run's summary.

Not tested: the filter pattern and the alarm against real CloudWatch. The offline contract check confirms only that the commands are well formed.

## F4 (your finding 4), low: alarm creation in the wrong block

`operator/README.md`. Block 2 now says it creates the alert topic, the alert rules and the three alarms. Block 3 says it checks the email and the secret and turns the schedule on, and creates no alarm. A new paragraph lists what to read in `readback-2.json` before block 3: `alertRules`, `alertEmail`, `failedPullAlarm`, `undeliveredResultAlarm`, `functionErrorAlarm`, and `schedule` with state `DISABLED`. The read-back now carries the two alarm entries that were missing.

## F5 (your finding 5), low: cutoff latency presented as established

`README.md`, `cutoff/README.md`. "Within seconds" is now stated as a design target, not a measurement, with the note that AWS's event delivery time is outside Sentinel's control. The cutoff guide's limits now say the time has not been measured, and that the first supervised rehearsal should record event time, receipt time and confirmed-disabled time for the last key in the list, and report sample size and range next to the target.

## Interrupted runs (correction to the earlier hand-over)

The earlier hand-over said a run cut off mid-item has its decision in the ledger. That holds only if the cut comes after the record. Covered by the last three tests in `signer/test/pull.test.ts`:

| Where the run is cut | What exists | What the next run does |
|---|---|---|
| During the decision, before the record | Nothing recorded, signed or sent | Decides fresh and signs once |
| After the record, before delivery | One recorded decision and signature | Repeats the same bytes, marked `redelivered`; no new signature |
| After the receiver stored the result, acknowledgment lost | One result at the receiver; the signer reports a failed post | If offered again, repeats the same bytes; no new signature |

"Cut off" is simulated by an error thrown at that point. A real platform termination has not been exercised.

## The rehearsal procedure

`cutoff/DRILL.md` at this commit is the whole procedure. Scope: one operator, a staging account, one new disposable key, one new disposable login, one new topic, a 120-second window, no application topic, no pause setting, never armed. Stop conditions and the evidence to return are in that file.

What the rehearsal will not show: an automatic cut while armed, or time to disablement after one; refusal of a stale writer; delivery to the undelivered-event queue; the exceptional reset options.

## Unresolved checks

- Per-item time bound in the signer: not implemented.
- CloudWatch metric extraction, alarm timing, the new undelivered-results filter and alarm, event shapes for the tamper rules, and the drill tool against real CLI output: never run against AWS.
- No end-to-end test of the signer's client against a real receiver's handlers.
- Open from earlier review of the cutoff, before real keys: a halt landing just after a claim; serialised administrative recovery; durable retry of the closing alert.
- The signer's function hash changed with F1 and F3. No approval of the new hash exists.

## Private attachments

In `blockchainmint1/tsd-swap` (private), branch `claude/signing-system-design`: `docs/handoffs/` indexes them. They hold the earlier review history, which revision was previously cleared, the old and current rehearsal procedures compared, and the proposed cover sheet with the account named.
