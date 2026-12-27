# Handoff: hme-sentinel at 2a7823f

27 December 2026. From the developer. Public repository: no account, host or limit is named here.

| | |
|---|---|
| Repository | `blockchainmint1/hme-sentinel` |
| Branch | `review-5-gaps` |
| **Implementation commit to review** | `2a7823f4c74ec0aabf7f42e83492bac2f9fdd26a` |
| Previous reviewed commit | `80b79abee409590a91392d28a2775fbca02541d3`, report `docs/audits/hme-sentinel_80b79ab.md` on `auditor/reports`: Changes requested |
| Base | `main` at `94927c62df62ca4b4c070c21b0ddcf28c0d2f4d1` |
| Comparison with the previous review | https://github.com/blockchainmint1/hme-sentinel/compare/80b79ab...2a7823f |
| Files changed since `80b79ab` | `cutoff/DRILL.md`, `cutoff/drill/drill.py`, `cutoff/drill/selftest.py`, and the earlier handoff file |
| Cutoff bundle hash | `MExD9pR74gPXKY0VIJxkSStPUTYG3yuW27ScMYv0UGQ=`, unchanged: nothing in the deployed function changed |
| Dependencies | None added. The drill tool uses the Python standard library and the AWS CLI |

A later commit adds this file. The commit to review is the one above.

## Scope asked

Re-review of findings 9.1, 9.2 and 9.3, and a fresh, scoped decision on one supervised, disarmed, cutoff-only rehearsal per `cutoff/DRILL.md` at this commit. No earlier clearance is relied on.

Not asked: arming, any production installation, signer acceptance.

## Status

Offline only. Nothing has run against AWS at any revision.

## Test results (developer's; not independently reproduced)

| Suite | Command | Result |
|---|---|---|
| Drill tool self-test | `python3 cutoff/drill/selftest.py` | 73 of 73 (was 54) |
| Cutoff | `cd cutoff && npm test` | 55 of 55 |
| Signer | `cd signer && npm test` | 66 of 66 |
| Operator | `cd operator && node --test` | 10 of 10 |
| Guide's command blocks | `bash -n` on each | all parse |

The self-test's stand-in for the AWS CLI answers from a fixed scenario and ignores the time range asked for. That real CloudWatch returns one sample per minute in the shape assumed here is **not verified**.

## Responses by finding

### 9.1, high: a ten-minute lookback cannot certify the full run

`cutoff/drill/drill.py`: new command `coverage`, function `cmd_coverage`. `cutoff/DRILL.md`: "Final check: every minute of the test interval", and the step after Test 0 that fixes the interval's start.

| Acceptance point | Answer |
|---|---|
| Exact UTC interval, installation separate from the test | After Test 0 passes, the operator writes the current UTC minute once to `~/sentinel-$APP.from`. `coverage --from` takes that minute; the end defaults to two minutes before now and is printed. Installation is everything before that minute |
| Complete interval export | `--export FILE` writes the reconciliation and CloudWatch's raw answer. It is written when the check fails too, and never overwrites a file |
| Both metrics against every expected minute | Each expected minute is printed with both values. Eight lists follow, each `none` or the minutes at fault: missing, duplicate, outside and abnormal for ticks (any value but 1); missing, duplicate, outside and above zero for unfinished work |
| Missing middle minute in both series | Self-test: named in both lists, exit 1, `NOT COVERED` |
| Earlier nonzero unfinished work | Self-test: named with its value, exit 1 |
| Fully healthy run longer than ten minutes | Self-test: 28 minutes, every minute listed, exit 0 |
| A final snapshot supports only a recent-health claim | `metrics` now ends "This shows recent health only". A self-test shows `metrics` passing a window with a minute missing from both series, with that wording. The guide says the whole-interval claim rests on `coverage` alone |

Also tested: a repeated sample, two ticks in one minute, a sample outside the interval, partial data, a malformed start, and an interval that ends inside the unsettled minutes (`PENDING`, nothing judged).

Limits: at most 180 minutes in one run. `NOT COVERED` is recorded, not retried. One tick per minute is treated as the only healthy value, so a tick that slips into the neighbouring minute will show as one missing and one abnormal; that is reported, not explained away.

### 9.2, medium: missing alarm fields treated as expected values

`cutoff/drill/drill.py`, `cmd_metrics`.

- The stack listing must contain both `Function` and `DeliveryFailures`. If either is absent the check stops with `INCOMPLETE`. No expected name is substituted.
- Each alarm must come back with `Namespace`, `MetricName`, `Dimensions`, `TreatMissingData`, `StateValue`, `ActionsEnabled` and `AlarmActions`. An absent field stops with `INCOMPLETE`, before any comparison.
- The closing line now states what was compared, not a general pass.
- Self-tests: four absent alarm fields and two absent resources, each `INCOMPLETE`, none printing the closing line. The earlier wrong-value cases are kept.

### 9.3, low: the stop rule for delayed metrics

`cutoff/DRILL.md`, under the stop rule: a table of the three expected read-only results, each with its meaning and what to do.

| Where | Result | Treated as |
|---|---|---|
| Test 0 | `NOT FRESH` | Pending, neither healthy nor failed. One repeat after two minutes, then stop |
| Test 2, read before writing the all-clear | `ParameterNotFound` | Expected absence. Any other failed read stops |
| Final check | `PENDING` | Nothing judged. Wait and repeat |

The rule against repeating an uncertain state change is restated directly below the table.

## Boundaries, unchanged

The rehearsal stays disarmed, in a disposable account context with one new disposable key. It does not show an automatic cut while armed or a live stale-write race; the guide records both as untested. The documented clean-up keeps the incident table, queue and logs. No clean-up result has been observed.

## Unresolved checks

- Everything listed as unresolved in `docs/handoffs/hme-sentinel_80b79ab.md` still stands.
- `coverage` and `metrics` have met only a stand-in, never the real CLI's answers.
