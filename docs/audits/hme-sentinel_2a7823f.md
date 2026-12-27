# HME Sentinel · Request 9 re-review

**Conditional approval for one supervised, disarmed, cutoff-only rehearsal.** Findings 9.1, 9.2 and 9.3 are closed at source level. The owner decides whether to proceed. This review gives no approval for arming, production installation, real keys, signer acceptance or a second run.

| Reference | Revision |
|---|---|
| Source | blockchainmint1/hme-sentinel · review-5-gaps · [2a7823f4c74ec0aabf7f42e83492bac2f9fdd26a](https://github.com/blockchainmint1/hme-sentinel/commit/2a7823f4c74ec0aabf7f42e83492bac2f9fdd26a) |
| Prior review | [80b79ab](hme-sentinel_80b79ab.md) · [changes since review](https://github.com/blockchainmint1/hme-sentinel/compare/80b79abee409590a91392d28a2775fbca02541d3...2a7823f4c74ec0aabf7f42e83492bac2f9fdd26a) |
| Base | [main at 94927c62df62ca4b4c070c21b0ddcf28c0d2f4d1](https://github.com/blockchainmint1/hme-sentinel/compare/94927c62df62ca4b4c070c21b0ddcf28c0d2f4d1...2a7823f4c74ec0aabf7f42e83492bac2f9fdd26a) |
| Evidence | [Developer handoff](https://github.com/blockchainmint1/hme-sentinel/blob/review-5-gaps/docs/handoffs/hme-sentinel_2a7823f.md) · [pinned guide](https://github.com/blockchainmint1/hme-sentinel/blob/2a7823f4c74ec0aabf7f42e83492bac2f9fdd26a/cutoff/DRILL.md) |
| Expected cutoff CodeSha256 | `MExD9pR74gPXKY0VIJxkSStPUTYG3yuW27ScMYv0UGQ=` |

## Scope and evidence

I compared the pinned revisions, read the previous report and handoff, and inspected the guide, drill tool and self-test definitions. The comparison contains those three files and the previous handoff. The deployment sources and packaging did not change from 80b79ab. The expected digest above matches the pinned install/CODE-SHA256 file and the handoff. I did not build the bundle or verify a deployed digest. The branch includes the new handoff in a later commit.

The tool uses the Python standard library and AWS CLI. The developer reports 73 drill checks, 55 cutoff tests, 66 signer tests and 10 operator tests passing, plus shell syntax checks. I did not rerun tests, invoke AWS or observe a rehearsal. The stand-in returns prepared data without validating the requested time range. The decision is based on this revision and does not rely on prior clearance.

## Finding dispositions

### 9.1 · High · Closed at source

The former snapshots could miss a gap in the middle of the run. The guide now fixes the start after Test 0 and waits three minutes after Test 4. The default exclusive end falls two whole minutes behind the current UTC minute. That includes the minute of Test 4 when the stated wait is observed.

The new check enumerates expected minutes, compares both series, lists missing, duplicate, outside and abnormal values, and writes raw results with the reconciliation before reporting a coverage failure. An incomplete service response can stop earlier, without an export. A recent snapshot alone no longer supports the whole-run claim.

**Evidence** — cutoff/DRILL.md lines 206–214 and 342–365, cutoff/drill/drill.py lines 244–324, cutoff/drill/selftest.py lines 215–251. Cases include 28 healthy minutes, a shared middle gap, earlier unfinished work, duplicates, abnormal ticks and export preservation.

**Live acceptance** — Compare the saved start, printed exclusive end and Test 4 completion time. Require the full test interval, with one tick and zero unfinished work in each minute and no anomalies. Retain the raw export. A missing export, partial answer or interval that omits any test cannot support a pass.

### 9.2 · Medium · Closed at source

The old checks could substitute expected resource names or accept an absent policy. Both physical resources and all seven compared alarm fields are now required. Missing evidence stops the check. The closing statement identifies the comparisons actually made.

**Evidence** — cutoff/drill/drill.py lines 201–241 and cutoff/drill/selftest.py lines 206–213. The latter explicitly omit four fields and both resources in separate cases.

**Live acceptance** — Record all four alarm comparisons and verify the targets, metrics, dimensions, missing-data treatment, state and notification configuration. An incomplete response is a stop. These checks do not establish live notification delivery or alarm timing.

### 9.3 · Low · Closed at source

The earlier general stop rule conflicted with expected read outcomes. The guide now places all three exceptions beside that rule and preserves the prohibition on repeating uncertain changes.

**Evidence** — cutoff/DRILL.md lines 9–21, 204, 252 and 342–353. In the implementation, PENDING applies when an explicit end is too recent. The guide's default end is already settled by construction.

**Live acceptance** — Record exceptions by phase. Allow only the stated Test 0 freshness retry, the expected missing parameter before the first write, and a pending coverage read. Treat NOT COVERED as a recorded failure. Do not rerun it for a better result.

## Conditions and order

1. Obtain the owner's decision for this exact commit. Follow the pinned guide with one supervised operator and disposable resources in an isolated test environment. Keep the cutoff disarmed throughout. Verify the revision, offline prerequisites, isolation and expected hash at the guide's checkpoints. Stop on any mismatch.
2. Preserve the run record and compare the real CLI responses with the guide. Apply the documented stop and cleanup rules. If evidence is incomplete, report the run as inconclusive or failed as appropriate. Keep operational records private.
3. Return a sanitized result covering each test, interval reconciliation, alarm observations, unexpected results and cleanup status for separate review. An automatic cutoff while armed and a live stale-write race remain untested. No broader release decision follows automatically.
