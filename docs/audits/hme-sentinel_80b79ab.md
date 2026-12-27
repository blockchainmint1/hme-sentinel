# HME Sentinel • Request 9 | Cutoff source review

**Verdict — Changes requested.** Keep the AWS drill on hold. The current procedure can establish recent healthy ticks, but its two metric snapshots cannot substantiate uninterrupted coverage of the drill. Reconcile the evidence requirements below before authorizing a run. This assessment is independent of the private application review.

**Repository** — blockchainmint1/hme-sentinel, review-5-gaps  
**Reviewed implementation** — 80b79abee409590a91392d28a2775fbca02541d3  
**Cutoff content** — unchanged from 025e86536096a640746bc134e4265045df9c48a5

[Compare main at 94927c6 with the reviewed implementation](https://github.com/blockchainmint1/hme-sentinel/compare/94927c62df62ca4b4c070c21b0ddcf28c0d2f4d1...80b79abee409590a91392d28a2775fbca02541d3) · [Developer handoff](https://github.com/blockchainmint1/hme-sentinel/blob/review-5-gaps/docs/handoffs/hme-sentinel_80b79ab.md)

**Scope and publication note** — This publishes the original request 9 findings. The developer identified the handoff after the source review. It confirms the implementation, base and disarmed scope. Prior clearance documents were outside the original review. No new implementation or prior clearance is assessed here.

**Dependencies and verification** — The rehearsal depends on the metric and alarm data returned by the AWS CLI. The handoff reports offline testing and identifies live CLI behavior as unverified. No project code or tests ran. No AWS account was accessed. No clearance, migration, cleanup action or deployment is authorized by this report.

## What the history supports

| Revision | Evidence |
|---|---|
| 94927c6 | Original audit baseline on main. Earlier history includes review responses 465a85d, afecc55 and bf66e1f. Commit descriptions cannot establish what an auditor authorized. |
| e8628e1 | Revised incident reconciliation, drill validation and alarm checks. cutoff/test/core.test.mjs lines 489–659 cover stale writes, attempted deletion records, unresolved work, reset and closing-alert outcomes. These are offline test definitions. |
| 025e865 | Added the explicit latest-sample age check and boundary cases. The original stale-data finding remains closed. |
| 80b79ab | Only signer/test/pull.test.ts changed from 025e865. Lines 240–288 simulate interrupted decisions, interrupted delivery and a lost acknowledgment. The stand-in re-offers or withholds work as directed by the test. This does not verify an external receiver or actual process termination. |

## 9.1 • High priority for drill acceptance | A ten-minute lookback cannot certify the full run

**Evidence** — cutoff/DRILL.md lines 3, 170–194, 218–246, 262–294 and 322–332. See cutoff/drill/drill.py lines 169–212.

The guide estimates about 45 minutes. It requests metrics at Test 0 and again after reset, with ticks every minute throughout and zero unfinished work. Each invocation reads the ten most recent completed minutes. The automatic health check requires matching timestamps across the series, three consecutive healthy recent points and a fresh latest point. It does not require every minute of the drill to appear.

For example, a first snapshot ending at 12:10 and a final snapshot ending at 12:35 leave 12:10 through 12:24 inclusive outside both windows. A missing minute shared by both series earlier in a window can also escape the final-three check. A current OK alarm and a list of state transitions cannot reconstruct the missing samples. This is distinct from accepting stale latest data.

**Acceptance** — Identify the exact UTC monitoring interval, separating installation from the actual test. Retain overlapping observations or a complete interval export. Reconcile both metrics against every expected minute and report missing, duplicate or abnormal samples explicitly. Include a simulated missing middle minute in both series, an earlier nonzero unfinished-work sample and a fully healthy run longer than ten minutes. A successful final snapshot alone should support only a recent-health claim.

## 9.2 • Medium | Missing alarm fields can be treated as expected values

**Evidence** — cutoff/drill/drill.py lines 214–246 and cutoff/drill/selftest.py lines 96–104.

The resource comparison substitutes the expected function or queue name when its logical resource is absent. The missing-data policy comparison rejects a conflicting value only when the field is present. As a result, the metrics step alone can report all four alarms checked even if parts of the returned evidence were absent. Other resource checks in the procedure remain useful.

**Acceptance** — Require explicit evidence for each asserted resource mapping and missing-data policy, or identify the result as incomplete. Extend the existing wrong-value examples to absent fields. Keep the reported scope limited to fields actually compared.

## 9.3 • Low | Clarify the stop rule for delayed metrics

**Evidence** — cutoff/DRILL.md lines 9, 194 and 232. The general rule ends testing on any STOP or command error. Test 0 allows one repeat for NOT FRESH, and Test 2 expects an absent-setting response.

**Acceptance** — List the two expected read-only exceptions alongside the general rule. Distinguish a pending metric from an unsuccessful test and a missing setting from other failed reads. Preserve the instruction against repeating uncertain state changes.

## Boundaries for any later decision

The written drill keeps automatic action disarmed, uses a disposable test account and key, and separately examines detection, manual outcomes and reset. It explicitly excludes automatic action while armed and a live stale-write race. A future report should preserve both exclusions. The documented cleanup retains the incident table, queue and logs as evidence. No cleanup result has been observed.

**Release order** — Address 9.1–9.3 and supply the offline acceptance evidence. Reconcile prior conditions against the proposed revision or request a fresh scoped decision. Obtain owner clearance for a disarmed rehearsal before any run. Review the resulting evidence separately before considering wider operation.
