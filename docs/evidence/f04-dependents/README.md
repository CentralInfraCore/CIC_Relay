# F-04 evidence: dependency-freedom of a delete rests on the host's own read

Scope: CIC_Relay PR #327 (issue #322, finding F-04). Code state measured here: `78ed788` (later commits of the PR change documentation only).
Synthetic scope: the provider is the substituted transport / simulator; no real OCI was touched. Real-provider acceptance (issue criterion 7) stays blocked.

## 1. The seven controls

Every negative control asserts that **no provider write happened** (`deletesSeen(e) == 0` in the route-level tests, `sends == 0` and an unchanged ledger head in the controller-level tests).

| # | control | mechanism | tests (all PASS at `78ed788`, see `control-tests.txt`) |
|---|---|---|---|
| 1 | proven dependency-free object | host reads the dependents itself, judge shows a whole empty read, digest bound in the observed state, delete accepted; the record says when it was proven | `TestAProvenDependentFreeObjectIsDeletedAndTheRecordSaysWhenItWasProven`, `TestTheHostReadsTheDependentsAndAProvenEmptyReadAllowsTheDelete` |
| 2 | ledger-registered dependent | refused (`HAS_DEPENDENTS`) even when the provider read shows none | `TestADependentTheLedgerRecordsRefusesEvenWhenTheProviderShowsNone` |
| 3 | object attached to a new parent by external drift | provider read shows a dependent the ledger does not know: refused (`DEPENDENTS_PRESENT`), observation reports it as `provider_only`; the same parent with a proven empty read is deleted | `TestAnObjectMovedUnderTheParentOutsideTheLedgerRefusesTheDelete`, `TestASubnetUnderTheVCNOutsideTheLedgerRefusesTheDeleteBeforeAnyWrite` |
| 4 | dependent not managed by CIC | same path as 3 (nothing about the dependent is required of the ledger) | `TestADependentTheCICDoesNotManageRefusesTheDelete` |
| 5 | incomplete or forged evidence | paged, failed, foreign-parent, ambiguous, non-UTF-8, edited, rebound, host-unknown record, missing evidence, other digest, caller-supplied list: refused (`DEPENDENTS_NOT_PROVEN`, `DEPENDENTS_CALLER_SUPPLIED`) | `TestIncompleteOrForgedDependentsEvidenceNeverAllowsTheDelete`, `TestAReadThatIsNotWholeOrNotTheHostsOwnNeverAllowsTheDelete`, `TestAPagedOrUnobservableDependentsReadIsNotWhole`, `TestAnAmbiguousDependentsListingDecidesNothing`, `TestNoSingleByteChangeOfADependentsEvidenceChangesTheAnswerToEmpty`, `FuzzDependentsEvidence`, `FuzzDependentsBody` (fuzzed 20-30 s each locally; a finding, non-UTF-8 identifiers, was fixed and kept as a regression seed) |
| 6 | check after restart | relay rebuilt from disk: the kept read still decides, the read that showed a dependent still refuses, edited evidence is still not the host's | `TestTheDependentsEvidenceIsJudgedAgainAfterARestart` (controller), `TestTheDependentsEvidenceStillDecidesAfterARestart` (route, real engine and record log) |
| 7 | offline evidence verification | the delete package retains `dependents.bin` and `dependents_authz.json`; the verifier re-judges the read, checks the digest bound in the observed state, the authority (external-read, sign+send, pinned operation), the host order (read before the delete request), the absence of a caller list; `o1verify` ties the read to the artifact's interaction records | `TestTheDeletePackageRetainsTheDependentsReadAndVerifiesOffline`, `TestADeletePackageWithoutOrWithEditedDependentsEvidenceIsRefused`, `TestADeletePackageWhoseDependentsAuthorityOrEvidenceWasReplacedIsRefusedEvenRechained`, `TestADeleteRestingOnTheHostsDependentsReadIsTiedToTheRun` |

The ledger is read, never written, by the dependents read (`TestTheDependentsTheLedgerRecordsCanBeReadWithoutChangingIt`). A refusal carries the evidence it follows from.

## 2. Mutation and coverage (CI, run 51072011114, `mutation-pr` completeness job; thresholds unchanged: efficacy and coverage >= 90 per package)

See `mutation-ci-78ed788.txt`. Changed packages: cmd/relay 100.00 / 95.23, pkg/approvalledger 90.38 / 97.44, pkg/controlledwrite 96.66 / 97.49, pkg/m5evidence 92.17 / 92.04, pkg/m5evidence/pkgwriter 100.00 / 98.54, pkg/o1verify 94.74 / 94.60, pkg/resolutionjudge 97.94 / 99.13 (efficacy / mutant coverage). The first CI run failed on `pkg/m5evidence` mutant coverage (89.19): the new verifier step was reached only by route-level tests. Package-level tests were added; the gate was not changed. `cmd/relay` statement coverage was 89.8 against the 90 gate and was fixed by tests, not by the threshold.

## 3. What the proof does and does not cover (bound against concurrent provider changes)

**Proven:** at the moment of the observation, the host's own whole (not paged), parent-scoped list read, made through the engine and kept in its record log, showed no dependents the judge could identify as the parent's. The read is a record of the host (digest, position in the host's order), the Decision digests the observed state that binds it, so the approver approved that state; the offline verifier re-derives all of it.

**Not proven, and not claimed:**
- That no dependent exists at the moment of the provider's DELETE. Between the read and the DELETE there is a window (the read precedes the request in the host's order, then approval and transport time, bounded by the Decision's validity). A dependent created by someone else inside the window is not excluded. This is a different risk from drift that already happened, which the mechanism does catch.
- Completeness across kinds of dependents: the operator pins one read. Other resource types that reference the parent are covered only if the operator pins a read for them.
- That the provider filters the list by the parent correctly and consistently (eventual consistency, filter semantics). The judge checks the query shape, the element's own parent field and the absence of a next-page signal; the provider's answer remains the provider's claim.
- The etag the delete carries guards the parent's revision, not the creation of children. A provider-side refusal of a delete that would orphan children (`refused_statuses`) is a backstop the provider owns, not part of this proof.

CIC takes no decision on the provider's behalf: it refuses to sign a delete it cannot show to be dependency-free at observation time, and reports why.

## 4. Acceptance on the new baseline

See section 5.

## 5. The 13 earlier acceptance scenarios on the new baseline

All 13 scenarios of the relation5 baseline were repeated on a relay binary built from `78ed788` (sha256 `e5db755b619cfdf69ff6eb3fa7769931e548f48ee38740d516b45a9088baa1d0`), with the Oracle module, WASM, registry, builder image, Vault image and evaluator pinned exactly as in relation5: **13 of 13 exit 0**, the same number of output lines per scenario, the same verdicts (VCN and Subnet CONFORMANT, drift reported as DRIFT, recovery back to CONFORMANT, Instance INCOMPLETE). The run directory holds 9849 files (same as relation5); run-record and log digests are in the local baseline record `BASELINE-f04.md`. Output differences against relation5 are chain identifiers, paths and the order of hash-sorted package lists only.

Limit, stated plainly: the demo's delete targets pin **no** dependents read, because the Oracle module declares no operation that could carry one (a module and WASM release change, on hold). These 13 runs are therefore a regression measurement of the new binary, not a measurement of the F-04 mechanism; the mechanism is evidenced by section 1, on the real engine and record log with a substituted transport. The relation5 baseline was not touched.
