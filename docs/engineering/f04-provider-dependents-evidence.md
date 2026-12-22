# F-04: provider-side dependents evidence for the controlled DELETE

Status of this document: **design, written before the code** (branch `feature/f04-provider-dependents-evidence`, base `main` 0854798).
Closes issue CIC_Relay#322. The relation5 baseline is not changed; this mechanism gets its own acceptance baseline.

## 1. The gap, as measured on main

| Fact | Where | Status |
|---|---|---|
| A delete refuses the objects the ledger recorded as depending on the target (`HAS_DEPENDENTS`) | `pkg/approvalledger/ledger.go` `dependentOf`, taken at `ReserveDelete` | implemented |
| A delete refuses a non-empty `dependents` list in the **observed state** | `pkg/controlledwrite/delete.go` (`DependentsPath`) | implemented, but the list is supplied by the caller (`cmd/relay/controlled_write_delete.go` `req.Observed`) |
| An **absent** `dependents` member is accepted | same check, `has && v != nil` | the gap |
| An object moved to another parent outside the ledger leaves the new parent with no recorded dependent | `TestTheLedgerHoldsBackOnlyTheParentsItRecordedNotOnesAnObjectMovedToLater` | documented limit |
| No Oracle module operation produces a dependents read; the demo driver fills an empty list | `cmd/relay/demo_kinds_drive_test.go` | the gap |
| The host already makes its own, recorded, paging-checked list reads and judges them offline | `pkg/resolutionjudge` (`Judge.checkRead`: allowed GET, 200, query bound, body and headers document digested by the record, paging header verifiably absent), `hostsender.Observe`, `hostrecordlog` | implemented, reused |

Ledger-side dependent-freedom is a fact of the ledger. It is not a fact of the provider. This work adds the second fact as separate evidence and keeps the two apart.

## 2. Design (no new observation mechanism)

1. **A dependents read of the host.** A new pinned read operation of the delete target (`DependentsOperation`, `DependentsPath`-style pins: path, the query key that carries the parent id, the member of a listed element that holds the parent, the paging header). It is made by the host's own observer (`hostsender.Observe`, same engine and record log as the absence read), never by the caller or the module.
2. **A judge of that read** (`resolutionjudge.DependentsJudge`, evidence kind `CICDependentsReadV1`, same shape as `CICResolutionReadV1`): the record is an allowed GET answered 200, of the pinned operation and path, whose query is exactly the parent id; the body and the headers document are the bytes the record digests; the paging header is verifiably absent; every element is parsed and has the pinned parent member equal to the target (an element that does not is **ambiguous**, not ignored); element identifiers are unique. The judge returns the list of dependents, or a refusal. Empty is returned only from a whole, whole-bound, parsed, empty answer.
3. **A gate in `ExecuteDelete`** (`pkg/controlledwrite`): when the delete target pins a dependents read, the controller requires `DeleteInput.DependentsEvidence`, runs the judge, and
   * refuses a caller-supplied dependents member in the observed state (`DEPENDENTS_CALLER_SUPPLIED`);
   * requires the observed state to carry the digest of the evidence at a pinned path, so the Decision (which digests the observed state) **binds** the evidence without a change of the Decision schema;
   * refuses a missing, unparsable, paged, unobservable, failed, ambiguous or forged read (`DEPENDENTS_NOT_PROVEN`), a non-empty list (`DEPENDENTS_PRESENT`), a dependent the ledger records (`HAS_DEPENDENTS`, existing);
   * does all of it **before** the reservation and the send, so a refusal has zero provider writes and leaves the ledger as it was.
4. **Two facts, kept apart.** The refusal and the success carry `dependents_observation`: the ledger position at the read (`CICLEDGERPOSv1`, an order, not a time), the evidence digest, the number of provider dependents, the number the ledger records, and the difference (`provider_only`, `ledger_only`). `provider_only` is external drift (an object moved under the target outside the ledger, or one the CIC does not manage). The record states what is proven (dependent-free **at the observation**) and what is not (a provider change after it: closed only by the provider's own conditional DELETE, `If-Match`, and its refusal statuses).
5. **No automatic ledger change, no decision by CIC.** The read only reads. The ledger gains one read-only accessor (`DependentsOf(object)`) for the comparison; nothing is written. CIC refuses or lets the operator's Decision proceed; it never decides to delete.
6. **Persistence and restart.** The evidence is kept through the same `Keep` of the host record log as other host records (numbering continues after a restart). After a restart the delete is re-judged from the kept evidence bytes, not from memory.
7. **Offline verification.** The delete package (`cic-m5-delete-evidence`) gains the dependents evidence (bytes and digest); `VerifyDelete` / `o1verify` check, without a key: evidence kind and judge rules, the record's digest is in the interaction list of the verified artifact (origin), the digest equals the one bound in the observed state, the list is empty, and the evidence precedes the delete in the ledger order. A package without it, or with another digest, is refused.
8. **The demo driver** no longer fills an empty list: the observed state it sends carries no `dependents` member and the digest of the host's read.

Not in scope: the real OCI (no OCI operation, no certificate, no release); a change of the relation5 baseline; a provider-side lock (not available: the concurrent-change risk is stated, not removed).

## 3. Mandatory controls

| # | Control | Expected | Provider writes |
|---|---|---|---|
| 1 | object with a proven empty provider read and no ledger dependent | accepted, delete REQUESTED, record carries the observation | 1 |
| 2 | dependent recorded in the ledger | `HAS_DEPENDENTS`, evidence reported | 0 |
| 3 | instance moved to another subnet outside the ledger (provider read lists it under B) | delete of B refused `DEPENDENTS_PRESENT` with `provider_only`; delete of the unreferenced subnet accepted | 0 / 1 |
| 4 | dependent that the CIC does not manage (not in the ledger, any provider object) | refused `DEPENDENTS_PRESENT`, classed `unmanaged` | 0 |
| 5 | incomplete or forged evidence: absent, wrong kind, wrong query, wrong operation or path, status not 200, body or headers digest mismatch, paging header present or unobservable, element without parent member, duplicate id, unparsable | refused `DEPENDENTS_NOT_PROVEN` for each | 0 |
| 6 | restart between the read and the delete, and after the delete | evidence re-judged from the kept bytes; numbering continues; a lost evidence refuses | 0 / 1 |
| 7 | offline verification of the package: positive; missing evidence, edited body, other digest, record not in the interaction list, non-empty list, evidence after the delete | positive passes; every negative refused | n/a |

Every negative execution control counts the provider writes (the fake sender) and asserts zero.

## 4. Acceptance evidence to produce

* Per-control tests with a positive and a negative each; a fuzz of the evidence document for the judge (every one-byte mutation of a valid evidence is refused or equal).
* Mutation measurement (existing gremlins configuration and thresholds, efficacy and mutant coverage >= 90 per changed package) and per-package coverage gates, unchanged and green.
* Full regression: `go test ./...`, the Python suite, docgate, manifest, `SYMBOLS` and `MANIFEST` generated files.
* A new acceptance baseline (`f04`) with the measurements of the seven controls and the digests; the relation5 baseline is neither edited nor re-run in place.

## 5. Residual risks (stated, not removed)

* A provider change between the observation and the DELETE is not excluded; only the conditional request and the provider's own refusal limit it.
* Dependent-freedom is only as complete as the pinned list read: a provider relation the pinned read does not list is invisible. The pin of the read is an operator decision (stated in the evidence).
* The real provider is not measured; the synthetic provider shows the mechanism, not the provider.
