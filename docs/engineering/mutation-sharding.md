# Go mutation sharding (file-level, mutant-inventory based)

Status: implemented on the branch `feature/adaptive-mutation-sharding`; merge and release are on hold until the
evidence below is complete and independently reviewed. The reference design is `cic-primitive-forms` at `3656153`
(`tools/shard_count.py`, `tools/shard_plan.py`, `tools/quality_gate.py`, `nightly.yml`); that repository is read only here.

## 1. Why

The Go mutation chunks of `mutation-pr` were lists of packages. One package decides the length of the check:
`pkg/m5evidence` has 934 runnable mutants (1018 with the 84 not covered ones), and every mutant reruns the whole test
suite of the package. In run `50908935886` (PR #323, `510ae0f`) the slow job `157148700687` (chunk 1) took about 63 min while the other
chunks took 5-18 min. The log prints all result lines at the end (one timestamp), so CI showed no per-package time.
(An earlier explanation, that `cmd/relay` was the slow package, was wrong for that run: chunk 1 held `pkg/m5evidence`, not `cmd/relay`.)

## 2. Measured baseline (this machine, 12 cores, f2fcf03)

`docs/evidence/mutation-sharding/timing-local-f2fcf03.tsv`: `scripts/gremlins_gate.py` run on each of the 77 packages that
have tests, one at a time. Sum 2619 s; `pkg/m5evidence` 1463 s (56 %), `core/cabinet` 355 s, `pkg/o1verify` 202 s, everything
else below 75 s. The largest file of `pkg/m5evidence` (`delete_verify.go`, 162 runnable mutants) is the longest indivisible unit.

## 3. Alternatives (P1)

| | implementation cost | critical path | total runner time | measurement semantics | new trust |
|---|---|---|---|---|---|
| 1 package-level dynamic split | low | unchanged for `m5evidence` (one package) | same | none | none |
| 2 file-level split with `--exclude-files` (chosen) | medium | down to the longest file | + one build and baseline run per shard | none: same tool, same mutants, same tests, same thresholds; a dry run proves the selection | the tool's exclusion regex (measured) |
| 3 mutant-level split by extending Gremlins | high | down to a few minutes | + | the tool changes | fork of the measuring tool |
| 4 adapt the Forms go-mutesting executor | high | as 3 | + | the tool and the mutant set change | another tool |
| 5 hybrid of 2 and 3 | high | as 3 | + | the tool changes | as 3 |

Alternatives 3-5 change the measuring tool or the measurement semantics and are on HOLD (separate decision). The documented
lower bound of alternative 2 is the runtime of the longest indivisible file (section 6).

## 4. What was built (`scripts/go_shards.py`)

* `plan`: `gremlins unleash --dry-run` lists every mutant (id `package|file|TYPE|line:col`, contract `go-mutant-id/1`). A cost table
  (`scripts/mutation-costs.json`) and a budget (`scripts/shard_budget.json`) decide the cut: a package that fits the budget stays whole,
  a longer one is cut by file; items are dealt longest first onto the least loaded shard (setup of a package paid once per shard); the
  number of shards is the smallest one whose predicted longest shard fits (cap `max_shards`). The plan record (`mutation-plan/2`) holds the sorted
  ids, the shards and the digests of budget and cost table; its digest covers everything but itself. Same input, same plan.
* `run`: before a unit runs, a dry run with the other files excluded has to select exactly the planned mutants (else `SELECTION_MISMATCH`). The shard
  judges nothing and writes `mutation-shard-report/2` (verdict per mutant, bound to the plan digest, measured seconds per unit). Progress lines
  (time, shard, package, every mutant) are printed as they come.
* `verify`: starts from the plan. Every planned mutant exactly once, in the shard that owns it; no missing/duplicate/unknown/foreign mutant, no
  missing or duplicate shard, no shard error, plan digest equal to the one the plan job published, budget and cost references equal to the committed
  files. Only then the counts are summed per package and judged by the unchanged `scripts/gremlins_gate.py` rules (efficacy and mutant coverage, ratchet
  baseline, timeout-domination rule). Per-shard percentages are never a gate.
* `equiv`: for every package, the file partition selects exactly the whole listing.
* `costs`: a cost table from a verified run. Costs only decide how the work is cut; they cannot add or remove a mutant.

Workflows: `mutation-pr.yml` (required check `mutation-pr` and its needs unchanged), `mutation.yml` (weekly), `nightly.yml`.
`nightly.yml` runs the FULL only if the head of `main` is not the commit the last SUCCESSFUL nightly FULL measured (`scripts/nightly_last_full.py`).
Difference from Forms on purpose: Forms counts a failed FULL as measured (not repeated); here only a success counts, so a failed, cancelled, skipped
or never-started night never makes the next night skip the commit. The FULL also runs when the gate files change on `main` and on demand.

## 5. Evidence (all under `docs/evidence/mutation-sharding/`)

* `timing-local-f2fcf03.tsv`: per-package times (section 2); `scripts/mutation-costs.json` is derived from it by `scripts/costs_from_timing.py`
  (scale 2.4 = CI runner / this machine, from the one chunk whose CI time is known: 3780 s there, 1559 s here). It is an estimate that only decides the
  cut; the first verified CI run replaces it (`go_shards.py costs`).
* `full-plan-f2fcf03.json`: the plan of the whole inventory (78 packages, 8527 mutants, 16 shards, predicted longest shard 1340 s because the
  package `pkg/m5evidence/pkgwriter` has no measured cost yet and is planned at the budget default; every other shard <= 634 s).
* `file-partition-proof-all-packages.json`: for all 78 packages, 272 files and 8527 mutants, the dry run of every file (other files excluded)
  selects exactly that file's mutants, with the same covered / not covered status; the files together are the whole listing, no mutant twice. Besides
  that, the real run of one shard of `pkg/resolutionjudge` gave the same verdict for each of its 43 mutants as the unsharded run (0 differences).
* `py-mutation-go_shards.json`, `py-mutation-nightly_last_full.json`: mutation test of the new Python code with `scripts/py_mutation.py` (comparisons,
  boolean operators, `not`, constants, arithmetic, `raise`). `go_shards.py`: 316 mutants, 293 killed, 23 survived; every survivor is listed with its
  reason in `scripts/py_mutation_accept.json` (progress text, rounding of reported times, defaults of thread counts, sort keys that cannot tie,
  a defensive check that an earlier check makes unreachable). `nightly_last_full.py`: 23/23 killed. The first round killed 162/292, the gaps found
  (for instance a plan that holds one package in two shards was accepted, a failing tool exit with the text "No results" was read as an empty package)
  were fixed in code or test, not accepted.
* Negative controls (`tests/test_tools/test_go_shards.py`, `test_nightly_last_full.py`, `test_quality_gate_workflows.py`): missing, duplicate, unknown and
  foreign mutants; missing/duplicate/failed/interrupted shards; plan digest mismatch (also against the digest the plan job published); stale cost or
  budget reference; forged aggregate numbers (recounted from the mutants); empty, unsealed, resealed and edited plans; failed enumeration; corrupt report;
  unknown status; dominating timeouts; a loosened ratchet; a night that failed, was cancelled or skipped does not hide a commit from the next one.
* A/B comparison: section 7 and `ab/ab-stats.json`.

## 6. Lower bound of this partitioning model

A file is never split, so no number of shards makes a shard shorter than the longest file. In the current inventory that is
`pkg/m5evidence/delete_verify.go` (162 runnable mutants). The cut below that needs a mutant-level executor (HOLD).

The longest file that the model does not split is `pkg/m5evidence/delete_verify.go` (162 runnable mutants). Measured on CI: 697 s in the first run
(the unit time in the shard report), 685 s in the last. Any shard count gives a Go critical path of at least this plus the job overhead (about 20 s
of checkout and tool installation); the measured critical path of the last run was 723 s. Going lower needs a mutant-level executor, which is on HOLD.

## 7. A/B comparison (same Go code, same gremlins v0.6.0, same tests, same time limit)

Old = package chunks (PR #325, measurement branch, never merged). New = this change. Times from the GitHub job records.

| run | wall time | longest Go job | Go runner time | all runner time | planned = measured |
|---|---|---|---|---|---|
| old, package chunks (run 50936119201, attempt 1) | 3150 s | 2942 s (chunk 1, `pkg/m5evidence`) | 6121 s | 6913 s | not available |
| old, package chunks (same run, attempt 2) | 2854 s | 2767 s (chunk 1) | 6062 s | 6846 s | not available |
| new, estimated cost table, 16 shards (run 50936095561, attempt 1) | 1088 s | 727 s | 6996 s | 7966 s | 8527 / 8527 |
| new, estimated cost table, 16 shards (same run, attempt 2) | 1035 s | 831 s | 7183 s | 8044 s | 8527 / 8527 |
| new, cost table measured on CI, 14 shards (run 50945581554) | 923 s | 723 s | 7363 s | 8341 s | 8527 / 8527 |

* The longest Go job fell by 70-75% and the wall time by 62-71% (mean of the two old runs 3002 s wall and 2855 s longest job, mean of the three new runs 1015 s and 760 s: -66% and -73%); the total runner time grew by 15-21% (each shard pays the build and the
  baseline once per package it holds).
* The old method carries 63-74 min of one chunk in the earlier PR #323 run as well; this run is consistent with it.
* Predicted against measured time per shard of the last run: -45% .. +41% (mean shard 500 s, longest 696 s, `max / mean` = 1.39). The same unit
  differs from run to run (shard 2 of the first run: 289 s in attempt 1, 403 s in attempt 2), so the cost table of ONE run carries that noise. The
  improvement to make, without changing any semantics, is to build the table from the mean of several verified runs.
* The 10-15 min target of the owner is an optimisation target: it is not reached for the wall time (15-18 min including planning, the join and the
  Rust shards), and the Go part is bounded below by section 6.
