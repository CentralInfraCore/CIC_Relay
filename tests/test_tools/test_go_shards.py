"""Go mutation shards (scripts/go_shards.py): the plan, one shard, and the proof that planned = measured.

A stand-in `gremlins` (a script on PATH) serves a fixed inventory, honours -d, -E and -o like the real tool does
(measured on gremlins v0.6.0: -E is a regular expression searched in the path of the file relative to the package),
so the whole chain - plan, run, verify - is exercised without the real tool. Every refusal of the verifier is a
negative control: it has to fail closed with its own code.
"""

import copy
import json
import os
import stat
import sys

import pytest

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../scripts"))
)

import go_shards as g  # noqa: E402

FAKE = """#!/usr/bin/env python3
import json, os, re, sys
a = sys.argv[2:]
dry = "-d" in a
out = a[a.index("-o") + 1]
ex = [a[i + 1] for i, x in enumerate(a) if x == "-E"]
pkg = a[-1]
if os.environ.get("FAKE_LOG"):
    with open(os.environ["FAKE_LOG"], "a") as fh:
        fh.write(json.dumps({"dry": dry, "ex": ex, "pkg": pkg, "workers": a[a.index("--workers") + 1]}) + "\\n")
tmo = int(os.environ.get("FAKE_TIMEOUTS", "0")) if (not dry and (a[a.index("--workers") + 1] != "1" or os.environ.get("FAKE_TIMEOUTS_ALL"))) else 0
if os.environ.get("FAKE_BLANK"):
    print("")
    print("   ")
    print("a line")
if os.environ.get("FAKE_NORESULT"):
    print("No results to report.")
    sys.exit(1)
if os.environ.get("FAKE_FAIL"):
    print("boom")
    sys.exit(1)
inv = json.load(open(os.environ["FAKE_INV"]))
files = []
for name, muts in sorted(inv.get(pkg, {}).items()):
    if any(re.search(p, name) for p in ex):
        continue
    ms = []
    for t, line, col, status in muts:
        st = ("NOT COVERED" if status == "NOT COVERED" else "RUNNABLE") if dry else status
        if tmo > 0 and st not in ("NOT COVERED",):
            st, tmo = "TIMED OUT", tmo - 1
        ms.append({"type": t, "status": st, "line": line, "column": col})
    files.append({"file_name": name, "mutations": ms})
if not files:
    print("No results to report.")
    sys.exit(0)
json.dump({"go_module": "m", "files": files}, open(out, "w"))
sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
"""

INV = {
    "./pkg/big": {
        "a.go": [["CONDITIONALS_NEGATION", i, 3, "KILLED"] for i in range(1, 31)],
        "b.go": [["CONDITIONALS_NEGATION", i, 3, "KILLED"] for i in range(1, 21)]
        + [["ARITHMETIC_BASE", 99, 1, "LIVED"]],
        "sub/c.go": [["CONDITIONALS_BOUNDARY", i, 5, "KILLED"] for i in range(1, 11)]
        + [["INCREMENT_DECREMENT", 50, 2, "NOT COVERED"]],
    },
    "./pkg/small": {
        "s.go": [
            ["CONDITIONALS_NEGATION", 1, 1, "KILLED"],
            ["CONDITIONALS_NEGATION", 2, 1, "KILLED"],
        ]
    },
}
BUDGET = {
    "schema": "shard-budget/1",
    "target_seconds": 40,
    "max_shards": 8,
    "default_seconds_per_mutant": 1,
    "default_setup_seconds": 2,
}
COSTS = {
    "schema": "mutation-costs/1",
    "packages": {"./pkg/big": {"seconds_per_mutant": 1, "setup_seconds": 2}},
}


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """Put the stand-in gremlins first on PATH and give it the fixed inventory."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / "gremlins"
    exe.write_text(FAKE)
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    inv = tmp_path / "inv.json"
    inv.write_text(json.dumps(INV))
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_INV", str(inv))
    monkeypatch.delenv("FAKE_FAIL", raising=False)
    return tmp_path


def make_plan(costs=COSTS, budget=BUDGET):
    """Inventory the stand-in's packages and seal a plan."""
    inv = g.inventory(["./pkg/big", "./pkg/small"])
    return g.build_plan(inv, costs, budget, {"planner": "test"})


def run_all(plan, workers=1):
    """Measure every shard of the plan; the list of (file name, report)."""
    return [
        (f"s{i}.json", g.run_shard(plan, i, workers))
        for i in range(len(plan["shards"]))
    ]


# ---- positive controls


def test_inventory_ids_are_the_contract(fake):
    inv = g.inventory(["./pkg/small"])
    assert [m["id"] for m in inv["./pkg/small"]] == [
        "./pkg/small|s.go|CONDITIONALS_NEGATION|1:1",
        "./pkg/small|s.go|CONDITIONALS_NEGATION|2:1",
    ]


def test_the_plan_is_deterministic_and_covers_every_mutant_once(fake):
    a, b = make_plan(), make_plan()
    assert a == b and a["digest"] == b["digest"]
    owners = g.owner_map(a)
    assert sorted(owners) == a["ids"] and a["count"] == 64
    assert len(a["shards"]) > 1


def test_a_big_package_is_split_by_file_and_a_small_one_is_not(fake):
    plan = make_plan()
    units = [u for s in plan["shards"] for u in s["units"]]
    assert all(u["files"] is not None for u in units if u["pkg"] == "./pkg/big")
    assert [u["files"] for u in units if u["pkg"] == "./pkg/small"] == [None]


def test_the_cost_only_changes_the_cutting_never_the_mutants(fake):
    cheap = make_plan(
        costs={
            "schema": g.COSTS_SCHEMA,
            "packages": {"./pkg/big": {"seconds_per_mutant": 0.01}},
        }
    )
    dear = make_plan(
        costs={
            "schema": g.COSTS_SCHEMA,
            "packages": {"./pkg/big": {"seconds_per_mutant": 9}},
        }
    )
    assert cheap["ids"] == dear["ids"] and cheap["digest"] != dear["digest"]
    assert len(cheap["shards"]) < len(dear["shards"])


def test_sharded_measurement_equals_the_unsharded_one(fake):
    plan = make_plan()
    counts = g.verify(plan, run_all(plan))
    whole = g.measure("./pkg/big", [], False, 1)
    assert counts["./pkg/big"][0] == sum(1 for m in whole if m["status"] == "KILLED")
    assert counts["./pkg/big"][1] == 1 and counts["./pkg/big"][2] == 1
    assert sum(sum(v) for v in counts.values()) == plan["count"]


def test_every_shard_selects_exactly_its_planned_mutants(fake):
    plan = make_plan()
    for rep in (r for _, r in run_all(plan)):
        assert rep["error"] is None
        owners = g.owner_map(plan)
        assert all(owners[m["id"]] == rep["shard"] for m in rep["mutants"])


def test_the_plan_file_round_trips(fake, tmp_path):
    plan = make_plan()
    g.write_json(str(tmp_path / "p.json"), plan)
    assert g.load_plan(str(tmp_path / "p.json")) == plan


def test_the_judgement_is_the_unchanged_package_ratchet(fake, tmp_path):
    base = tmp_path / "b.json"
    base.write_text(json.dumps({"packages": {}}))
    lines = []
    assert g.judge({"./p": [9, 1, 0, 0, 0]}, str(base), lines.append) is True  # 90 %
    assert (
        g.judge({"./p": [8, 2, 0, 0, 0]}, str(base), lines.append) is False
    )  # 80 % needs a baseline entry
    base.write_text(
        json.dumps({"packages": {"./p": {"killed": 8, "lived": 2, "not_covered": 0}}})
    )
    assert g.judge({"./p": [8, 2, 0, 0, 0]}, str(base), lines.append) is True
    assert (
        g.judge({"./p": [6, 4, 0, 0, 0]}, str(base), lines.append) is False
    )  # ratchet: worse than the baseline minus one mutant


def test_dominating_timeouts_fail_the_package(fake, tmp_path):
    base = tmp_path / "b.json"
    base.write_text(json.dumps({"packages": {}}))
    assert g.judge({"./p": [20, 0, 0, 10, 0]}, str(base), lambda _: None) is False


# ---- negative controls: each one has to be refused with its own code


def refused(plan, reports, code):
    """Assert that verify refuses with the code."""
    with pytest.raises(g.ShardError) as e:
        g.verify(plan, reports)
    assert e.value.code == code


def test_missing_shard_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    refused(plan, reps[1:], "SHARD_MISSING")


def test_duplicate_shard_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    refused(plan, reps + [("again.json", copy.deepcopy(reps[0][1]))], "SHARD_DUPLICATE")


def test_missing_mutant_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["mutants"].pop()
    refused(plan, reps, "MUTANT_MISSING")


def test_duplicate_mutant_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["mutants"].append(dict(reps[0][1]["mutants"][0]))
    refused(plan, reps, "MUTANT_DUPLICATE")


def test_unknown_mutant_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["mutants"].append(
        {"id": "./pkg/big|zzz.go|CONDITIONALS_NEGATION|1:1", "status": "KILLED"}
    )
    refused(plan, reps, "MUTANT_UNKNOWN")


def test_a_mutant_of_another_shard_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["mutants"].append(reps[1][1]["mutants"].pop())
    refused(plan, reps, "MUTANT_FOREIGN")


def test_unknown_status_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["mutants"][0]["status"] = "SKIPPED"
    refused(plan, reps, "STATUS_UNKNOWN")


def test_report_of_another_plan_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["plan_digest"] = "sha256:" + "0" * 64
    refused(plan, reps, "PLAN_DIGEST_MISMATCH")


def test_forged_aggregate_numbers_are_not_believed(fake):
    plan = make_plan()
    reps = run_all(plan)
    for _, r in reps:
        r["killed"], r["lived"] = 999, 0  # a claimed total next to the raw verdicts
    honest = g.verify(plan, run_all(plan))
    assert (
        g.verify(plan, reps) == honest
    )  # the verdicts are recounted from the mutants, the claim is ignored


def test_interrupted_shard_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["error"] = "INTERRUPTED"
    refused(plan, reps, "SHARD_FAILED")


def test_corrupt_report_is_refused(fake, tmp_path):
    d = tmp_path / "reports"
    d.mkdir()
    (d / "s0.json").write_text("{not json")
    with pytest.raises(g.ShardError) as e:
        g.load_reports(str(d))
    assert e.value.code == "UNREADABLE"


def test_report_without_the_mutant_list_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["mutants"] = None
    refused(plan, reps, "REPORT_INVALID")


def test_shard_index_out_of_range_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["shard"] = 99
    refused(plan, reps, "REPORT_INVALID")


def test_no_reports_at_all_is_refused(fake):
    plan = make_plan()
    refused(plan, [], "SHARD_MISSING")


def test_missing_report_directory_gives_no_reports(fake, tmp_path):
    assert g.load_reports(str(tmp_path / "nowhere")) == []


def edited_plan(plan, tmp_path, edit):
    """Write a plan whose content was edited without resealing it, and load it."""
    forged = copy.deepcopy(plan)
    edit(forged)
    g.write_json(str(tmp_path / "forged.json"), forged)
    with pytest.raises(g.ShardError) as e:
        g.load_plan(str(tmp_path / "forged.json"))
    return e.value.code


def test_a_plan_edited_after_sealing_is_refused(fake, tmp_path):
    plan = make_plan()
    assert edited_plan(plan, tmp_path, lambda p: p["ids"].pop()) == "PLAN_INVALID"


def test_a_resealed_plan_that_drops_a_mutant_from_its_shards_is_refused(fake, tmp_path):
    plan = make_plan()

    def edit(p):
        p["shards"][0]["units"].pop(0)
        p["digest"] = g.canonical_digest({k: v for k, v in p.items() if k != "digest"})

    assert edited_plan(plan, tmp_path, edit) == "PLAN_INVALID"


def test_a_resealed_plan_that_adds_a_mutant_to_nothing_is_refused(fake, tmp_path):
    plan = make_plan()

    def edit(p):
        p["ids"] = sorted(p["ids"] + ["./pkg/big|x.go|ARITHMETIC_BASE|1:1"])
        p["count"] = len(p["ids"])
        p["digest"] = g.canonical_digest({k: v for k, v in p.items() if k != "digest"})

    assert edited_plan(plan, tmp_path, edit) == "PLAN_INVALID"


def test_an_empty_plan_has_to_say_so(fake, tmp_path):
    plan = g.build_plan({}, COSTS, BUDGET, {})
    assert plan["state"] == "PLAN_VALID_EMPTY" and plan["shards"] == []
    forged = dict(plan, state="PLAN_VALID_NONEMPTY")
    forged["digest"] = g.canonical_digest(
        {k: v for k, v in forged.items() if k != "digest"}
    )
    g.write_json(str(tmp_path / "e.json"), forged)
    with pytest.raises(g.ShardError):
        g.load_plan(str(tmp_path / "e.json"))


def test_a_failed_enumeration_is_not_an_empty_inventory(fake, monkeypatch):
    monkeypatch.setenv("FAKE_FAIL", "1")
    with pytest.raises(g.ShardError) as e:
        g.inventory(["./pkg/small"])
    assert e.value.code == "TOOL_FAILED"


def test_a_package_without_mutants_is_an_empty_listing(fake):
    assert g.inventory(["./pkg/none"]) == {"./pkg/none": []}


def test_a_failed_measurement_makes_a_report_with_an_error(fake, monkeypatch):
    plan = make_plan()
    monkeypatch.setenv("FAKE_FAIL", "1")
    rep = g.run_shard(plan, 0, 1)
    assert rep["error"] and rep["mutants"] == []


def test_a_selection_that_differs_from_the_plan_stops_the_shard(fake, tmp_path):
    plan = make_plan()
    inv = json.loads(json.dumps(INV))
    inv["./pkg/big"]["a.go"].append(
        ["ARITHMETIC_BASE", 77, 7, "KILLED"]
    )  # the source changed after planning
    (tmp_path / "inv.json").write_text(json.dumps(inv))
    shard = next(
        s for s in plan["shards"] if any(u["files"] == ["a.go"] for u in s["units"])
    )
    rep = g.run_shard(plan, shard["index"], 1)
    assert rep["error"].startswith("SELECTION_MISMATCH")


def test_a_budget_with_a_wrong_value_is_refused(fake, tmp_path):
    bad = dict(BUDGET, target_seconds=0)
    g.write_json(str(tmp_path / "b.json"), bad)
    with pytest.raises(g.ShardError) as e:
        g.load_budget(str(tmp_path / "b.json"))
    assert e.value.code == "BUDGET_INVALID"


def test_a_cost_table_of_another_schema_is_refused(fake, tmp_path):
    g.write_json(str(tmp_path / "c.json"), {"schema": "other", "packages": {}})
    with pytest.raises(g.ShardError) as e:
        g.load_costs(str(tmp_path / "c.json"))
    assert e.value.code == "COSTS_INVALID"


def test_two_mutants_with_one_id_are_an_invalid_inventory(fake, tmp_path):
    inv = json.loads(json.dumps(INV))
    inv["./pkg/small"]["s.go"].append(["CONDITIONALS_NEGATION", 1, 1, "KILLED"])
    (tmp_path / "inv.json").write_text(json.dumps(inv))
    with pytest.raises(g.ShardError) as e:
        g.inventory(["./pkg/small"])
    assert e.value.code == "ID_DUPLICATE"


def test_the_longest_file_is_the_floor_of_the_shard_time(fake):
    tiny = dict(BUDGET, target_seconds=1)
    plan = make_plan(budget=tiny)
    longest = max(s["predicted_seconds"] for s in plan["shards"])
    assert longest >= 30 + 2  # a.go alone: 30 mutants at 1 s plus the setup
    assert all(s["units"] for s in plan["shards"])  # no shard without work


# ---- the proof over the whole inventory, the cost table, the stale references


def test_the_file_partition_proof_holds_for_every_package(fake, tmp_path):
    out = tmp_path / "proof.json"
    rc = g.main(
        [
            "equiv",
            "--pkgs",
            "./pkg/big",
            "./pkg/small",
            "--jobs",
            "2",
            "--out",
            str(out),
        ]
    )
    doc = json.loads(out.read_text())
    assert rc == 0 and doc["ok"] and doc["mutants"] == 30 + 21 + 11 + 2
    assert {r["pkg"] for r in doc["packages"]} == {"./pkg/big", "./pkg/small"}


def test_the_file_partition_proof_fails_when_a_pattern_selects_too_much(
    fake, monkeypatch
):
    real = g.exclusion_patterns
    monkeypatch.setattr(
        g, "exclusion_patterns", lambda pkg, keep, files: real(pkg, keep, files)[:-1]
    )
    inv = g.inventory(["./pkg/big"])
    proof = g.file_partition_proof("./pkg/big", inv["./pkg/big"])
    assert proof["ok"] is False and proof["problems"]


def test_the_inventory_does_not_depend_on_the_order_or_the_parallelism(fake):
    assert g.inventory(["./pkg/small", "./pkg/big"], 1) == g.inventory(
        ["./pkg/big", "./pkg/small"], 4
    )


def test_the_cost_table_is_made_only_from_a_verified_run(fake, tmp_path):
    plan = make_plan()
    reps = run_all(plan)
    reports = tmp_path / "reports"
    reports.mkdir()
    for name, rep in reps:
        g.write_json(str(reports / name), rep)
    g.write_json(str(tmp_path / "plan.json"), plan)
    g.write_json(str(tmp_path / "budget.json"), BUDGET)
    assert (
        g.main(
            [
                "costs",
                "--plan",
                str(tmp_path / "plan.json"),
                "--reports",
                str(reports),
                "--budget",
                str(tmp_path / "budget.json"),
                "--out",
                str(tmp_path / "c.json"),
            ]
        )
        == 0
    )
    table = json.loads((tmp_path / "c.json").read_text())
    assert table["schema"] == g.COSTS_SCHEMA and "./pkg/big" in table["packages"]
    broken = json.loads((reports / "s0.json").read_text())
    broken["mutants"].pop()
    g.write_json(str(reports / "s0.json"), broken)
    assert (
        g.main(
            [
                "costs",
                "--plan",
                str(tmp_path / "plan.json"),
                "--reports",
                str(reports),
                "--budget",
                str(tmp_path / "budget.json"),
                "--out",
                str(tmp_path / "c2.json"),
            ]
        )
        == 2
    )
    assert not (tmp_path / "c2.json").exists()


def test_a_cost_table_changes_no_mutant_of_the_scope(fake):
    base = make_plan(costs={"schema": g.COSTS_SCHEMA, "packages": {}})
    other = make_plan(
        costs={
            "schema": g.COSTS_SCHEMA,
            "packages": {
                "./pkg/big": {"seconds_per_mutant": 7.5},
                "./pkg/zzz": {"seconds_per_mutant": 1},
            },
        }
    )
    assert base["ids"] == other["ids"] and base["count"] == other["count"]


def verify_cli(tmp_path, plan, reps, **extra):
    """Run `verify` through the command line on files; the exit status."""
    reports = tmp_path / "rep"
    reports.mkdir(exist_ok=True)
    for name, rep in reps:
        g.write_json(str(reports / name), rep)
    g.write_json(str(tmp_path / "plan.json"), plan)
    base = tmp_path / "base.json"
    base.write_text(
        json.dumps(
            {"packages": {"./pkg/big": {"killed": 0, "lived": 1, "not_covered": 0}}}
        )
    )
    args = [
        "verify",
        "--plan",
        str(tmp_path / "plan.json"),
        "--reports",
        str(reports),
        "--baseline",
        str(base),
    ]
    for k, v in extra.items():
        args += [f"--{k}", v]
    return g.main(args)


def test_verify_through_the_command_line_passes_on_an_honest_run(fake, tmp_path):
    plan = make_plan()
    assert verify_cli(tmp_path, plan, run_all(plan)) == 0


def test_a_stale_cost_reference_is_refused(fake, tmp_path):
    plan = make_plan()
    g.write_json(
        str(tmp_path / "costs.json"),
        {
            "schema": g.COSTS_SCHEMA,
            "packages": {"./pkg/big": {"seconds_per_mutant": 99}},
        },
    )
    assert (
        verify_cli(tmp_path, plan, run_all(plan), costs=str(tmp_path / "costs.json"))
        == 2
    )


def test_a_stale_budget_reference_is_refused(fake, tmp_path):
    plan = make_plan()
    g.write_json(str(tmp_path / "budget.json"), dict(BUDGET, target_seconds=999))
    assert (
        verify_cli(tmp_path, plan, run_all(plan), budget=str(tmp_path / "budget.json"))
        == 2
    )


def test_the_committed_references_are_accepted(fake, tmp_path):
    plan = make_plan()
    g.write_json(str(tmp_path / "costs.json"), COSTS)
    g.write_json(str(tmp_path / "budget.json"), BUDGET)
    assert (
        verify_cli(
            tmp_path,
            plan,
            run_all(plan),
            costs=str(tmp_path / "costs.json"),
            budget=str(tmp_path / "budget.json"),
        )
        == 0
    )


def test_a_ratchet_that_was_loosened_in_the_reports_cannot_pass(fake, tmp_path):
    plan = make_plan()
    reps = run_all(plan)
    for _, r in reps:
        for m in r["mutants"]:
            if m["status"] == "KILLED" and "pkg/small" in m["id"]:
                m["status"] = "LIVED"  # the tests of the package now miss every mutant
    assert verify_cli(tmp_path, plan, reps) == 1


def test_the_progress_lines_name_the_shard_and_the_package(fake, capsys):
    plan = make_plan()
    g.run_shard(plan, 0, 1)
    out = capsys.readouterr().out
    assert "[shard 0]" in out and "selection proven" in out and "unit done" in out


# ---- built against the survivors of the mutation test of this module (scripts/py_mutation.py)


def code_of(fn, *args, **kw):
    """The refusal code of a call that has to be refused."""
    with pytest.raises(g.ShardError) as e:
        fn(*args, **kw)
    return e.value.code


def reseal(p):
    """Seal a plan that was edited, so that only the edit (not the digest) can be the reason of a refusal."""
    p["digest"] = g.canonical_digest({k: v for k, v in p.items() if k != "digest"})
    return p


def forged_load(plan, tmp_path, edit):
    """The refusal code of loading a plan that was edited and sealed again."""
    forged = copy.deepcopy(plan)
    edit(forged)
    reseal(forged)
    g.write_json(str(tmp_path / "f.json"), forged)
    return code_of(g.load_plan, str(tmp_path / "f.json"))


def spy_measure(monkeypatch):
    """Record the arguments of every measure() call, passing it through."""
    calls = []
    real = g.measure

    def spy(pkg, excluded, dry, workers, tag=""):
        calls.append(
            {"pkg": pkg, "excluded": list(excluded), "dry": dry, "workers": workers}
        )
        return real(pkg, excluded, dry, workers, tag)

    monkeypatch.setattr(g, "measure", spy)
    return calls


def test_the_digest_is_over_the_utf8_json_not_an_ascii_escape():
    import hashlib

    assert (
        g.canonical_digest({"a": "é"})
        == "sha256:" + hashlib.sha256('{"a":"é"}'.encode("utf-8")).hexdigest()
    )


@pytest.mark.parametrize(
    "bad",
    [
        "a|b|C|1:1|x",
        "a|b|C",
        "|b|C|1:1",
        "a||C|1:1",
        "a|b||1:1",
        "a|b|C|1",
        "a|b|C|x:1",
        "a|b|C|1:1 ",
    ],
)
def test_a_malformed_mutant_id_is_refused(bad):
    assert code_of(g.split_id, bad) == "ID_MALFORMED"


def test_a_well_formed_id_splits_into_package_and_file():
    assert g.split_id("./p|d/f.go|T|10:2") == ("./p", "d/f.go")


def test_a_json_file_that_is_not_an_object_is_refused(tmp_path):
    (tmp_path / "l.json").write_text("[1]")
    assert code_of(g.read_json, tmp_path / "l.json", "x") == "UNREADABLE"


@pytest.mark.parametrize(
    "doc",
    [
        {},
        {"files": "no"},
        {"files": [1]},
        {"files": [{"file_name": "", "mutations": []}]},
        {"files": [{"file_name": "a.go", "mutations": "no"}]},
        {"files": [{"mutations": []}]},
        {
            "files": [
                {
                    "file_name": "a.go",
                    "mutations": [{"type": "T", "status": "KILLED", "line": 1}],
                }
            ]
        },
        {
            "files": [
                {
                    "file_name": "a.go",
                    "mutations": [
                        {"type": "T", "status": "KILLED", "line": "x", "column": 1}
                    ],
                }
            ]
        },
    ],
)
def test_a_malformed_gremlins_document_is_refused(doc):
    assert code_of(g.mutants_of, doc, "./p") == "TOOL_OUTPUT"


def test_a_dry_run_that_lists_a_verdict_is_not_a_dry_run(fake, monkeypatch):
    monkeypatch.setattr(
        g,
        "measure",
        lambda *a, **k: [{"id": "./p|a.go|T|1:1", "file": "a.go", "status": "KILLED"}],
    )
    assert code_of(g.list_package, "./p") == "TOOL_OUTPUT"


def test_gremlins_that_cannot_be_started_is_a_refusal_not_a_crash(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert code_of(g.run_gremlins, ["x"]) == "TOOL_FAILED"


def test_without_a_tag_no_progress_is_printed_and_blank_lines_are_skipped(fake, capsys):
    g.run_gremlins(["-d", "-o", str(fake / "o.json"), "--workers", "1", "./pkg/small"])
    assert capsys.readouterr().out == ""
    g.run_gremlins(
        ["-d", "-o", str(fake / "o.json"), "--workers", "1", "./pkg/small"], "t"
    )
    # the stand-in prints nothing for a package that has mutants: still no line, not even an empty one
    assert capsys.readouterr().out == ""
    g.run_gremlins(
        ["-d", "-o", str(fake / "o.json"), "--workers", "1", "./pkg/none"], "t"
    )
    assert "[t] No results to report." in capsys.readouterr().out


@pytest.mark.parametrize(
    "key",
    [
        "target_seconds",
        "max_shards",
        "default_seconds_per_mutant",
        "default_setup_seconds",
    ],
)
@pytest.mark.parametrize("value", [0, -1, True, "5", None])
def test_every_budget_value_has_to_be_a_positive_number(tmp_path, key, value):
    g.write_json(str(tmp_path / "b.json"), dict(BUDGET, **{key: value}))
    assert code_of(g.load_budget, str(tmp_path / "b.json")) == "BUDGET_INVALID"


def test_a_budget_of_another_schema_or_a_missing_key_is_refused(tmp_path):
    g.write_json(str(tmp_path / "b.json"), dict(BUDGET, schema="x"))
    assert code_of(g.load_budget, str(tmp_path / "b.json")) == "BUDGET_INVALID"
    short = {k: v for k, v in BUDGET.items() if k != "max_shards"}
    g.write_json(str(tmp_path / "c.json"), short)
    assert code_of(g.load_budget, str(tmp_path / "c.json")) == "BUDGET_INVALID"


def test_package_costs_known_and_unknown():
    table = {
        "schema": g.COSTS_SCHEMA,
        "packages": {
            "./a": {"seconds_per_mutant": 3, "setup_seconds": 7},
            "./b": {"seconds_per_mutant": 3},
            "./z": {"seconds_per_mutant": 0},
        },
    }
    assert g.package_cost(table, BUDGET, "./a") == (3.0, 7.0, True)
    assert g.package_cost(table, BUDGET, "./b") == (
        3.0,
        2.0,
        True,
    )  # no setup row: the budget's default
    assert g.package_cost(table, BUDGET, "./z") == (
        1.0,
        2.0,
        False,
    )  # a zero cost is no measurement
    assert g.package_cost(table, BUDGET, "./nope") == (1.0, 2.0, False)


def test_the_plan_of_the_stand_in_inventory_is_exactly_this(fake):
    plan = make_plan()
    assert [s["predicted_seconds"] for s in plan["shards"]] == [36.0, 33.0]
    assert [
        [(u["pkg"], u["files"], u["runnable"]) for u in s["units"]]
        for s in plan["shards"]
    ] == [
        [("./pkg/big", ["a.go"], 30), ("./pkg/small", None, 2)],
        [("./pkg/big", ["b.go"], 21), ("./pkg/big", ["sub/c.go"], 10)],
    ]
    assert plan["state"] == "PLAN_VALID_NONEMPTY" and plan["unknown_cost_packages"] == [
        "./pkg/small"
    ]
    assert plan["budget_digest"] == g.canonical_digest(BUDGET) and plan[
        "costs_digest"
    ] == g.canonical_digest(COSTS)
    assert plan["ids"] == sorted(plan["ids"]) and plan["source"] == {"planner": "test"}


def test_a_package_exactly_as_long_as_a_shard_is_not_cut(fake):
    # ./pkg/small: setup 2 + 2 runnable at 1 s = 4 s; a target of exactly 4 keeps it whole, a smaller one has only one file to cut anyway
    for target in (4, 3):
        plan = make_plan(budget=dict(BUDGET, target_seconds=target))
        assert [
            u["files"]
            for s in plan["shards"]
            for u in s["units"]
            if u["pkg"] == "./pkg/small"
        ] == [None]


def test_a_package_one_second_over_the_target_is_cut_by_file(fake):
    inv = {
        "./p": [
            {"id": f"./p|{f}|T|{i}:1", "file": f, "status": g.RUNNABLE}
            for f in ("a.go", "b.go")
            for i in range(3)
        ]
    }
    cost = {
        "schema": g.COSTS_SCHEMA,
        "packages": {"./p": {"seconds_per_mutant": 1, "setup_seconds": 0}},
    }
    whole = g.build_plan(inv, cost, dict(BUDGET, target_seconds=6), {})
    cut = g.build_plan(inv, cost, dict(BUDGET, target_seconds=5), {})
    assert [u["files"] for s in whole["shards"] for u in s["units"]] == [None]
    assert sorted(u["files"][0] for s in cut["shards"] for u in s["units"]) == [
        "a.go",
        "b.go",
    ]


def test_the_shard_count_follows_the_total_and_the_cap(fake):
    inv = g.inventory(["./pkg/big", "./pkg/small"])
    assert (
        len(g.build_plan(inv, COSTS, dict(BUDGET, target_seconds=10**6), {})["shards"])
        == 1
    )
    assert (
        len(
            g.build_plan(inv, COSTS, dict(BUDGET, target_seconds=1, max_shards=3), {})[
                "shards"
            ]
        )
        == 3
    )
    big = g.build_plan(inv, COSTS, dict(BUDGET, target_seconds=1, max_shards=99), {})
    assert (
        max(s["predicted_seconds"] for s in big["shards"]) == 32.0
    )  # a.go alone: the floor of the model


def test_the_floor_is_the_longest_unit_not_a_smaller_number(fake):
    inv = g.inventory(["./pkg/big"])
    plan = g.build_plan(inv, COSTS, dict(BUDGET, target_seconds=33, max_shards=99), {})
    # the total is 67 s, so at least ceil(67 / 33) = 3 shards; each file is one shard (32, 23, 12 s), all within 33 s
    assert sorted(s["predicted_seconds"] for s in plan["shards"]) == [12.0, 23.0, 32.0]


def test_a_duplicated_mutant_in_the_inventory_is_refused_by_the_planner(fake):
    m = {"id": "./p|a.go|T|1:1", "file": "a.go", "status": g.RUNNABLE}
    assert (
        code_of(g.build_plan, {"./p": [m, dict(m)]}, COSTS, BUDGET, {})
        == "ID_DUPLICATE"
    )


def test_an_empty_inventory_is_an_empty_plan_and_a_full_one_is_not(fake):
    assert g.build_plan({}, COSTS, BUDGET, {})["state"] == "PLAN_VALID_EMPTY"
    assert g.build_plan({"./p": []}, COSTS, BUDGET, {})["state"] == "PLAN_VALID_EMPTY"
    assert make_plan()["state"] == "PLAN_VALID_NONEMPTY"


def test_units_of_counts_runnable_not_covered_mutants_apart(fake):
    inv = g.inventory(["./pkg/big"])
    items = {
        (i["pkg"], tuple(i["files"] or [])): i
        for i in g.units_of(inv, COSTS, dict(BUDGET, target_seconds=1))
    }
    c = items[("./pkg/big", ("sub/c.go",))]
    assert (c["runnable"], c["mutants"], c["base"]) == (10, 11, 10.0)


def test_the_deal_puts_the_longest_first_and_pays_setup_once_per_package():
    def mk(f, n):
        """A file unit of the package ./p with n runnable mutants, 5 s of setup."""
        return unit("./p", [f], 1.0, n, 5.0)

    out = g.deal([mk("a", 10), mk("b", 9), mk("c", 8)], 2)
    # a: shard 0 (5+10=15). b: shard 1 (5+9=14). c: shard 1 would be 14+8=22, shard 0 15+8=23: shard 1 (setup is paid once)
    assert [[i["files"][0] for i in sh] for sh in out] == [["a"], ["b", "c"]]


def test_the_deal_breaks_ties_by_the_lower_shard_index():
    def mk(pkg):
        """A whole-package unit with 4 runnable mutants and no setup."""
        return unit(pkg, None, 1.0, 4, 0.0)

    out = g.deal([mk("./a"), mk("./b")], 3)
    assert [[i["pkg"] for i in sh] for sh in out] == [["./a"], ["./b"], []]


def test_a_loaded_plan_is_refused_for_each_wrong_property(fake, tmp_path):
    plan = make_plan()
    assert forged_load(plan, tmp_path, lambda p: p.update(schema="x")) == "PLAN_INVALID"
    assert forged_load(plan, tmp_path, lambda p: p.update(kind="x")) == "PLAN_INVALID"
    assert (
        forged_load(plan, tmp_path, lambda p: p.update(id_contract="x"))
        == "PLAN_INVALID"
    )
    assert (
        forged_load(plan, tmp_path, lambda p: p.update(ids=list(reversed(p["ids"]))))
        == "PLAN_INVALID"
    )
    assert (
        forged_load(plan, tmp_path, lambda p: p["ids"].append(p["ids"][0]))
        == "PLAN_INVALID"
    )
    assert (
        forged_load(plan, tmp_path, lambda p: p.update(count=p["count"] + 1))
        == "PLAN_INVALID"
    )
    assert forged_load(plan, tmp_path, lambda p: p.update(ids="x")) == "PLAN_INVALID"
    assert (
        forged_load(plan, tmp_path, lambda p: p.update(shards=None)) == "PLAN_INVALID"
    )
    assert (
        forged_load(plan, tmp_path, lambda p: p["shards"][1].update(index=5))
        == "PLAN_INVALID"
    )
    assert forged_load(
        plan,
        tmp_path,
        lambda p: p["shards"][1]["units"].append(
            copy.deepcopy(p["shards"][0]["units"][0])
        ),
    ) in ("PLAN_INVALID",)


def test_an_empty_plan_with_a_shard_or_an_id_is_refused(fake, tmp_path):
    empty = g.build_plan({}, COSTS, BUDGET, {})
    assert (
        forged_load(empty, tmp_path, lambda p: p.update(state="PLAN_VALID_NONEMPTY"))
        == "PLAN_INVALID"
    )
    g.write_json(str(tmp_path / "ok.json"), empty)
    assert g.load_plan(str(tmp_path / "ok.json"))["shards"] == []


def test_a_whole_package_and_a_file_of_it_in_one_plan_is_refused(fake):
    plan = make_plan()
    plan["shards"][0]["units"].append(
        {"pkg": "./pkg/big", "files": None, "mutants": 1, "runnable": 1}
    )
    assert code_of(g.owner_map, plan) == "PLAN_INVALID"


def test_a_mutant_that_no_unit_holds_is_refused(fake):
    plan = make_plan()
    plan["shards"][0]["units"] = [
        u for u in plan["shards"][0]["units"] if u["files"] != ["a.go"]
    ]
    assert code_of(g.owner_map, plan) == "PLAN_INVALID"


def test_the_exclusion_patterns_are_anchored_whole_file_names():
    pats = g.exclusion_patterns("./p", ["a.go"], ["a.go", "b.go", "d/a.go"])
    assert pats == ["^b\\.go$", "^d/a\\.go$"]


def test_a_shard_index_outside_the_plan_is_refused(fake):
    plan = make_plan()
    for bad in (-1, len(plan["shards"])):
        assert code_of(g.run_shard, plan, bad, 1) == "SHARD_RANGE"


def test_the_selection_is_proven_by_a_dry_run_before_the_real_one(fake, monkeypatch):
    plan = make_plan()
    calls = spy_measure(monkeypatch)
    g.run_shard(plan, 1, 3)
    kinds = [(c["dry"], c["workers"]) for c in calls]
    assert kinds == [(True, 1), (False, 3), (True, 1), (False, 3)]
    assert calls[0]["excluded"] and calls[2]["excluded"]


def test_a_shard_that_holds_a_whole_package_excludes_nothing(fake, monkeypatch):
    plan = make_plan()
    calls = spy_measure(monkeypatch)
    g.run_shard(plan, 0, 1)
    assert [c["excluded"] for c in calls if c["pkg"] == "./pkg/small"] == [[], []]


def test_timed_out_mutants_that_dominate_repeat_the_unit_with_one_worker(
    fake, monkeypatch
):
    plan = make_plan(
        budget=dict(BUDGET, target_seconds=10**6)
    )  # one shard: every package whole
    monkeypatch.setenv(
        "FAKE_TIMEOUTS", "13"
    )  # of ./pkg/big's 62 (12.4 allowed) and ./pkg/small's 2 (3 allowed)
    log = fake / "calls.log"
    monkeypatch.setenv("FAKE_LOG", str(log))
    rep = g.run_shard(plan, 0, 4)
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    big = [c for c in calls if c["pkg"] == "./pkg/big" and not c["dry"]]
    assert [c["workers"] for c in big] == ["4", "1"]
    assert not any(
        m["status"] == "TIMED OUT"
        for m in rep["mutants"]
        if m["id"].startswith("./pkg/big")
    )


def test_twelve_timeouts_of_sixty_two_do_not_repeat_but_thirteen_do(fake, monkeypatch):
    plan = make_plan(budget=dict(BUDGET, target_seconds=10**6))
    for n, rerun in ((12, False), (13, True)):
        log = fake / f"c{n}.log"
        monkeypatch.setenv("FAKE_TIMEOUTS", str(n))
        monkeypatch.setenv("FAKE_LOG", str(log))
        g.run_shard(plan, 0, 4)
        big = [json.loads(x) for x in log.read_text().splitlines()]
        assert (
            len([c for c in big if c["pkg"] == "./pkg/big" and not c["dry"]]) == 2
        ) is rerun


def test_at_least_three_timeouts_are_always_tolerated(fake, monkeypatch):
    plan = make_plan(budget=dict(BUDGET, target_seconds=10**6))
    for n, rerun in ((3, False), (4, True)):
        log = fake / f"s{n}.log"
        monkeypatch.setenv("FAKE_TIMEOUTS", str(n))
        monkeypatch.setenv("FAKE_LOG", str(log))
        # ./pkg/small has 2 mutants: 3 timeouts would be impossible there, so the stand-in times out what it has (2) per call
        g.run_unit(
            plan,
            0,
            {"pkg": "./pkg/big", "files": ["sub/c.go"], "mutants": 11, "runnable": 10},
            4,
        )
        calls = [
            json.loads(x)
            for x in log.read_text().splitlines()
            if not json.loads(x)["dry"]
        ]
        assert (len(calls) == 2) is rerun


def test_no_repeat_with_a_single_worker(fake, monkeypatch):
    plan = make_plan()
    monkeypatch.setenv("FAKE_TIMEOUTS", "40")
    log = fake / "w.log"
    monkeypatch.setenv("FAKE_LOG", str(log))
    g.run_shard(plan, 0, 1)
    assert (
        len([x for x in log.read_text().splitlines() if not json.loads(x)["dry"]]) == 2
    )  # two units, one real run each


def test_the_report_carries_the_unit_times_and_the_progress_says_so(fake, capsys):
    plan = make_plan()
    rep = g.run_shard(plan, 0, 1)
    assert [(u["pkg"], u["files"], u["runnable"]) for u in rep["units"]] == [
        ("./pkg/big", ["a.go"], 30),
        ("./pkg/small", None, 2),
    ]
    assert all(
        isinstance(u["seconds"], float) and u["seconds"] >= 0 for u in rep["units"]
    )
    out = capsys.readouterr().out
    assert (
        "start: 2 units, predicted 36.0 s" in out
        and "KILLED 30" in out
        and "end after" in out
        and "INCOMPLETE" not in out
    )


def test_an_incomplete_shard_says_so_in_the_progress(fake, capsys, monkeypatch):
    plan = make_plan()
    monkeypatch.setenv("FAKE_FAIL", "1")
    g.run_shard(plan, 0, 1)
    out = capsys.readouterr().out
    assert "FAILED" in out and "INCOMPLETE" in out


def test_a_report_of_another_schema_or_a_shard_count_that_differs_is_refused(fake):
    plan = make_plan()
    reps = run_all(plan)
    reps[0][1]["schema"] = "x"
    refused(plan, reps, "REPORT_INVALID")
    reps = run_all(plan)
    reps[0][1]["shards"] = 99
    refused(plan, reps, "REPORT_INVALID")
    reps = run_all(plan)
    reps[0][1]["shard"] = len(plan["shards"])
    refused(plan, reps, "REPORT_INVALID")
    reps = run_all(plan)
    reps[0][1]["shard"] = True
    refused(plan, reps, "REPORT_INVALID")


def test_every_verdict_is_counted_in_its_own_column(fake, tmp_path):
    inv = {
        "./pkg/small": {
            "s.go": [
                ["T", 1, 1, "KILLED"],
                ["T", 2, 1, "LIVED"],
                ["T", 3, 1, "NOT COVERED"],
                ["T", 4, 1, "TIMED OUT"],
                ["T", 5, 1, "NOT VIABLE"],
                ["T", 6, 1, "KILLED"],
            ]
        }
    }
    (tmp_path / "inv.json").write_text(json.dumps(inv))
    plan = g.build_plan(g.inventory(["./pkg/small"]), COSTS, BUDGET, {})
    counts = g.verify(plan, run_all(plan))
    assert counts == {"./pkg/small": [2, 1, 1, 1, 1]}


def test_the_judgement_output_and_the_columns(tmp_path):
    base = tmp_path / "b.json"
    base.write_text(json.dumps({"packages": {}}))
    lines = []
    assert (
        g.judge(
            {"./a": [0, 0, 0, 0, 3], "./b": [8, 1, 1, 1, 0]}, str(base), lines.append
        )
        is True
    )
    assert lines[0] == "ok   ./a: no mutants"
    assert lines[1].startswith(
        "ok   ./b: killed 8, timed out 1, lived 1, not covered 1; efficacy 90.00 (need 90.0), coverage 90.91 (need 90.0) [default]"
    )
    lines.clear()
    assert g.judge({"./c": [1, 9, 0, 0, 0]}, str(base), lines.append) is False
    assert lines[0].startswith("FAIL ./c:") and "efficacy 10.00 < 90.0" in lines[0]
    lines.clear()
    assert (
        g.judge({"./d": [9, 0, 5, 0, 0]}, str(base), lines.append) is False
    )  # coverage 9/14 = 64 %
    assert "coverage 64.29 < 90.0" in lines[0]


def test_a_missing_baseline_is_refused(tmp_path):
    assert code_of(g.judge, {}, str(tmp_path / "nope.json")) == "UNREADABLE"


def test_the_cost_table_arithmetic():
    plan = {
        "shards": [
            {
                "predicted_seconds": 1,
                "units": [
                    {"pkg": "./a", "runnable": 20},
                    {"pkg": "./a", "runnable": 30},
                    {"pkg": "./z", "runnable": 0},
                ],
            }
        ]
    }
    t = g.costs_from_reports(plan, {"./a": 102.0, "./z": 5.0, "./unplanned": 9.0}, 2.0)
    assert t["packages"] == {
        "./a": {
            "seconds_per_mutant": 2.0,
            "setup_seconds": 2.0,
            "measured_seconds": 102.0,
            "runnable": 50,
        }
    }
    assert (
        g.costs_from_reports(plan, {"./a": 1.0}, 2.0)["packages"]["./a"][
            "seconds_per_mutant"
        ]
        == g.MIN_SECONDS_PER_MUTANT
    )  # never below the floor, so never read as unknown


def test_json_is_written_sorted_indented_with_a_final_newline(tmp_path):
    g.write_json(str(tmp_path / "o.json"), {"b": 1, "a": [1]})
    assert (tmp_path / "o.json").read_text() == '{\n "a": [\n  1\n ],\n "b": 1\n}\n'


def test_the_plan_command_prints_and_writes_its_outputs(fake, tmp_path, capsys):
    out, gh = tmp_path / "p.json", tmp_path / "gh"
    g.write_json(str(tmp_path / "b.json"), BUDGET)
    g.write_json(str(tmp_path / "c.json"), {"schema": g.COSTS_SCHEMA, "packages": {}})
    rc = g.main(
        [
            "plan",
            "--pkgs",
            "./pkg/big",
            "./pkg/small",
            "--budget",
            str(tmp_path / "b.json"),
            "--costs",
            str(tmp_path / "c.json"),
            "--out",
            str(out),
            "--github-output",
            str(gh),
            "--jobs",
            "2",
        ]
    )
    plan = json.loads(out.read_text())
    text = capsys.readouterr().out
    assert (
        rc == 0
        and f"plan PLAN_VALID_NONEMPTY: 64 mutants, {len(plan['shards'])} shards, digest {plan['digest']}"
        in text
    )
    assert "shard 0: " in text and "without a measured cost" in text
    n = len(plan["shards"])
    assert (
        gh.read_text()
        == f"go_shards={json.dumps(list(range(n)))}\ngo_shard_count={n}\ngo_plan_digest={plan['digest']}\n"
    )


def test_the_default_budget_and_costs_are_the_committed_files(
    fake, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "scripts").mkdir()
    g.write_json("scripts/shard_budget.json", BUDGET)
    g.write_json("scripts/mutation-costs.json", COSTS)
    assert g.main(["plan", "--pkgs", "./pkg/small", "--out", "p.json"]) == 0
    assert json.loads(open("p.json").read())["costs_digest"] == g.canonical_digest(
        COSTS
    )


def test_the_run_command_writes_its_report_and_the_exit_status_follows_the_shard(
    fake, tmp_path, capsys, monkeypatch
):
    plan = make_plan()
    g.write_json(str(tmp_path / "plan.json"), plan)
    assert (
        g.main(
            [
                "run",
                "--plan",
                str(tmp_path / "plan.json"),
                "--shard",
                "0",
                "--workers",
                "1",
                "--out",
                str(tmp_path / "r.json"),
                "--expect-digest",
                plan["digest"],
            ]
        )
        == 0
    )
    assert "shard 0/2: 32 mutants" in capsys.readouterr().out
    assert json.loads((tmp_path / "r.json").read_text())["error"] is None
    monkeypatch.setenv("FAKE_FAIL", "1")
    assert (
        g.main(
            [
                "run",
                "--plan",
                str(tmp_path / "plan.json"),
                "--shard",
                "0",
                "--workers",
                "1",
                "--out",
                str(tmp_path / "r2.json"),
            ]
        )
        == 1
    )
    assert json.loads((tmp_path / "r2.json").read_text())["error"]


def test_a_plan_digest_that_the_plan_job_did_not_publish_is_refused(fake, tmp_path):
    plan = make_plan()
    g.write_json(str(tmp_path / "plan.json"), plan)
    wrong = "sha256:" + "1" * 64
    assert (
        g.main(
            [
                "run",
                "--plan",
                str(tmp_path / "plan.json"),
                "--shard",
                "0",
                "--out",
                str(tmp_path / "r.json"),
                "--expect-digest",
                wrong,
            ]
        )
        == 2
    )
    assert not (tmp_path / "r.json").exists()
    assert verify_cli(tmp_path, plan, run_all(plan), **{"expect-digest": wrong}) == 2
    assert (
        verify_cli(tmp_path, plan, run_all(plan), **{"expect-digest": plan["digest"]})
        == 0
    )


def test_the_default_number_of_workers_is_half_the_cpus_and_at_least_one(
    fake, tmp_path, monkeypatch
):
    plan = make_plan()
    g.write_json(str(tmp_path / "plan.json"), plan)
    seen = []
    monkeypatch.setattr(
        g, "run_shard", lambda p, i, w: seen.append(w) or {"mutants": [], "error": None}
    )
    for cpus, want in ((8, 4), (1, 1), (None, 1), (3, 1)):
        monkeypatch.setattr(os, "cpu_count", lambda c=cpus: c)
        g.main(
            [
                "run",
                "--plan",
                str(tmp_path / "plan.json"),
                "--shard",
                "0",
                "--out",
                str(tmp_path / "r.json"),
            ]
        )
        assert seen[-1] == want


def test_the_equiv_command_reports_failures_and_its_exit_status(
    fake, tmp_path, monkeypatch
):
    real = g.exclusion_patterns
    monkeypatch.setattr(
        g, "exclusion_patterns", lambda pkg, keep, files: real(pkg, keep, files)[:-1]
    )
    out = tmp_path / "e.json"
    assert g.main(["equiv", "--pkgs", "./pkg/big", "--out", str(out)]) == 1
    doc = json.loads(out.read_text())
    assert (
        doc["schema"] == "file-partition-proof/1"
        and doc["ok"] is False
        and doc["packages"][0]["ok"] is False
    )


def test_the_costs_command_prints_what_it_made(fake, tmp_path, capsys):
    plan = make_plan()
    reports = tmp_path / "reports"
    reports.mkdir()
    for name, rep in run_all(plan):
        g.write_json(str(reports / name), rep)
    g.write_json(str(tmp_path / "plan.json"), plan)
    g.write_json(str(tmp_path / "budget.json"), BUDGET)
    capsys.readouterr()
    g.main(
        [
            "costs",
            "--plan",
            str(tmp_path / "plan.json"),
            "--reports",
            str(reports),
            "--budget",
            str(tmp_path / "budget.json"),
            "--out",
            str(tmp_path / "c.json"),
        ]
    )
    assert (
        f"cost table of 2 packages from the plan {plan['digest']}"
        in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["plan"],
        ["run", "--plan", "p", "--shard", "0"],
        ["run", "--plan", "p", "--out", "o"],
        ["run", "--shard", "0", "--out", "o"],
        ["verify", "--plan", "p"],
        ["verify", "--reports", "r"],
        ["equiv", "--out", "o"],
        ["equiv", "--pkgs", "./a"],
        ["costs", "--plan", "p", "--reports", "r"],
        ["costs", "--plan", "p", "--out", "o"],
        ["costs", "--reports", "r", "--out", "o"],
    ],
)
def test_the_required_arguments_are_required(argv):
    with pytest.raises(SystemExit):
        g.main(argv)


def test_a_refusal_prints_its_code_and_exits_two(fake, tmp_path, capsys):
    assert (
        g.main(
            [
                "verify",
                "--plan",
                str(tmp_path / "nope.json"),
                "--reports",
                str(tmp_path),
            ]
        )
        == 2
    )
    assert capsys.readouterr().out.startswith("REFUSED UNREADABLE")


# ---- the second round: survivors of the mutation test that were real gaps


def test_blank_output_lines_are_not_logged_and_no_tag_logs_nothing(
    fake, capsys, monkeypatch
):
    monkeypatch.setenv("FAKE_BLANK", "1")
    g.run_gremlins(
        ["-d", "-o", str(fake / "o.json"), "--workers", "1", "./pkg/small"], "t"
    )
    lines = [x for x in capsys.readouterr().out.splitlines() if x]
    assert len(lines) == 1 and lines[0].endswith("[t] a line")
    g.run_gremlins(["-d", "-o", str(fake / "o.json"), "--workers", "1", "./pkg/small"])
    assert capsys.readouterr().out == ""


def test_no_results_with_a_failing_exit_is_not_an_empty_package(fake, monkeypatch):
    monkeypatch.setenv("FAKE_NORESULT", "1")
    assert code_of(g.measure, "./pkg/none", [], True, 1) == "TOOL_FAILED"


def test_a_fractional_cost_is_a_known_cost():
    table = {"schema": g.COSTS_SCHEMA, "packages": {"./a": {"seconds_per_mutant": 0.5}}}
    assert g.package_cost(table, BUDGET, "./a") == (0.5, 2.0, True)


def unit(pkg, f, spm, runnable, setup, whole=None):
    """A work item as units_of makes it."""
    return {
        "pkg": pkg,
        "files": f,
        "runnable": runnable,
        "mutants": runnable,
        "spm": spm,
        "setup": setup,
        "known": True,
        "base": whole if whole is not None else spm * runnable,
    }


def test_the_deal_charges_a_setup_once_per_package_and_adds_loads():
    out = g.deal(
        [
            unit("./p1", None, 1.0, 10, 0.0),
            unit("./p2", ["b"], 1.0, 6, 100.0),
            unit("./p2", ["c"], 1.0, 5, 100.0),
        ],
        2,
    )
    assert [[(i["pkg"], i["files"]) for i in sh] for sh in out] == [
        [("./p1", None)],
        [("./p2", ["b"]), ("./p2", ["c"])],
    ]
    assert g.shard_seconds(out[1]) == 111.0 and g.shard_seconds(out[0]) == 10.0


def test_a_unit_goes_to_the_less_loaded_shard_by_the_loads_so_far():
    out = g.deal(
        [
            unit("./a", None, 1.0, 10, 0.0),
            unit("./b", None, 1.0, 7, 0.0),
            unit("./c", None, 1.0, 6, 0.0),
            unit("./d", None, 1.0, 5, 0.0),
        ],
        2,
    )
    assert [sum(i["runnable"] for i in sh) for sh in out] == [15, 13]


def inv_of(sizes):
    """An inventory of whole packages, one file each, with the given numbers of runnable mutants."""
    return {
        f"./p{i}": [
            {"id": f"./p{i}|a.go|T|{j}:1", "file": "a.go", "status": g.RUNNABLE}
            for j in range(n)
        ]
        for i, n in enumerate(sizes)
    }


FLAT = {
    "schema": g.COSTS_SCHEMA,
    "packages": {
        f"./p{i}": {"seconds_per_mutant": 1, "setup_seconds": 0} for i in range(8)
    },
}


def test_a_shard_exactly_as_long_as_the_target_is_enough():
    plan = g.build_plan(
        inv_of([10, 10, 10]), FLAT, dict(BUDGET, target_seconds=20, max_shards=8), {}
    )
    assert [s["predicted_seconds"] for s in plan["shards"]] == [20.0, 10.0]


def test_the_cap_is_never_exceeded():
    plan = g.build_plan(
        inv_of([10, 10, 10, 10]), FLAT, dict(BUDGET, target_seconds=5, max_shards=2), {}
    )
    assert len(plan["shards"]) == 2


def test_the_shard_count_grows_by_one_until_the_longest_shard_fits():
    plan = g.build_plan(
        inv_of([5, 5, 4, 4, 4]), FLAT, dict(BUDGET, target_seconds=11, max_shards=8), {}
    )
    assert (
        len(plan["shards"]) == 3
        and max(s["predicted_seconds"] for s in plan["shards"]) <= 11
    )


def test_the_predicted_seconds_are_rounded_to_a_tenth():
    third = {
        "schema": g.COSTS_SCHEMA,
        "packages": {"./p0": {"seconds_per_mutant": 10 / 3, "setup_seconds": 0}},
    }
    plan = g.build_plan(inv_of([10]), third, dict(BUDGET, target_seconds=100), {})
    assert plan["shards"][0]["predicted_seconds"] == 33.3


def test_a_plan_whose_content_changed_without_a_new_digest_is_refused(fake, tmp_path):
    plan = make_plan()
    forged = dict(plan, source={"planner": "somebody else"})
    g.write_json(str(tmp_path / "f.json"), forged)
    assert code_of(g.load_plan, str(tmp_path / "f.json")) == "PLAN_INVALID"


def test_a_whole_package_held_by_two_shards_is_refused(fake):
    plan = make_plan()
    plan["shards"][1]["units"].append(
        copy.deepcopy(next(u for u in plan["shards"][0]["units"] if u["files"] is None))
    )
    assert code_of(g.owner_map, plan) == "PLAN_INVALID"


def test_a_file_held_by_two_shards_is_refused(fake):
    plan = make_plan()
    plan["shards"][1]["units"].append(
        copy.deepcopy(next(u for u in plan["shards"][0]["units"] if u["files"]))
    )
    assert code_of(g.owner_map, plan) == "PLAN_INVALID"


def test_the_repeat_with_one_worker_needs_more_than_one_worker_and_happens_with_two(
    fake, monkeypatch
):
    plan = make_plan(budget=dict(BUDGET, target_seconds=10**6))
    big = {"pkg": "./pkg/big", "files": ["sub/c.go"], "mutants": 11, "runnable": 10}
    for workers, calls_expected in ((2, 2), (1, 1)):
        log_file = fake / f"w{workers}.log"
        monkeypatch.setenv("FAKE_TIMEOUTS", "5")
        monkeypatch.setenv("FAKE_TIMEOUTS_ALL", "1")
        monkeypatch.setenv("FAKE_LOG", str(log_file))
        g.run_unit(plan, 0, big, workers)
        assert (
            len(
                [
                    x
                    for x in log_file.read_text().splitlines()
                    if not json.loads(x)["dry"]
                ]
            )
            == calls_expected
        )


@pytest.mark.parametrize(
    "counts",
    [
        [3, 0, 3, 0, 0],
        [1, 1, 0, 0, 0],
        [0, 2, 0, 0, 0],
        [1, 0, 0, 0, 0],
        [0, 0, 0, 1, 0],
        [0, 0, 1, 0, 0],
        [0, 1, 1, 0, 0],
        [0, 0, 1, 1, 0],
    ],
)
def test_a_package_with_any_mutant_is_judged_not_skipped(tmp_path, counts):
    base = tmp_path / "b.json"
    base.write_text(json.dumps({"packages": {}}))
    lines = []
    g.judge({"./p": counts}, str(base), lines.append)
    assert "no mutants" not in lines[0]


def test_the_cost_table_rounds_and_keeps_the_measured_seconds():
    plan = {"shards": [{"units": [{"pkg": "./a", "runnable": 7}]}]}
    row = g.costs_from_reports(plan, {"./a": 12.3456}, 2.0)["packages"]["./a"]
    assert row["seconds_per_mutant"] == 1.478 and row["measured_seconds"] == 12.3


def test_the_unit_times_of_a_package_are_summed_over_its_units(fake, tmp_path):
    plan = make_plan()
    reps = run_all(plan)
    for _, r in reps:
        for u in r["units"]:
            u["seconds"] = 10.0
    reports = tmp_path / "reports"
    reports.mkdir()
    for name, rep in reps:
        g.write_json(str(reports / name), rep)
    g.write_json(str(tmp_path / "plan.json"), plan)
    g.write_json(str(tmp_path / "budget.json"), BUDGET)
    g.main(
        [
            "costs",
            "--plan",
            str(tmp_path / "plan.json"),
            "--reports",
            str(reports),
            "--budget",
            str(tmp_path / "budget.json"),
            "--out",
            str(tmp_path / "c.json"),
        ]
    )
    table = json.loads((tmp_path / "c.json").read_text())["packages"]
    assert (
        table["./pkg/big"]["measured_seconds"] == 30.0
    )  # three file units of ./pkg/big
    assert table["./pkg/small"]["measured_seconds"] == 10.0


def test_a_cost_row_without_a_cost_is_unknown():
    table = {"schema": g.COSTS_SCHEMA, "packages": {"./a": {"setup_seconds": 9}}}
    assert g.package_cost(table, BUDGET, "./a") == (1.0, 2.0, False)


def test_the_loads_accumulate_by_addition_over_several_items():
    out = g.deal(
        [
            unit("./a", None, 1.0, 10, 0.0),
            unit("./b", None, 1.0, 10, 0.0),
            unit("./c", None, 1.0, 3, 0.0),
        ],
        2,
    )
    assert [[i["pkg"] for i in sh] for sh in out] == [["./a", "./c"], ["./b"]]


def test_a_held_package_is_cheaper_by_exactly_its_setup():
    # found by comparing the deal with a variant that subtracts the setup: only this kind of instance tells them apart
    items = [
        unit("./a", ["f0"], 1.0, 5, 5.0),
        unit("./b", ["f1"], 1.0, 8, 9.0),
        unit("./b", ["f2"], 1.0, 4, 9.0),
    ]
    out = g.deal(items, 2)
    assert [[i["files"][0] for i in sh] for sh in out] == [["f1", "f2"], ["f0"]]
    assert [g.shard_seconds(sh) for sh in out] == [21.0, 10.0]


@pytest.mark.parametrize("code", [10, 11])
def test_a_shard_below_the_thresholds_of_the_tool_is_a_completed_run(
    fake, monkeypatch, code
):
    # measured on the first CI run: gremlins exits 10 / 11 for the efficacy / coverage of the shard itself
    monkeypatch.setenv("FAKE_EXIT", str(code))
    assert len(g.measure("./pkg/small", [], False, 1)) == 2


@pytest.mark.parametrize("code", [1, 2, 3, 9, 12, 137])
def test_any_other_exit_status_is_a_failed_run_even_with_a_result_file(
    fake, monkeypatch, code
):
    monkeypatch.setenv("FAKE_EXIT", str(code))
    assert code_of(g.measure, "./pkg/small", [], False, 1) == "TOOL_FAILED"


def test_a_shard_that_ends_below_the_thresholds_is_judged_only_after_the_sum(
    fake, monkeypatch
):
    plan = make_plan()
    monkeypatch.setenv("FAKE_EXIT", "10")
    reps = run_all(plan)
    assert all(r["error"] is None for _, r in reps)
    assert g.verify(plan, reps)["./pkg/small"][0] == 2


def test_a_fast_package_keeps_a_measured_cost_above_zero():
    # the first CI run: a package that took less than its setup got 0.0, read as "unknown", and was planned at the default
    plan = {
        "shards": [
            {
                "units": [
                    {"pkg": "./fast", "runnable": 100},
                    {"pkg": "./slow", "runnable": 10},
                ]
            }
        ]
    }
    table = g.costs_from_reports(plan, {"./fast": 12.0, "./slow": 130.0}, 30.0)[
        "packages"
    ]
    assert table["./fast"]["seconds_per_mutant"] == g.MIN_SECONDS_PER_MUTANT
    assert table["./slow"]["seconds_per_mutant"] == 10.0
    budget = {"default_seconds_per_mutant": 10.0, "default_setup_seconds": 30.0}
    assert g.package_cost({"packages": table}, budget, "./fast")[2] is True


def test_a_file_row_of_the_cost_table_prices_that_file_not_the_package_average():
    inv = {
        "./big": [
            {"id": f"./big|{f}|T|{n}:1", "file": f, "status": g.RUNNABLE}
            for f in ("a.go", "b.go")
            for n in range(10)
        ]
    }
    costs = {
        "packages": {
            "./big": {
                "seconds_per_mutant": 1.0,
                "setup_seconds": 0.0,
                "files": {"a.go": 9.0},
            }
        }
    }
    budget = {
        "target_seconds": 15.0,
        "default_seconds_per_mutant": 10.0,
        "default_setup_seconds": 0.0,
    }
    by_file = {i["files"][0]: i for i in g.units_of(inv, costs, budget)}
    assert by_file["a.go"]["spm"] == 9.0 and by_file["a.go"]["base"] == 90.0
    assert by_file["b.go"]["spm"] == 1.0 and by_file["b.go"]["base"] == 10.0


def test_the_cost_table_gets_a_row_per_file_of_a_package_run_file_by_file():
    plan = {
        "shards": [
            {
                "units": [
                    {"pkg": "./p", "files": ["a.go"], "runnable": 10},
                    {"pkg": "./p", "files": ["b.go"], "runnable": 10},
                ]
            }
        ]
    }
    out = g.costs_from_reports(
        plan, {"./p": 150.0}, 10.0, {("./p", "a.go"): 110.0, ("./p", "b.go"): 40.0}
    )["packages"]["./p"]
    assert out["files"] == {"a.go": 10.0, "b.go": 3.0}
    assert (
        "files"
        not in g.costs_from_reports(plan, {"./p": 150.0}, 10.0)["packages"]["./p"]
    )


def test_a_file_row_is_written_only_for_a_package_that_ran_file_by_file(fake, tmp_path):
    plan = make_plan()
    reports = tmp_path / "reports"
    reports.mkdir()
    for name, rep in run_all(plan):
        g.write_json(str(reports / name), rep)
    g.write_json(str(tmp_path / "plan.json"), plan)
    g.write_json(str(tmp_path / "budget.json"), BUDGET)
    out = tmp_path / "c.json"
    argv = ["costs", "--plan", str(tmp_path / "plan.json"), "--reports", str(reports)]
    assert (
        g.main(argv + ["--budget", str(tmp_path / "budget.json"), "--out", str(out)])
        == 0
    )
    table = json.loads(out.read_text())["packages"]
    split = {
        u["files"][0]
        for sh in plan["shards"]
        for u in sh["units"]
        if u["pkg"] == "./pkg/big" and u["files"]
    }
    assert split and set(table["./pkg/big"]["files"]) == split
    assert "files" not in table["./pkg/small"]


def test_a_file_row_below_one_second_a_mutant_still_prices_the_file():
    inv = {
        "./p": [
            {"id": f"./p|{f}|T|{n}:1", "file": f, "status": g.RUNNABLE}
            for f in ("a.go", "b.go")
            for n in range(10)
        ]
    }
    costs = {
        "packages": {
            "./p": {
                "seconds_per_mutant": 4.0,
                "setup_seconds": 0.0,
                "files": {"a.go": 0.5},
            }
        }
    }
    budget = {
        "target_seconds": 15.0,
        "default_seconds_per_mutant": 10.0,
        "default_setup_seconds": 0.0,
    }
    assert {i["files"][0]: i["spm"] for i in g.units_of(inv, costs, budget)} == {
        "a.go": 0.5,
        "b.go": 4.0,
    }


def test_file_seconds_of_an_unknown_package_or_a_unit_without_a_count_are_ignored_and_rounded_to_three_digits():
    plan = {
        "shards": [
            {
                "units": [
                    {"pkg": "./p", "files": ["a.go"], "runnable": 3},
                    {"pkg": "./q", "files": ["b.go"], "runnable": 0},
                ]
            }
        ]
    }
    out = g.costs_from_reports(
        plan,
        {"./p": 40.0},
        10.0,
        {("./p", "a.go"): 21.0, ("./ghost", "x.go"): 5.0, ("./q", "b.go"): 5.0},
    )
    assert out["packages"]["./p"]["files"] == {"a.go": 3.667}
    assert set(out["packages"]) == {"./p"}
    # a file with runnable mutants of a package that has no row (it was not measured) is skipped, not an error
    plan["shards"][0]["units"].append({"pkg": "./r", "files": ["c.go"], "runnable": 4})
    assert (
        "./r"
        not in g.costs_from_reports(plan, {"./p": 40.0}, 10.0, {("./r", "c.go"): 50.0})[
            "packages"
        ]
    )


# --------------------------------------------------------------------------- build-cache census (CIR-01 P3, research)


def _entry(cache, action, output, size):
    d = cache / action[:2]
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{action}-a").write_text(f"v1 {action} {output} {size:20d} {1:20d}\n")
    (d / f"{output}-d").write_bytes(b"x" * size)


def test_cache_census_reads_the_go_entries(tmp_path):
    c = tmp_path / "gocache"
    _entry(c, "aa11", "bb22", 7)
    _entry(c, "cc33", "dd44", 0)
    (c / "aa" / "ee55-a").write_text("garbage\n")  # not a go entry: skipped
    (c / "aa" / "ff66-a").write_text(
        "v1 0000 bb22 1 1\n"
    )  # names another action: skipped
    os.symlink(
        c / "aa" / "aa11-a", c / "aa" / "ab12-a"
    )  # links are not entries of this cache
    (c / "README").write_text("x")
    (c / "trim.txt").write_text("1")
    assert g.cache_census(c) == {"aa11": ["bb22", 7], "cc33": ["dd44", 0]}
    assert g.cache_census(tmp_path / "missing") == {}


def test_cache_census_does_not_reread_known_entries(tmp_path):
    c = tmp_path / "gocache"
    _entry(c, "aa11", "bb22", 7)
    assert g.cache_census(c, {"aa11": ["known", 1]}) == {"aa11": ["known", 1]}


def test_write_census_only_when_asked(tmp_path, monkeypatch):
    monkeypatch.delenv(g.CENSUS_ENV, raising=False)
    g.write_census("s0-lower", {"x": 1})
    assert not list(tmp_path.iterdir())
    monkeypatch.setenv(g.CENSUS_ENV, str(tmp_path / "census"))
    g.write_census("s0-lower", {"x": 1})
    assert json.loads((tmp_path / "census" / "s0-lower.json").read_text()) == {"x": 1}


def test_run_shard_records_what_every_unit_adds(tmp_path, monkeypatch):
    c = tmp_path / "gocache"
    _entry(c, "aa11", "bb22", 7)
    plan = {
        "digest": "sha256:0",
        "shards": [
            {
                "predicted_seconds": 1,
                "units": [
                    {"pkg": "./p", "files": None, "runnable": 1},
                    {"pkg": "./q", "files": ["q.go"], "runnable": 1},
                ],
            }
        ],
    }
    adds = iter([("cc33", "dd44", 3), ("ee55", "ff66", 5)])

    def fake_unit(plan_, index, unit, workers):
        _entry(c, *next(adds))
        return [{"id": unit["pkg"] + "|m", "status": "KILLED"}]

    monkeypatch.setattr(g, "run_unit", fake_unit)
    monkeypatch.setattr(g, "go_cache_dir", lambda: c)
    monkeypatch.setenv(g.CENSUS_ENV, str(tmp_path / "census"))
    rep = g.run_shard(plan, 0, 1)
    assert rep["error"] is None and len(rep["mutants"]) == 2
    d = tmp_path / "census"
    assert json.loads((d / "s0-lower.json").read_text())["entries"] == {
        "aa11": ["bb22", 7]
    }
    u0 = json.loads((d / "s0-u0000.json").read_text())
    u1 = json.loads((d / "s0-u0001.json").read_text())
    assert (u0["pkg"], u0["new"], u0["gone"]) == ("./p", {"cc33": ["dd44", 3]}, 0)
    assert (u1["files"], u1["new"]) == (["q.go"], {"ee55": ["ff66", 5]})


def test_run_shard_without_census_touches_nothing(tmp_path, monkeypatch):
    plan = {
        "digest": "sha256:0",
        "shards": [
            {
                "predicted_seconds": 1,
                "units": [{"pkg": "./p", "files": None, "runnable": 1}],
            }
        ],
    }
    monkeypatch.delenv(g.CENSUS_ENV, raising=False)
    monkeypatch.setattr(g, "run_unit", lambda *a: [])
    monkeypatch.setattr(g, "go_cache_dir", lambda: pytest.fail("no census asked"))
    assert g.run_shard(plan, 0, 1)["error"] is None
