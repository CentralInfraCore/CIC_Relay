"""CIR-01 P3: the object queue for Rust (object_queue_rust.py, objmutexec_rust.py) against a fake cargo-mutants.

The fake answers like cargo-mutants 27.1.0: the listing, a test build, the version, and a run filtered by -F whose
outcomes.json carries the baseline (unless --baseline skip) and one row per matched mutant, with the tool's counters.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import mutation_pool as mp  # noqa: E402
import object_queue as oq  # noqa: E402
import object_queue_rust as oqr  # noqa: E402
import objmutexec_rust as mx  # noqa: E402

from . import test_object_queue as q  # noqa: E402


def entry(file, line, fn, repl, fn_start, package="pk", genre="FnValue", col=5):
    return {
        "package": package,
        "file": file,
        "genre": genre,
        "replacement": repl,
        "span": {
            "start": {"line": line, "column": col},
            "end": {"line": line, "column": col + 9},
        },
        "function": {
            "function_name": fn,
            "span": {
                "start": {"line": fn_start, "column": 1},
                "end": {"line": fn_start + 6, "column": 2},
            },
        },
        "name": f"{file}:{line}:{col}: replace {fn} -> Option<String> with {repl}",
        "diff": "",
    }


LISTING = [
    entry("pk/src/lib.rs", 10, "canonical", "None", 9),
    entry("pk/src/lib.rs", 11, "canonical", "Some(String::new())", 9),
    entry("pk/src/lib.rs", 30, "<impl Foo for Bar>::run", "Default::default()", 29),
    entry("pk/src/other.rs", 5, "helper", "None", 4),
    # a struct-literal field deletion: cargo-mutants 27.1.0 adds it past -F (objmutexec_rust.FILTER_BYPASS)
    entry("pk/src/lib.rs", 31, "<impl Foo for Bar>::run", "", 29, genre="StructField"),
]
# what the fake reports per mutant name
SUMMARY = {
    LISTING[0]["name"]: "CaughtMutant",
    LISTING[1]["name"]: "MissedMutant",
    LISTING[2]["name"]: "Timeout",
    LISTING[3]["name"]: "Unviable",
    LISTING[4]["name"]: "CaughtMutant",
}
OBJECTS = [  # object_model's Rust objects (id, file, name, span) for the join
    {
        "id": "rust:pk::canonical",
        "file": "pk/src/lib.rs",
        "name": "canonical",
        "span": {"start": 9, "end": 15},
    },
    {
        "id": "rust:<pk::Bar as pk::Foo>::run",
        "file": "pk/src/lib.rs",
        "name": "run",
        "span": {"start": 29, "end": 35},
    },
]

FAKE = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, os, re, sys
    a = sys.argv[1:]
    cfg = json.load(open(os.environ["FAKE_CARGO_CFG"]))
    if a[:1] == ["test"]:
        sys.exit(cfg.get("build_exit", 0))
    if a == ["mutants", "--version"]:
        print("cargo-mutants 27.1.0"); sys.exit(0)
    if "--list" in a:
        print(json.dumps(cfg["listing"])); sys.exit(0)
    regex = a[a.index("-F") + 1]
    out = a[a.index("-o") + 1]
    rows = []
    if "--baseline" not in a:
        rows.append({"scenario": "Baseline", "summary": "Success",
                     "phase_results": [{"phase": "Build", "duration": 4.0}, {"phase": "Test", "duration": cfg["baseline_test"]}]})
    if "--timeout" in a:
        open(os.environ["FAKE_CARGO_CFG"] + ".timeouts", "a").write(a[a.index("--timeout") + 1] + "\\n")
    files = [a[i + 1] for i, x in enumerate(a) if x == "-f"]
    pool = [m for m in cfg["listing"] if not files or m["file"] in files]
    names = [m["name"] for m in pool if re.search(regex, m["name"]) or m["genre"] == "StructField"]
    names += cfg.get("inject", [])
    names = [n for n in names if n not in cfg.get("drop", [])]
    for n in names:
        rows.append({"scenario": {"Mutant": {"name": n}}, "summary": cfg["summary"][n],
                     "phase_results": [{"phase": "Build", "duration": 0.5}, {"phase": "Test", "duration": 0.25}]})
    v = {"CaughtMutant": "caught", "MissedMutant": "missed", "Timeout": "timeout", "Unviable": "unviable"}
    counts = {k: sum(1 for r in rows[1 if "--baseline" not in a else 0:] if v[r["summary"]] == k)
              for k in ("caught", "missed", "timeout", "unviable")}
    counts["caught"] += cfg.get("tamper", 0)
    os.makedirs(out + "/mutants.out", exist_ok=True)
    json.dump({"outcomes": rows, "total_mutants": len(names), **counts}, open(out + "/mutants.out/outcomes.json", "w"))
    sys.exit(2 if counts["missed"] else 0)
    """)


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """A fake cargo and its config file; returns (cargo path, write(cfg))."""
    cargo = tmp_path / "cargo"
    cargo.write_text(FAKE)
    cargo.chmod(cargo.stat().st_mode | stat.S_IEXEC)
    cfg_path = tmp_path / "cfg.json"
    monkeypatch.setenv("FAKE_CARGO_CFG", str(cfg_path))

    def write(**over):
        cfg = {"listing": LISTING, "summary": SUMMARY, "baseline_test": 5.1}
        cfg.update(over)
        cfg_path.write_text(json.dumps(cfg))
        return cfg_path

    write()
    return str(cargo), write


def test_the_timeout_rule_is_cargo_mutants():
    assert mx.test_timeout_s(0.0) == 20.0  # the minimum
    assert mx.test_timeout_s(3.9) == 20.0
    assert mx.test_timeout_s(5.1) == 26.0  # ceil(25.5)
    assert mx.test_timeout_s(10.0) == 50.0


def test_the_exact_regex_matches_the_names_and_nothing_else():
    # cargo-mutants applies -F as a search (Rust regex is_match), so the anchors must be in the regex itself
    names = [m["name"] for m in LISTING[:3]]
    r = re.compile(mx.exact_regex(names))
    assert all(r.search(n) for n in names)
    assert not r.search(LISTING[3]["name"])
    assert not r.search(names[0] + "x") and not r.search("x" + names[0])


def test_mutant_ids_are_stable_unique_and_64_hex():
    cat = oqr.catalogue(LISTING)
    assert [c["id"] for c in cat] == [
        c["id"] for c in oqr.catalogue(json.loads(json.dumps(LISTING)))
    ]
    assert len({c["id"] for c in cat}) == 5 and all(len(c["id"]) == 64 for c in cat)
    other = dict(LISTING[0], replacement="Some(x)")
    assert (
        oqr.mutant_id(other) != cat[0]["id"]
    )  # the replacement is part of the identity
    with pytest.raises(mp.PoolError):
        oqr.catalogue([LISTING[0], LISTING[0]])


def test_the_task_set_groups_by_object_models_rust_objects(tmp_path):
    ts = oqr.make_rust_tasks(
        LISTING,
        OBJECTS,
        {"files": {}, "default_seconds_per_mutant": 2.0},
        "tree",
        {"t": 1},
        1,
        0.0,
    )
    oq.check_taskset(ts)
    objs = sorted(o for t in ts["tasks"] for o in t["objects"])
    # helper has no object in the model: a group of its file, measured, never attributed
    assert objs == [
        "rust:<pk::Bar as pk::Foo>::run",
        "rust:pk::canonical",
        "unattributed:pk/src/other.rs",
    ]
    canon = next(t for t in ts["tasks"] if t["objects"] == ["rust:pk::canonical"])
    assert len(canon["expected"]) == 2 and canon["cost"] == 4.0
    assert ts["catalogue_digest"] == oqr.catalogue_digest(LISTING)


def serve(fake, setup: dict, requests: list[dict], **cfg):
    cargo, write = fake
    write(**cfg)
    import io

    inp = io.StringIO("\n".join(json.dumps(x) for x in [setup, *requests]) + "\n")
    out = io.StringIO()
    mx.serve(".", cargo, inp, out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_serve_computes_the_timeout_from_the_tools_baseline_and_maps_the_verdicts(fake):
    ids = [c["id"] for c in oqr.catalogue(LISTING)]
    prepared, ready, ans = serve(
        fake, {"compute": True}, [{"task": "T1", "mutants": ids}]
    )
    assert sorted(m["id"] for m in prepared["mutants"]) == sorted(ids)
    assert ready["timeout_ms"] == 26_000 and ready["shared"]["timeout_ms"] == 26_000
    assert {m["id"]: m["status"] for m in ans["mutants"]} == {
        ids[0]: "KILLED",
        ids[1]: "LIVED",
        ids[2]: "TIMED OUT",
        ids[3]: "NOT VIABLE",
        ids[4]: "KILLED",
    }
    # the task ran with the computed timeout, without a baseline of its own
    assert Path(os.environ["FAKE_CARGO_CFG"] + ".timeouts").read_text().split() == [
        "26.0"
    ]


def test_a_mutant_without_a_verdict_or_a_tampered_report_is_an_error_not_a_result(fake):
    ids = [c["id"] for c in oqr.catalogue(LISTING)]
    _, _, ans = serve(
        fake,
        {"compute": True},
        [{"task": "T1", "mutants": ids}],
        drop=[LISTING[1]["name"]],
    )
    assert "error" in ans and "missing" in ans["error"]
    _, _, ans = serve(
        fake, {"compute": True}, [{"task": "T1", "mutants": ids}], tamper=1
    )
    assert "error" in ans and "counter" in ans["error"]


def test_a_shared_setup_of_another_session_is_refused(fake):
    with pytest.raises(mx.ExecError):
        serve(fake, {"shared": {"prepared_digest": "other", "timeout_ms": 1000}}, [])
    prepared = serve(fake, {"compute": True}, [])[0]
    out = serve(
        fake,
        {
            "shared": {
                "prepared_digest": prepared["prepared_digest"],
                "timeout_ms": 31_000,
            }
        },
        [],
    )
    assert out[1]["timeout_ms"] == 31_000 and out[1]["shared_from_another_session"]


def test_the_tree_named_by_the_worker_binds_the_prepared_digest(fake, monkeypatch):
    # in the task sandbox git cannot see the worktree's .git: the worker names the tree, and another tree is
    # another session (its shared timeout is refused)
    monkeypatch.setenv("OBJMUTEXEC_TREE", "a" * 40)
    a = serve(fake, {"compute": True}, [])[0]["prepared_digest"]
    monkeypatch.setenv("OBJMUTEXEC_TREE", "b" * 40)
    b = serve(fake, {"compute": True}, [])[0]["prepared_digest"]
    assert a != b
    with pytest.raises(mx.ExecError):
        serve(fake, {"shared": {"prepared_digest": a, "timeout_ms": 1000}}, [])


def test_the_rust_queue_runs_end_to_end_through_object_queue(fake, remote):
    cargo, write = fake
    write()
    ts = oqr.make_rust_tasks(
        LISTING,
        OBJECTS,
        {"files": {}, "default_seconds_per_mutant": 2.0},
        oq.tree_of(str(remote)),
        {"t": 1},
        1,
        0.0,
    )
    log = oq.GitRefLog(remote, "origin", "objq/rust1")
    shared = oq.GitRefLog(remote, "origin", "objq/rust1-shared")
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    ex = oq.Executor(
        [
            sys.executable,
            str(ROOT / "scripts" / "objmutexec_rust.py"),
            "serve",
            "--root",
            ".",
            "--cargo",
            cargo,
        ]
    )
    oq.batch_worker(
        log,
        ts,
        dict(q.POLICY, batch_size=10, batch_weight_seconds=60.0),
        "w1",
        ex,
        None,
        poll=0,
        out=lambda *_: None,
        shared=shared,
    )
    ex.close()
    fin = oq.finalize(log, ts, q.POLICY, oqr.catalogue_doc(LISTING))
    # the StructField mutant also ran in the other tasks of pk/src/lib.rs, but is answered once, by its own task
    assert fin["statuses"] == {"KILLED": 2, "LIVED": 1, "TIMED OUT": 1, "NOT VIABLE": 1}
    # the workflow's worker table reads these from the ready line
    w1 = fin["workers"]["w1"]
    assert w1["timeout_ms"] == 26_000 and "prepare_ms" in w1 and "control_ms" in w1


def test_a_struct_field_mutant_past_the_name_filter_is_run_but_not_answered(fake):
    ids = [c["id"] for c in oqr.catalogue(LISTING)]
    _, _, ans = serve(fake, {"compute": True}, [{"task": "T1", "mutants": [ids[0]]}])
    assert [m["id"] for m in ans["mutants"]] == [ids[0]] and ans["filter_bypassed"] == 1
    # the file filter applies: pk/src/other.rs has no StructField mutant, so none comes in
    _, _, ans = serve(fake, {"compute": True}, [{"task": "T2", "mutants": [ids[3]]}])
    assert [m["id"] for m in ans["mutants"]] == [ids[3]] and ans["filter_bypassed"] == 0


def test_an_unrequested_verdict_of_another_genre_is_an_error(fake):
    ids = [c["id"] for c in oqr.catalogue(LISTING)]
    _, _, ans = serve(
        fake,
        {"compute": True},
        [{"task": "T1", "mutants": [ids[0]]}],
        inject=[LISTING[1]["name"]],
    )
    assert (
        "error" in ans
        and "extra" in ans["error"]
        and "Some(String::new())" in ans["error"]
    )


def test_the_rust_policy_is_the_go_batch_policy_with_one_job():
    go = json.loads((ROOT / "scripts" / "objqueue_policy_batch.json").read_text())
    rust = json.loads(
        (ROOT / "scripts" / "objqueue_policy_batch_rust.json").read_text()
    )
    assert rust.pop("jobs") == 1 and rust.pop("note").startswith(go.pop("note"))
    go.pop("jobs")
    assert rust == go


@pytest.fixture
def remote(tmp_path):
    return q.remote.__wrapped__(tmp_path)


def test_on_real_data_the_task_set_attributes_as_the_evidence_record_does(tmp_path):
    # the cic-canonical fixture of object_model's tests (real cargo llvm-cov, c++filt and cargo-mutants output)
    import shutil

    import object_model as om
    import quality_gate as qg

    fix = ROOT / "tests" / "test_tools" / "fixtures" / "object_model"

    def real(n):
        return json.loads((fix / n).read_text())

    (tmp_path / "cic-canonical/src").mkdir(parents=True)
    shutil.copy(fix / "cic-canonical-lib.rs.txt", tmp_path / "cic-canonical/src/lib.rs")
    listing = real("mutants-cic-canonical.json")
    llvm, names = real("llvm-cov-cic-canonical.json"), real(
        "demangled-cic-canonical.json"
    )
    verdicts = qg.rust_verdicts(real("outcomes-cic-canonical.json"), "fixture")
    _, st = om.rust_objects(llvm, names, str(tmp_path), listing, verdicts)
    objs, _ = om.rust_objects(llvm, names, str(tmp_path), None, None)
    owned = oqr.owners(listing, objs)
    assert sum(1 for o in owned.values() if o) == st["mutants_mapped"] == len(listing)
    ts = oqr.make_rust_tasks(
        listing,
        objs,
        {"files": {}, "default_seconds_per_mutant": 2.0},
        "t",
        {"t": 1},
        1,
        0.0,
    )
    assert sorted(i for t in ts["tasks"] for i in t["expected"]) == sorted(
        ts["catalogue_ids"]
    )
    assert {o for t in ts["tasks"] for o in t["objects"]} == {o["id"] for o in objs}


# --------------------------------------------------------------------------- diff mode (mutation-pr's rule)

COST = {"files": {}, "default_seconds_per_mutant": 2.0}


def sel(rust="true", full="false", in_diff=None, reasons=""):
    plan = {"rust": rust, "rust_full": full, "full_reasons": reasons}
    return oqr.diff_selection("B", "H", plan, in_diff)


def test_a_narrowed_diff_measures_the_in_diff_mutants_of_the_full_catalogue():
    ts = oqr.make_rust_tasks(
        LISTING,
        OBJECTS,
        COST,
        "t",
        {"t": 1},
        1,
        0.0,
        selection=sel(in_diff=[LISTING[0], LISTING[4]]),
    )
    oq.check_taskset(ts)
    assert ts["catalogue_ids"] == sorted(
        c["id"] for c in oqr.catalogue(LISTING)
    )  # every session holds them all
    assert ts["selected_ids"] == sorted(
        [oqr.mutant_id(LISTING[0]), oqr.mutant_id(LISTING[4])]
    )
    assert oq.planned_ids(ts) == ts["selected_ids"]
    assert ts["selection"]["full"] is False and ts["selection"]["base"] == "B"


def test_an_escalated_diff_measures_every_mutant_and_no_rust_change_none():
    full = oqr.make_rust_tasks(
        LISTING,
        OBJECTS,
        COST,
        "t",
        {"t": 1},
        1,
        0.0,
        selection=sel(full="true", reasons="Cargo.lock"),
    )
    assert (
        full["selected_ids"] == full["catalogue_ids"]
        and full["selection"]["reasons"] == "Cargo.lock"
    )
    none = oqr.make_rust_tasks(
        LISTING, OBJECTS, COST, "t", {"t": 1}, 1, 0.0, selection=sel(rust="false")
    )
    oq.check_taskset(none)
    assert none["tasks"] == [] and none["selected_ids"] == []
    # a selection that does not measure Rust measures nothing, whatever ids it carries
    cat = oqr.catalogue(LISTING)
    assert (
        oqr.selected(cat, {"rust": False, "full": False, "ids": [cat[0]["id"]]}) == []
    )


def test_a_selection_the_listings_disagree_on_or_without_its_listing_is_refused():
    stranger = dict(LISTING[0], replacement='Some("x".into())')
    with pytest.raises(mp.PoolError, match="not in the full listing"):
        oqr.make_rust_tasks(
            LISTING,
            OBJECTS,
            COST,
            "t",
            {"t": 1},
            1,
            0.0,
            selection=sel(in_diff=[stranger]),
        )
    with pytest.raises(mp.PoolError, match="needs the --in-diff listing"):
        sel(in_diff=None)
    with pytest.raises(mp.PoolError, match="not a mutation_plan output"):
        sel(rust="")


def test_the_cli_reads_mutation_plans_output_and_plans_the_workers(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(oqr, "objects_from_llvm", lambda *a: OBJECTS)
    monkeypatch.setattr(oq, "tree_of", lambda root: "tree")
    (tmp_path / "list.json").write_text(json.dumps(LISTING))
    (tmp_path / "in-diff.json").write_text(json.dumps([LISTING[3]]))
    (tmp_path / "plan.out").write_text(
        "go=[]\nrust=true\nrust_full=false\nfull_reasons=\n"
    )
    (tmp_path / "llvm.json").write_text("{}")
    (tmp_path / "costs.json").write_text(json.dumps(COST))
    (tmp_path / "tools.json").write_text("{}")
    out, gh, dec = tmp_path / "ts.json", tmp_path / "gh.out", tmp_path / "decision"
    args = [
        "tasks",
        "--rust-list",
        str(tmp_path / "list.json"),
        "--llvm-cov",
        str(tmp_path / "llvm.json"),
    ]
    args += [
        "--costs",
        str(tmp_path / "costs.json"),
        "--tools",
        str(tmp_path / "tools.json"),
    ]
    args += [
        "--out",
        str(out),
        "--catalogue-out",
        str(tmp_path / "cat.json"),
        "--base",
        "B",
        "--head",
        "H",
    ]
    args += [
        "--plan-output",
        str(tmp_path / "plan.out"),
        "--in-diff-list",
        str(tmp_path / "in-diff.json"),
    ]
    args += [
        "--worker-seconds",
        "240",
        "--max-workers",
        "16",
        "--decision",
        str(dec),
        "--github-output",
        str(gh),
    ]
    assert oqr.main(args) == 0
    ts = json.loads(out.read_text())
    assert ts["selected_ids"] == [oqr.mutant_id(LISTING[3])]
    # 2 s of work: the plan measures it alone
    assert (
        dec.read_text() == "work\n"
        and "solo=true" in gh.read_text()
        and "workers=[]" in gh.read_text()
    )
    # over its budget (--max-seconds): not measured here at all, and said so
    gh.write_text("")
    assert oqr.main(args + ["--max-seconds", "1"]) == 0
    assert dec.read_text() == "leave\n" and gh.read_text().splitlines() == [
        "measure=false",
        "solo=false",
        "workers=[]",
    ]


def test_an_empty_in_diff_listing_is_no_mutant_and_a_malformed_one_is_refused(tmp_path):
    # cargo-mutants 27.1.0 prints nothing (exit 0, "No mutants to filter") when the diff reaches no mutant
    (tmp_path / "empty.json").write_text("")
    assert oqr.read_in_diff(str(tmp_path / "empty.json")) == []
    (tmp_path / "one.json").write_text(json.dumps([LISTING[0]]))
    assert oqr.read_in_diff(str(tmp_path / "one.json")) == [LISTING[0]]
    (tmp_path / "bad.json").write_text("{}")
    with pytest.raises(mp.PoolError):
        oqr.read_in_diff(str(tmp_path / "bad.json"))
