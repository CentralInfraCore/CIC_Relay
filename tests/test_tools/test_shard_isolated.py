"""scripts/shard_isolated.py: integrity before and after every unit, and what is refused when it is not proven.

The units run through stand-ins of the sandboxed execution and of the sandbox init (the live sandbox is tested by
test_task_sandbox_live.py); the worktree, the teardown and the checkout checks are the real ones.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import go_shards as g  # noqa: E402
import shard_isolated as si  # noqa: E402

PROVEN = {
    "pidns": "pid:[1]",
    "netns": "net:[2]",
    "mntns": "mnt:[3]",
    "exit": 0,
    "leftovers": [],
    "cgroup_left": None,
    "uid_processes": [],
    "exec_log": "log",
}


def git(repo, *a):
    return subprocess.run(
        ["git", "-C", str(repo), *a], capture_output=True, text=True, check=True
    ).stdout


@pytest.fixture
def world(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "a.go").write_text("package a\n")
    git(repo, "add", ".")
    git(repo, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "c")
    units = [{"pkg": f"./p{i}", "files": None, "runnable": 1} for i in range(3)]
    plan = {
        "digest": "d" * 64,
        "shards": [{"index": 0, "units": units}],
        "ids": [f"./p{i}|x.go|K|1:1" for i in range(3)],
    }
    return {"repo": repo, "plan": plan, "state": tmp_path / "state"}


def init_ok(worker, state, lower, modcache):
    return {"uid": 4242, "gid": 4242, "user": "cirt-" + worker}, []


def execs(behaviour):
    """A stand-in for the sandboxed unit: behaviour[n](ws) runs inside, then a proven report."""
    calls = []

    def run(ws, plan_path, task, env, policy, ids, unit, modcache, lower):
        n = len(calls)
        calls.append(task["unit"]["pkg"])
        rep = dict(PROVEN)
        extra = behaviour.get(n, lambda ws, rep: None)(ws, rep)
        doc = {
            "mutants": [
                {"id": f"{task['unit']['pkg']}|x.go|K|1:1", "status": "KILLED"}
            ],
            "error": None,
        }
        return (None, extra, rep) if isinstance(extra, str) else (doc, None, rep)

    return run, calls


def go(world, behaviour=None, init=init_ok):
    run, calls = execs(behaviour or {})
    rep = si.run_shard_isolated(
        world["plan"],
        Path("plan.json"),
        0,
        2,
        {"env_pass": [], "env_set": {}, "task_timeout_seconds": 60},
        world["repo"],
        world["state"],
        exec_unit=run,
        init=init,
    )
    return rep, calls


def test_every_unit_proven_gives_the_report_of_go_shards(world):
    rep, calls = go(world)
    assert (
        rep["error"] is None
        and len(rep["mutants"]) == 3
        and calls == ["./p0", "./p1", "./p2"]
    )
    assert rep["schema"] == g.REPORT_SCHEMA and rep["shard"] == 0 and rep["shards"] == 1
    assert all(u["problems"] == [] for u in rep["units"])
    assert rep["isolation"]["commit"] == git(world["repo"], "rev-parse", "HEAD").strip()


def test_a_unit_that_changes_the_checkout_is_refused_and_so_is_every_later_one(world):
    def contaminate(ws, rep):
        (world["repo"] / "a.go").write_text("package a // changed by the unit\n")

    rep, calls = go(world, {1: contaminate})
    assert calls == ["./p0", "./p1"]  # p2 never runs
    assert (
        rep["error"].startswith("UNIT_REFUSED ./p1")
        and "INTEGRITY: the checkout changed during the unit" in rep["error"]
    )
    assert rep["isolation"]["not_accepted_after_refusal"] == [
        {"pkg": "./p2", "files": None}
    ]
    with pytest.raises(g.ShardError, match="SHARD_FAILED"):
        g.verify(world["plan"], [("go-shard-0.json", rep)])


def test_a_unit_that_changes_its_worktree_is_refused(world):
    def dirty(ws, rep):
        (ws["wt"] / "a.go").write_text("package a // mutated source left behind\n")

    rep, calls = go(world, {0: dirty})
    assert calls == ["./p0"] and "WORKSPACE_DIRTY" in rep["error"]


def test_a_unit_that_creates_a_git_directory_in_its_worktree_is_refused(world):
    def gitdir(ws, rep):
        (ws["wt"] / ".git").mkdir()

    rep, _ = go(world, {0: gitdir})
    assert "WORKSPACE_DIRTY: the task created .git" in rep["error"]


def test_an_unproven_sandbox_is_refused(world):
    def leftover(ws, rep):
        rep["leftovers"] = ["9 sleep 300"]

    rep, calls = go(world, {1: leftover})
    assert calls == ["./p0", "./p1"] and "PROCESS_LEFTOVER" in rep["error"]


def test_a_failed_unit_fails_the_shard_without_later_units(world):
    rep, calls = go(world, {0: lambda ws, rep: "exec-unit exit 1: boom"})
    assert calls == ["./p0"] and rep["error"].startswith("UNIT_FAILED ./p0")


def test_a_checkout_changed_before_a_unit_is_refused_before_it_runs(world):
    def touch(ws, rep):
        (world["repo"] / "untracked.txt").write_text("x")

    # p0 leaves an untracked file in the checkout: p0 is refused (after), p1 never starts
    rep, calls = go(world, {0: touch})
    assert calls == ["./p0"] and "INTEGRITY" in rep["error"]


def test_an_unproven_sandbox_init_measures_nothing(world):
    rep, calls = go(
        world, init=lambda *a: ({"uid": 1, "gid": 1}, ["the probe found the token"])
    )
    assert calls == [] and rep["error"].startswith("ISOLATION_UNPROVEN: sandbox init")


def test_no_worktree_is_left_after_the_shard(world):
    go(world)
    assert not any((world["state"] / "ws").rglob("a.go"))
    assert "worktree" not in git(world["repo"], "worktree", "list").split("\n", 1)[-1]


def test_a_policy_without_the_unit_keys_is_refused(tmp_path):
    p = tmp_path / "pol.json"
    p.write_text(json.dumps({"env_pass": []}))
    with pytest.raises(si.ui.IsolationError, match="POLICY_INVALID"):
        si.load_unit_policy(str(p))


def test_the_sandboxed_unit_writes_no_bytecode_into_the_worktree(tmp_path, monkeypatch):
    """Smoke 51652881740: every pool unit was refused WORKSPACE_DIRTY for scripts/__pycache__/*.pyc, written by the
    sandboxed interpreter into the worktree under measurement. The argv of the unit, run as built (the worktree's own
    scripts), leaves the worktree byte-identical."""
    import unit_isolation as ui

    seen = {}

    class Built(Exception):
        pass

    def spec(**kw):
        seen.update(kw)
        raise Built

    monkeypatch.setattr(ui.sb, "own_paths", lambda *a, **k: None)
    monkeypatch.setattr(ui.sb, "spec", spec)
    wt = tmp_path / "wt"
    (wt / "scripts").mkdir(parents=True)
    for f in Path(ui.__file__).parent.glob("*.py"):
        (wt / "scripts" / f.name).write_bytes(f.read_bytes())
    plan = tmp_path / "plan.json"
    plan.write_text("{}", encoding="utf-8")
    ws = {"base": tmp_path, "wt": wt, "home": tmp_path, "tmp": tmp_path}
    with pytest.raises(Built):
        ui.exec_unit_sandboxed(
            ws, plan, {}, {}, {"gremlins_workers": 1}, (0, 0), "u", "", tmp_path
        )
    argv = seen["argv"]
    py = argv[argv.index(sys.executable) :]
    assert py[1:3] == ["-I", "-B"]
    before = sorted(p.relative_to(wt) for p in wt.rglob("*"))
    run = subprocess.run(
        py[: py.index("exec-unit") + 1] + ["--help"], capture_output=True, text=True
    )
    assert run.returncode == 0, run.stderr
    assert sorted(p.relative_to(wt) for p in wt.rglob("*")) == before


def _fake_test_binary(seconds, timeout):
    """A child that looks like an orphaned Go test binary: its own -test.timeout on the command line."""
    return subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import time; time.sleep({seconds})",
            f"-test.timeout={timeout}",
        ]
    )


def test_the_test_timeout_of_a_go_test_command_line_is_read():
    import unit_isolation as ui

    assert (
        ui.test_timeout_seconds("x.test -test.paniconexit0 -test.timeout=2.91s") == 2.91
    )
    assert ui.test_timeout_seconds("x.test -test.timeout=1500ms") == 1.5
    assert ui.test_timeout_seconds("x.test -test.timeout=2m") == 120.0
    assert ui.test_timeout_seconds("gremlins unleash") is None


def test_the_drain_waits_for_a_process_that_ends_by_its_own_timeout_and_kills_nothing():
    """#337 run 51661038668 shard 14: gremlins killed `go test` at a mutant's deadline; merkle.test
    (-test.timeout=2.91s) outlived the unit by a moment and the unit was refused PROCESS_LEFTOVER.
    """
    import unit_isolation as ui

    p = _fake_test_binary(1.0, "1.5s")
    out = ui.drain(cap=30, margin=1.0)
    assert out["alive_at_bound"] == []
    (rec,) = [r for r in out["processes"] if str(p.pid) in r["cmd"]]
    assert rec["test_timeout"] == 1.5 and 0.5 < rec["ended_after"] < 2.5
    assert p.poll() == 0  # it ended by itself (exit 0), not by a signal


def test_a_process_alive_past_its_bound_is_left_alive_for_the_leftover_check():
    import unit_isolation as ui

    p = _fake_test_binary(30, "0.2s")
    try:
        out = ui.drain(cap=30, margin=0.3)
        assert any(str(p.pid) in c for c in out["alive_at_bound"])
        assert out["waited_seconds"] < 2
        assert p.poll() is None  # not killed: PID 1 lists it, the unit is refused
    finally:
        p.kill()
        p.wait()


def test_the_orphan_watch_sees_what_go_shards_did_not_start_and_reaps_nothing():
    import time

    import unit_isolation as ui

    p = _fake_test_binary(0.8, "5s")
    with ui.OrphanWatch(interval=0.05) as w:
        time.sleep(0.4)
    s = w.summary()
    assert s["orphans_seen"] >= 1 and s["orphan_seconds"] > 0
    assert any("-test.timeout=5s" in c for c in s["examples"])
    assert p.wait() == 0  # its exit status was still ours to collect


def test_the_drain_reads_the_timeout_past_the_shortened_record():
    """Smoke 51665915126 shard 14: the record keeps 160 characters, and merkle.test's -test.timeout=2.76s was
    cut to "-test.timeout=2.76": the bound fell back to the margin."""
    import unit_isolation as ui

    p = subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import time; time.sleep(0.5)",
            "x" * 200,
            "-test.timeout=1.5s",
        ]
    )
    out = ui.drain(cap=30, margin=1.0)
    p.wait()
    (rec,) = [r for r in out["processes"] if str(p.pid) in r["cmd"]]
    assert len(rec["cmd"]) <= 170 and "-test.timeout" not in rec["cmd"]
    assert rec["test_timeout"] == 1.5


def _entry(cache, action, output, size):
    d = cache / action[:2]
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{action}-a").write_text(f"v1 {action} {output} {size:20d} {1:20d}\n")


def test_the_census_records_what_every_unit_adds_above_the_lower_cache(
    world, tmp_path, monkeypatch
):
    lower = tmp_path / "lower"
    _entry(lower, "aa11", "bb22", 7)

    def init(worker, state, lower_, modcache):
        facts, problems = init_ok(worker, state, lower_, modcache)
        return {**facts, "task_lower": str(lower)}, problems

    def adds(action, output, size, touched=None):
        def b(ws, rep):
            up = ws["base"] / "ov" / "upper"
            _entry(up, action, output, size)
            if touched:  # a lower entry copied up when only its time changed
                _entry(up, touched, "bb22", 7)

        return b

    monkeypatch.setenv(g.CENSUS_ENV, str(tmp_path / "census"))
    rep, _ = go(
        world,
        {0: adds("cc33", "dd44", 3, touched="aa11"), 1: adds("ee55", "ff66", 5)},
        init=init,
    )
    assert rep["error"] is None
    d = tmp_path / "census"
    assert json.loads((d / "s0-lower.json").read_text())["entries"] == {
        "aa11": ["bb22", 7]
    }
    u0 = json.loads((d / "s0-u0000.json").read_text())
    assert (u0["pkg"], u0["new"], u0["copied_up"]) == (
        "./p0",
        {"cc33": ["dd44", 3]},
        1,
    )
    assert json.loads((d / "s0-u0001.json").read_text())["new"] == {"ee55": ["ff66", 5]}
    assert json.loads((d / "s0-u0002.json").read_text())["new"] == {}


def test_without_the_census_nothing_is_written(world, tmp_path, monkeypatch):
    monkeypatch.delenv(g.CENSUS_ENV, raising=False)
    monkeypatch.setattr(g, "cache_census", lambda *a: pytest.fail("no census asked"))
    assert go(world)[0]["error"] is None
