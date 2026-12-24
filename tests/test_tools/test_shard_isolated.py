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
