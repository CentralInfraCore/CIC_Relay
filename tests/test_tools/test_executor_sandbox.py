"""Tests of scripts/executor_sandbox.py and the sandboxed executor of scripts/object_queue.py.

No sudo here: task_sandbox.run is replaced by a run of the same command line without namespaces (the FIFOs, the shell
wrapper, the worktree, the per-task checks and the teardown are the real ones). The sandbox itself is proven by the
live controls of #337 (test_task_sandbox_live.py, sandbox-selftest.yml) on GitHub runners.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

import executor_sandbox as xs  # noqa: E402
import mutation_pool as mp  # noqa: E402
import object_queue as oq  # noqa: E402

from .test_object_queue import (  # noqa: E402
    CATALOGUE,
    FAKE_OBJMUTEXEC,
    POLICY,
    SRC,
    git,
    taskset,
)

DIRTY = r"""
import os
if os.environ.get("FAKE_DIRTY"):
    open("left-behind.txt", "w").write("x")
"""


@pytest.fixture
def remote(tmp_path):
    """A bare remote and a clone holding one commit with p/f.go (as test_object_queue's)."""
    bare = tmp_path / "remote.git"
    git("init", "-q", "--bare", str(bare))
    work = tmp_path / "work"
    git("init", "-q", str(work))
    (work / "p").mkdir()
    (work / "p" / "f.go").write_text(SRC)
    git("add", ".", cwd=work)
    git(
        "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x", cwd=work
    )
    git("remote", "add", "origin", str(bare), cwd=work)
    return work


@pytest.fixture
def sandbox(monkeypatch):
    """task_sandbox without root: run the spec's command as this user; no chown; a controllable process list."""
    procs: dict[str, list[str]] = {"extra": []}
    reports: list[dict] = []

    def run(spec, unit, spec_path, timeout):
        r = subprocess.run(spec["argv"], env=spec["env"], cwd=spec["cwd"], check=False)
        rep = {
            "exit": r.returncode,
            "pidns": "pid:[1]",
            "netns": "net:[1]",
            "mntns": "mnt:[1]",
            "cgroup": "0::/x",
            "leftovers": [],
            "unit": unit,
        }
        reports.append(rep)
        return rep

    monkeypatch.setattr(xs.sb, "run", run)
    owned: list[str] = []
    monkeypatch.setattr(xs.sb, "own_paths", lambda paths, *a, **k: owned.extend(paths))
    monkeypatch.setattr(xs.sb, "release", lambda *a, **k: None)
    monkeypatch.setattr(xs.sb, "processes_of", lambda uid: list(procs["extra"]))
    return {"procs": procs, "reports": reports, "owned": owned}


def init_ok(worker, state_dir, lower, modcache):
    """unit_isolation.sandbox_init's answer for a clean probe."""
    lower.mkdir(parents=True, exist_ok=True)
    return {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "task_lower": str(lower),
        "probe": {"uid": 1},
    }, []


def executor(remote, tmp_path, ids, init=init_ok, env=None):
    """A sandboxed fake objmutexec over the checkout `remote`."""
    fake = tmp_path / "objmutexec.py"
    fake.write_text(
        DIRTY + FAKE_OBJMUTEXEC.replace("import json, sys", "import json, sys", 1)
    )
    commit = subprocess.run(
        ["git", "-C", str(remote), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    return oq.SandboxedExecutor(
        [sys.executable, str(fake), json.dumps(ids)],
        worker="w1",
        repo=remote,
        commit=commit,
        state_dir=tmp_path / "state",
        env={"PATH": os.environ["PATH"], **(env or {})},
        ro=[],
        lower=tmp_path / "lower",
        modcache="/usr",
        cache_env="GOCACHE",
        timeout=60,
        init=init,
    )


def test_a_clean_sandboxed_session_is_recorded_and_finalize_accepts_it(
    remote, tmp_path, sandbox
):
    ts = oq.with_isolation(taskset(remote), "sandbox")
    oq.check_taskset(ts)
    log = oq.GitRefLog(remote, "origin", "objq/sbx1")
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    ex = executor(remote, tmp_path, ts["catalogue_ids"])
    ex.setup(None)
    acct = oq.worker(log, ts, POLICY, "w1", ex)
    assert acct["tasks"] == len(ts["tasks"])
    assert oq.end_session(log, ex, "w1") == []
    log.refresh()
    rec = log.one("sessions/w1.json")
    assert rec["isolation"] == "sandbox" and rec["problems"] == []
    assert rec["sandbox"]["netns"] == "net:[1]"
    final = oq.finalize(log, ts, POLICY, CATALOGUE)
    assert len(final["mutants"]) == len(ts["catalogue_ids"])
    # the workspace of the session is gone, its worktree pruned
    assert not (tmp_path / "state" / "session" / "w1").exists()
    wts = subprocess.run(
        ["git", "-C", str(remote), "worktree", "list"], capture_output=True, text=True
    ).stdout
    assert len(wts.strip().splitlines()) == 1  # the checkout only


def test_a_process_left_by_a_task_refuses_the_task_and_quarantines_the_session(
    remote, tmp_path, sandbox
):
    ts = oq.with_isolation(taskset(remote), "sandbox")
    log = oq.GitRefLog(remote, "origin", "objq/sbx2")
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    ex = executor(remote, tmp_path, ts["catalogue_ids"])
    ex.setup(None)
    left = subprocess.Popen(["sleep", "1000"])  # a live process the next task "leaves"
    sandbox["procs"]["extra"] = [f"{left.pid}: sleep 1000"]
    task = ts["tasks"][0]
    resp = ex.measure(task["task_id"], task["expected"])
    assert resp["error"].startswith("ISOLATION: PROCESS_LEFTOVER")
    with pytest.raises(mp.PoolError, match="quarantined"):
        ex.measure(task["task_id"], task["expected"])
    left.kill()
    left.wait()
    sandbox["procs"]["extra"] = []
    problems = oq.end_session(log, ex, "w1")
    assert problems and problems[0].startswith("QUARANTINED: PROCESS_LEFTOVER")
    log.refresh()
    assert log.one("sessions/w1.json")["problems"] == problems


def test_a_task_that_changes_the_worktree_is_refused(remote, tmp_path, sandbox):
    ts = taskset(remote)
    ex = executor(remote, tmp_path, ts["catalogue_ids"], env={"FAKE_DIRTY": "1"})
    ex.setup(None)
    task = ts["tasks"][0]
    resp = ex.measure(task["task_id"], task["expected"])
    assert "WORKSPACE_DIRTY" in resp["error"] and "left-behind.txt" in resp["error"]
    log = oq.GitRefLog(remote, "origin", "objq/sbx3")
    problems = oq.end_session(log, ex, "w1")
    assert any("WORKSPACE_DIRTY" in p for p in problems)  # the teardown sees it too


def test_finalize_refuses_a_sandboxed_task_set_without_clean_session_records(
    remote, tmp_path
):
    ts = oq.with_isolation(taskset(remote), "sandbox")
    log = oq.GitRefLog(remote, "origin", "objq/sbx4")
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    fake = tmp_path / "objmutexec.py"
    fake.write_text(FAKE_OBJMUTEXEC)
    ex = oq.Executor([sys.executable, str(fake), json.dumps(ts["catalogue_ids"])])
    ex.setup(None)
    oq.worker(log, ts, POLICY, "w1", ex)  # measured outside any sandbox
    ex.close()
    with pytest.raises(mp.PoolError, match="no sandboxed session record"):
        oq.finalize(log, ts, POLICY, CATALOGUE)
    log.write_once(
        "sessions/w1.json",
        {
            "kind": "session",
            "isolation": "sandbox",
            "problems": ["PROCESS_LEFTOVER: x"],
        },
    )
    with pytest.raises(mp.PoolError, match="session problems"):
        oq.finalize(log, ts, POLICY, CATALOGUE)
    # the same results under a task set without isolation: accepted (the record is not asked for)
    plain = taskset(remote)
    log2 = oq.GitRefLog(remote, "origin", "objq/sbx5")
    log2.write_once("taskset.json", {"kind": "taskset", "taskset": plain})
    ex = oq.Executor([sys.executable, str(fake), json.dumps(plain["catalogue_ids"])])
    ex.setup(None)
    oq.worker(log2, plain, POLICY, "w1", ex)
    ex.close()
    assert oq.finalize(log2, plain, POLICY, CATALOGUE)["mutants"]


def test_a_probe_that_finds_anything_claims_nothing(remote, tmp_path, sandbox):
    def init_bad(worker, state_dir, lower, modcache):
        return {"uid": 1, "gid": 1}, ["the token is readable inside"]

    with pytest.raises(mp.PoolError, match="sandbox probe"):
        executor(remote, tmp_path, [], init=init_bad)
    assert sandbox["reports"] == []  # no session started


def test_an_executor_that_dies_before_its_fifos_is_refused(remote, tmp_path, sandbox):
    def run_dead(spec, unit, spec_path, timeout):
        return {"setup_error": "mount: denied"}

    xs.sb.run = run_dead  # the fixture's monkeypatch restores it
    with pytest.raises(mp.PoolError, match="never opened its stdin: mount: denied"):
        executor(remote, tmp_path, [])


def test_with_isolation_binds_it_into_the_plan_digest(remote):
    ts = taskset(remote)
    assert oq.with_isolation(ts, "process") is ts
    sbx = oq.with_isolation(ts, "sandbox")
    assert sbx["isolation"] == "sandbox" and sbx["plan_digest"] != ts["plan_digest"]
    oq.check_taskset(sbx)
    forged = dict(ts, isolation="sandbox")  # added after the digest: not intact
    with pytest.raises(mp.PoolError):
        oq.check_taskset(forged)


def test_the_pipes_stay_the_workers_the_task_user_reads_requests_and_writes_answers(
    remote, tmp_path, sandbox
):
    ts = taskset(remote)
    ex = executor(remote, tmp_path, ts["catalogue_ids"])
    io = tmp_path / "state" / "session" / "w1" / "io"
    assert not any(p.startswith(str(io)) for p in sandbox["owned"])
    modes = {
        f: oct((io / f).stat().st_mode & 0o777) for f in ("req", "resp", "exec.log")
    }
    assert modes == {"req": "0o644", "resp": "0o622", "exec.log": "0o622"}
    ex.close()


def test_an_executor_that_ends_before_its_prepared_line_is_refused_with_its_stderr(
    remote, tmp_path, sandbox
):
    fake = tmp_path / "dies.py"
    fake.write_text(
        "import sys\nsys.stderr.write('error: no such toolchain\\n')\nsys.exit(1)\n"
    )
    commit = subprocess.run(
        ["git", "-C", str(remote), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    with pytest.raises(mp.PoolError, match="before it was prepared.*no such toolchain"):
        oq.SandboxedExecutor(
            [sys.executable, str(fake)],
            worker="w1",
            repo=remote,
            commit=commit,
            state_dir=tmp_path / "state",
            env={"PATH": os.environ["PATH"]},
            ro=[],
            lower=tmp_path / "lower",
            modcache="/usr",
            cache_env="GOCACHE",
            timeout=60,
            init=init_ok,
        )


def test_an_exited_orphan_a_zombie_is_not_a_leftover_and_is_counted(
    remote, tmp_path, sandbox
):
    # the rule of #337: a zombie has exited. In a session the sandbox's PID 1 does not reap a test's orphans until
    # the end, so they stay zombies (fork run 51861254381 quarantined its sessions on 24 of them)
    ts = taskset(remote)
    log = oq.GitRefLog(remote, "origin", "objq/sbx6")
    ex = executor(remote, tmp_path, ts["catalogue_ids"])
    ex.setup(None)
    z = subprocess.Popen(["true"])  # exits; not waited for: a zombie of this process
    deadline = time.monotonic() + 10
    while Path(f"/proc/{z.pid}/stat").read_text().split(") ")[1][0] != "Z":
        assert time.monotonic() < deadline
        time.sleep(0.05)
    sandbox["procs"]["extra"] = [f"{z.pid}: "]
    task = ts["tasks"][0]
    resp = ex.measure(task["task_id"], task["expected"])
    assert "error" not in resp
    z.wait()
    sandbox["procs"]["extra"] = []
    assert oq.end_session(log, ex, "w1") == []
    log.refresh()
    assert log.one("sessions/w1.json")["zombies_seen"] == 1
