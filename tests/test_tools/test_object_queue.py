"""Tests of scripts/object_queue.py: the log on git refs (against a real bare remote), the object task set, the worker
loop with a fake executor, fencing and the final check."""

import base64
import json
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import mutation_pool as mp  # noqa: E402
import object_queue as oq  # noqa: E402

POLICY = {
    "lease_seconds": 100,
    "heartbeat_seconds": 1000,
    "max_attempts": 3,
    "affinity": False,
}
SRC = "package p\n\nfunc A() {\n\tx := 1\n\ty := 2\n}\n\nfunc B() {\n\tz := 3\n}\n\nfunc C() {\n\tw := 4\n}\n"
INV = {
    "files": [
        {
            "file": "p/f.go",
            "funcs": [
                {
                    "kind": "func",
                    "name": "A",
                    "start": {"line": 3, "col": 1},
                    "end": {"line": 6, "col": 2},
                },
                {
                    "kind": "func",
                    "name": "B",
                    "start": {"line": 8, "col": 1},
                    "end": {"line": 10, "col": 2},
                },
                {
                    "kind": "func",
                    "name": "C",
                    "start": {"line": 12, "col": 1},
                    "end": {"line": 14, "col": 2},
                },
            ],
        }
    ]
}


def git(*args: str, cwd: Path | None = None) -> str:
    """git, checked."""
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout


def mid(n: int) -> str:
    """A 64-hex mutant id."""
    return f"{n:064x}"


def mutant(n: int, text: str) -> dict:
    """A catalogue entry whose span is the first occurrence of text."""
    start = SRC.encode().index(text.encode())
    return {
        "id": mid(n),
        "path": "p/f.go",
        "package": "mod/p",
        "start_byte": start,
        "end_byte": start + len(text),
    }


CATALOGUE = {
    "document_type": "go-mutants/catalog",
    "mutants": [
        mutant(1, "x := 1"),
        mutant(2, "y := 2"),
        mutant(3, "z := 3"),
        mutant(4, "w := 4"),
        mutant(5, "}\n\nfunc B"),
    ],
}


@pytest.fixture
def remote(tmp_path):
    """A bare remote and a clone holding one commit with p/f.go."""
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


def other_clone(remote: Path, name: str) -> Path:
    """A second clone of the remote's objects, as another runner."""
    c = remote.parent / name
    git("init", "-q", str(c))
    git("remote", "add", "origin", str(remote.parent / "remote.git"), cwd=c)
    return c


class Clock:
    """An injected wall clock."""

    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_a_record_is_created_once_and_read_back_from_another_clone(remote):
    a = oq.GitRefLog(remote, "origin", "objq/run1")
    b = oq.GitRefLog(other_clone(remote, "b"), "origin", "objq/run1")
    assert a.write_once("claims/t/000001.json", {"kind": "claim", "worker": "a"})
    assert not b.write_once(
        "claims/t/000001.json", {"kind": "claim", "worker": "b"}
    )  # create-only on the server
    b.refresh()
    assert b.one("claims/t/000001.json")["worker"] == "a"
    assert set(b.records("claims/t")) == {"000001.json"}
    assert b.records("claims") == {}  # only direct children
    assert b.write_once("claims/t/000002.json", {"kind": "claim", "worker": "b"})
    a.refresh()
    assert sorted(a.records("claims/t")) == ["000001.json", "000002.json"]


def test_a_record_with_a_wrong_digest_is_ignored(remote):
    log = oq.GitRefLog(remote, "origin", "objq/run2")
    blob = (
        subprocess.run(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=remote,
            input=b'{"kind":"claim","digest":"sha256:00"}',
            capture_output=True,
            check=True,
        )
        .stdout.decode()
        .strip()
    )
    git(
        "push",
        "-q",
        "origin",
        f"{blob}:refs/objq/run2/claims/t/000001.json",
        cwd=remote,
    )
    log.refresh()
    assert log.one("claims/t/000001.json") is None
    assert log.corrupt == ["claims/t/000001.json"]


def test_delete_all_removes_the_namespace_only(remote):
    log = oq.GitRefLog(remote, "origin", "objq/run3")
    keep = oq.GitRefLog(remote, "origin", "objq/other")
    log.write_once("a.json", {"kind": "x"})
    log.write_once("b/c.json", {"kind": "x"})
    keep.write_once("a.json", {"kind": "x"})
    assert log.delete_all() == 2
    assert "refs/objq/other/a.json" in git("ls-remote", "origin", cwd=remote)
    assert "run3" not in git("ls-remote", "origin", cwd=remote)


def taskset(remote: Path, min_task_seconds: float = 0.0) -> dict:
    """The task set of CATALOGUE over INV."""
    cost = {
        "files": {"p/f.go": {"mutants": 1, "seconds_per_mutant": 10.0}},
        "default_seconds_per_mutant": 1.0,
    }
    return oq.make_tasks(
        CATALOGUE,
        INV,
        "mod",
        str(remote),
        cost,
        oq.tree_of(str(remote)),
        {"t": 1},
        1,
        min_task_seconds,
    )


def test_tasks_are_whole_objects_and_partition_the_catalogue(remote):
    ts = taskset(remote)
    objs = sorted(o for t in ts["tasks"] for o in t["objects"])
    # mutant 5 spans the end of A and the head of B: in no single object, so a task of the file's unattributed mutants
    assert objs == ["go:mod/p.A", "go:mod/p.B", "go:mod/p.C", "unattributed:p/f.go"]
    a = next(t for t in ts["tasks"] if t["objects"] == ["go:mod/p.A"])
    assert a["expected"] == [mid(1), mid(2)] and a["cost"] == 20.0
    assert ts["tasks"][0]["objects"] == ["go:mod/p.A"]  # the dearest first
    oq.check_taskset(ts)
    bundled = taskset(remote, min_task_seconds=100.0)
    assert (
        len(bundled["tasks"]) == 1 and len(bundled["tasks"][0]["objects"]) == 4
    )  # small objects of a file bundled
    oq.check_taskset(bundled)
    ts["tasks"][0]["expected"].pop()
    with pytest.raises(mp.PoolError) as e:
        oq.check_taskset(ts)
    assert e.value.code == "TASKSET"


class FakeExecutor:
    """Answers like objmutexec: every mutant KILLED except id 3 LIVED; can fail the first n requests."""

    def __init__(self, ids: list[str], fail_first: int = 0, prepared: str = "P1"):
        self.prepared = {
            "schema": "objmutexec-prepared/1",
            "prepared_digest": prepared,
            "mutants": [{"id": i} for i in ids],
        }
        self.ready: dict = {}
        self.setups: list = []
        self.fail_first = fail_first
        self.requests: list[str] = []

    def setup(self, shared):
        self.setups.append(shared)
        self.ready = {
            "schema": "objmutexec-ready/2",
            "prepare_ms": 1,
            "shared_from_another_session": bool(shared),
        }
        if not shared:
            self.ready["shared"] = {
                "prepared_digest": self.prepared["prepared_digest"],
                "tests": [],
                "covering": {},
                "timeout_ms": 1,
            }
        return self.ready

    # the covering map's controls split over the workers (shared_setup_split)
    control_ns = {
        "m/p": 3_000_000_000,
        "m/q": 4_000_000_000,
        "m/r": 1_000_000_123,
        "m/z": 2_000_000_000,
    }
    failing: set = {
        "m/z"
    }  # a package with tests that covers nothing and does not pass unmutated

    covering_delay = 0.0  # seconds the covering map takes

    def covering_only(self):
        time.sleep(self.covering_delay)
        self.setups.append("covering")
        return {
            "schema": "objmutexec-covering/1",
            "shared": {
                "prepared_digest": self.prepared["prepared_digest"],
                "tests": [],
                "covering": {},
                "timeout_ms": 0,
            },
            "packages": ["m/p", "m/q", "m/r"],  # m/z has tests but covers nothing
            "covering_ms": 5,
        }

    def control(self, package):
        self.setups.append(("control", package))
        bad = package in self.failing
        return {
            "schema": "objmutexec-control/2",
            "package": package,
            "passed": not bad,
            "exit_code": 1 if bad else 0,
            "second_ns": 0 if bad else self.control_ns[package],
        }

    def measure(self, task: str, ids: list[str]) -> dict:
        self.requests.append(task)
        if self.fail_first > 0:
            self.fail_first -= 1
            return {"task": task, "error": "go-mutants could not decide"}
        return {
            "task": task,
            "mutants": [
                {
                    "id": i,
                    "status": "LIVED" if i == mid(3) else "KILLED",
                    "duration_ms": 5,
                    # mid(3) timed out once and lived on the longer second run (objmutexec exec)
                    **(
                        {
                            "retimed": True,
                            "attempts": [
                                {
                                    "package": "m/p",
                                    "timeout_ms": 10,
                                    "outcome": "timed_out",
                                    "duration_ms": 10,
                                },
                                {
                                    "package": "m/p",
                                    "timeout_ms": 20,
                                    "outcome": "survived",
                                    "duration_ms": 12,
                                },
                            ],
                        }
                        if i == mid(3)
                        else {}
                    ),
                }
                for i in ids
            ],
        }


def test_two_workers_measure_every_task_once_and_finalize_accepts(remote):
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    a = oq.GitRefLog(remote, "origin", "objq/run4")
    b = oq.GitRefLog(other_clone(remote, "b"), "origin", "objq/run4")
    acct_a = oq.worker(
        a,
        ts,
        POLICY,
        "w1",
        FakeExecutor(ids, fail_first=1),
        poll=0,
        out=lambda *_: None,
    )
    acct_b = oq.worker(
        b, ts, POLICY, "w2", FakeExecutor(ids), poll=0, out=lambda *_: None
    )
    assert acct_a["tasks"] == len(
        ts["tasks"]
    )  # its failed first attempt is not counted
    assert acct_b["tasks"] == 0  # everything was final when it came
    final = oq.finalize(b, ts, POLICY, CATALOGUE)
    assert [m["id"] for m in final["mutants"]] == ids
    assert final["statuses"] == {"KILLED": 4, "LIVED": 1}
    assert final["epochs"] == {
        "1": len(ts["tasks"]) - 1,
        "2": 1,
    }  # the failed first attempt was claimed again
    assert set(final["workers"]) == {"w1", "w2"}
    by = {m["id"]: m for m in final["mutants"]}
    assert by[mid(3)]["outcome"] == "survived" and by[mid(1)]["outcome"] == "killed"
    assert by[mid(3)]["retimed"] and not by[mid(1)]["retimed"]
    assert final["retimed"] == {"LIVED": 1}
    assert [a["outcome"] for a in by[mid(3)]["attempts"]] == ["timed_out", "survived"]
    assert "attempts" not in by[mid(1)]


def test_a_worker_refuses_a_session_of_another_catalogue(remote):
    ts = taskset(remote)
    log = oq.GitRefLog(remote, "origin", "objq/run5")
    with pytest.raises(mp.PoolError) as e:
        oq.worker(
            log,
            ts,
            POLICY,
            "w1",
            FakeExecutor(ts["catalogue_ids"][:-1]),
            poll=0,
            out=lambda *_: None,
        )
    assert e.value.code == "CATALOGUE_DRIFT"


def test_finalize_refuses_while_a_task_is_not_done(remote):
    ts = taskset(remote)
    log = oq.GitRefLog(remote, "origin", "objq/run6")
    log.refresh()
    assert mp.claim(log, ts, POLICY, "w1") is not None
    with pytest.raises(mp.PoolError) as e:
        oq.finalize(log, ts, POLICY, CATALOGUE)
    assert e.value.code == "NOT_DONE"
    other = dict(CATALOGUE, mutants=CATALOGUE["mutants"][:-1])
    with pytest.raises(mp.PoolError) as e:
        oq.finalize(log, ts, POLICY, other)
    assert e.value.code == "CATALOGUE"


def test_a_late_result_of_a_fenced_epoch_is_not_accepted(remote):
    ts = taskset(remote)
    clock = Clock()
    slow = oq.GitRefLog(remote, "origin", "objq/run7", clock=clock)
    slow.refresh()
    task, epoch = mp.claim(slow, ts, POLICY, "slow")
    assert epoch == 1
    clock.t += POLICY["lease_seconds"] + 1  # the slow worker's lease runs out
    fast = oq.GitRefLog(other_clone(remote, "b"), "origin", "objq/run7", clock=clock)
    oq.worker(
        fast,
        ts,
        POLICY,
        "fast",
        FakeExecutor(ts["catalogue_ids"]),
        poll=0,
        out=lambda *_: None,
    )
    tid = mp.plain(task["task_id"])
    # the slow worker's result of epoch 1 arrives late, with other verdicts
    slow.write_once(
        f"results/{tid}/{mp.epoch_name(1)}",
        {
            "kind": "result",
            "plan_digest": ts["plan_digest"],
            "task_id": task["task_id"],
            "epoch": 1,
            "input_merkle_hash": task["input_merkle_hash"],
            "worker": "slow",
            "mutants": [{"id": i, "status": "LIVED"} for i in task["expected"]],
        },
    )
    slow.write_once(
        f"cleanup/{tid}/{mp.epoch_name(1)}",
        {"kind": "cleanup", "ok": True, "problems": []},
    )
    final = oq.finalize(fast, ts, POLICY, CATALOGUE)
    assert {m["worker"] for m in final["mutants"]} == {"fast"}
    assert final["statuses"] == {"KILLED": 4, "LIVED": 1}


def test_main_tasks_publish_and_a_second_publish_is_refused(remote, tmp_path, capsys):
    (tmp_path / "cat.json").write_text(json.dumps(CATALOGUE))
    (tmp_path / "inv.json").write_text(json.dumps(INV))
    (tmp_path / "costs.json").write_text(
        json.dumps({"files": {}, "default_seconds_per_mutant": 1.0})
    )
    (tmp_path / "tools.json").write_text(json.dumps({"go-mutants": "v"}))
    args = [
        "tasks",
        "--catalogue",
        str(tmp_path / "cat.json"),
        "--inventory",
        str(tmp_path / "inv.json"),
        "--module",
        "mod",
    ]
    args += [
        "--root",
        str(remote),
        "--costs",
        str(tmp_path / "costs.json"),
        "--tools",
        str(tmp_path / "tools.json"),
    ]
    assert oq.main(args + ["--out", str(tmp_path / "ts.json")]) == 0
    pub = [
        "publish",
        "--repo",
        str(remote),
        "--namespace",
        "objq/run8",
        "--taskset",
        str(tmp_path / "ts.json"),
    ]
    assert oq.main(pub) == 0
    assert oq.main(pub) == 2
    assert "REFUSED TASKSET" in capsys.readouterr().err
    assert oq.main(["cleanup", "--repo", str(remote), "--namespace", "objq/run8"]) == 0


def test_publish_if_absent_accepts_the_same_task_set_and_refuses_another(
    remote, tmp_path, capsys
):
    ts = taskset(remote)
    (tmp_path / "ts.json").write_text(json.dumps(ts))
    other = {k: v for k, v in ts.items() if k != "plan_digest"}
    other["tree"] = "another tree"  # intact, but another plan
    other["plan_digest"] = mp.digest(other)
    (tmp_path / "other.json").write_text(json.dumps(other))
    pub = ["publish", "--repo", str(remote), "--namespace", "objq/run9", "--if-absent"]
    assert oq.main(pub + ["--taskset", str(tmp_path / "ts.json")]) == 0
    assert oq.main(pub + ["--taskset", str(tmp_path / "ts.json")]) == 0
    assert "the same task set is already published" in capsys.readouterr().out
    assert oq.main(pub + ["--taskset", str(tmp_path / "other.json")]) == 2
    assert "another task set is already published" in capsys.readouterr().err


def test_the_token_leaves_the_environment_and_reaches_only_the_queues_git():
    env = {"OBJQ_GIT_TOKEN": "tok", "KEEP": "1"}
    auth = oq.take_git_auth(env)
    assert env == {"KEEP": "1"}  # no executor started after this inherits it
    assert auth["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    basic = base64.b64encode(b"x-access-token:tok").decode()
    assert auth["GIT_CONFIG_VALUE_0"] == f"AUTHORIZATION: basic {basic}"
    assert oq.take_git_auth({}) == {}


def test_a_log_gives_its_auth_to_its_own_git_calls_only(remote, monkeypatch):
    seen = []
    real = subprocess.run

    def run(argv, **kw):
        seen.append(kw.get("env"))
        return real(argv, **kw)

    monkeypatch.setattr(oq.subprocess, "run", run)
    with_auth = oq.GitRefLog(remote, "origin", "objq/a1", auth={"GIT_X": "1"})
    with_auth.write_once("r.json", {"kind": "x"})
    assert seen and all(e is not None and e["GIT_X"] == "1" for e in seen)
    seen.clear()
    oq.GitRefLog(remote, "origin", "objq/a2").write_once("r.json", {"kind": "x"})
    assert seen and all(e is None for e in seen)
    assert "GIT_X" not in os.environ


def test_main_takes_the_token_out_before_anything_runs(remote, monkeypatch):
    monkeypatch.setenv("OBJQ_GIT_TOKEN", "tok")
    assert oq.main(["cleanup", "--repo", str(remote), "--namespace", "objq/run10"]) == 0
    assert "OBJQ_GIT_TOKEN" not in os.environ


def test_one_worker_computes_the_covering_map_and_the_others_take_it(remote):
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    shared_a = oq.GitRefLog(remote, "origin", "objq/run9-shared")
    shared_b = oq.GitRefLog(other_clone(remote, "b"), "origin", "objq/run9-shared")
    a, b = FakeExecutor(ids), FakeExecutor(ids)
    assert (
        oq.shared_setup(shared_a, a, "w1", 0, out=lambda *_: None) is None
    )  # the first computes it...
    assert a.setups == [None] and a.ready["shared"]["prepared_digest"] == "P1"
    got = oq.shared_setup(
        shared_b, b, "w2", 30, out=lambda *_: None
    )  # ...the second takes it
    assert got == a.ready["shared"]
    other = FakeExecutor(
        ids, prepared="P2"
    )  # another prepared session finds none, claims and computes its own
    assert oq.shared_setup(
        shared_b, other, "w3", 0, out=lambda *_: None
    ) is None and other.setups == [None]
    late = FakeExecutor(ids, prepared="P3")
    shared_b.write_once(
        "P3/claim.json", {"kind": "covering-claim", "worker": "gone"}
    )  # its computer never publishes
    assert (
        oq.shared_setup(shared_b, late, "w4", 0, out=lambda *_: None) is None
        and late.setups == []
    )


def test_the_timeout_rule_is_objmutexecs():
    assert oq.control_timeout_ms([3_000_000_000, 4_000_000_000]) == 20_000
    assert oq.control_timeout_ms([1_000_000_000]) == 10_000  # at least 10 s
    assert oq.control_timeout_ms([]) == 10_000
    assert (
        oq.control_timeout_ms([2_500_000_401]) == 12_500
    )  # whole milliseconds, truncated like Go's


WITH_TESTS = [
    "m/p",
    "m/q",
    "m/r",
    "m/z",
]  # every covering package (p, q, r) and one that covers nothing (z)


def split_run(remote, ns, names, absent=(), wait=30.0, failing=None, gone_chunks=()):
    """shared_setup_split of every worker in names at once (absent: present, but never runs); {name: (map, setups)}."""
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    logs = {
        n: oq.GitRefLog(other_clone(remote, n), "origin", ns)
        for n in list(names) + list(absent)
    }
    for n in list(names) + list(
        absent
    ):  # every worker announces itself before the map is dealt
        logs[n].write_once(f"P1/present/{n}.json", {"kind": "present", "worker": n})
    for i in gone_chunks:  # claimed by a worker that dies before it publishes them
        logs[names[0]].write_once(
            f"P1/control-claim/{i}.json",
            {"kind": "control-claim", "worker": "gone", "chunk": i},
        )
    exs = {n: FakeExecutor(ids) for n in names}
    for e in exs.values():
        if failing is not None:
            e.failing = failing
    exs[names[0]].covering_delay = (
        3.0  # the others claim the chunks while the first computes the map
    )
    got: dict = {}

    def run(n):
        try:
            got[n] = oq.shared_setup_split(
                logs[n],
                exs[n],
                n,
                wait,
                out=lambda *_: None,
                packages=lambda: WITH_TESTS,
            )
        except mp.PoolError as e:
            got[n] = e

    first = threading.Thread(target=run, args=(names[0],))
    first.start()
    time.sleep(0.5)  # the first claims the covering map
    rest = [threading.Thread(target=run, args=(n,)) for n in names[1:]]
    for t in rest:
        t.start()
    for t in [first, *rest]:
        t.join(120)
    return {n: (got.get(n), exs[n].setups) for n in names}


def test_the_controls_are_split_over_the_workers_and_all_get_the_same_timeout(remote):
    res = split_run(remote, "objq/split1", ["w1", "w2", "w3"])
    maps = [m for m, _ in res.values()]
    assert all(m == maps[0] for m in maps) and maps[0]["timeout_ms"] == 20_000
    # w1 computed the covering map and ran no control (the others claimed every chunk meanwhile); every package with
    # tests ran once
    assert [n for n, (_, s) in res.items() if "covering" in s] == ["w1"]
    assert not any(isinstance(x, tuple) for x in res["w1"][1])
    ran = [x[1] for _, s in res.values() for x in s if isinstance(x, tuple)]
    assert (
        sorted(ran) == WITH_TESTS
    )  # m/z covers nothing and fails: run, and ignored like before


def test_a_worker_alone_runs_every_control_after_its_map(remote):
    res = split_run(remote, "objq/split4", ["w1"])
    m, setups = res["w1"]
    assert m["timeout_ms"] == 20_000 and setups[0] == "covering"
    assert sorted(x[1] for x in setups if isinstance(x, tuple)) == WITH_TESTS


def test_a_covering_package_that_does_not_pass_is_refused(remote):
    res = split_run(remote, "objq/split3", ["w1", "w2"], failing={"m/q"})
    assert all(
        isinstance(m, mp.PoolError) and m.code == "CONTROL" and "m/q" in str(m)
        for m, _ in res.values()
    ), res


def test_the_controls_of_a_worker_that_never_comes_are_run_by_the_others(remote):
    # chunk 0 (m/p, m/q, m/r) was claimed by a worker that died; the waiting workers run it themselves
    res = split_run(remote, "objq/split2", ["w1", "w2"], wait=5.0, gone_chunks=[0])
    maps = [m for m, _ in res.values()]
    assert all(m == maps[0] for m in maps) and maps[0]["timeout_ms"] == 20_000, res
    ran = {x[1] for _, s in res.values() for x in s if isinstance(x, tuple)}
    assert {"m/p", "m/q", "m/r"} <= ran


def test_test_packages_lists_the_packages_with_tests(tmp_path):
    (tmp_path / "go.mod").write_text("module ex\n\ngo 1.26\n")
    for d, files in {
        "a": ["a.go", "a_test.go"],
        "b": ["b.go"],
        "c": ["c.go", "x_test.go"],
    }.items():
        (tmp_path / d).mkdir()
        for f in files:
            pkg = "c_test" if f == "x_test.go" else d
            (tmp_path / d / f).write_text(f"package {pkg}\n")
    if subprocess.run(["go", "version"], capture_output=True).returncode:
        pytest.skip("no go")
    assert oq.test_packages(str(tmp_path)) == ["ex/a", "ex/c"]


def test_the_worker_sets_up_once_with_the_shared_map(remote):
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    log = oq.GitRefLog(remote, "origin", "objq/run10")
    shared = oq.GitRefLog(remote, "origin", "objq/run10-shared")
    first, second = FakeExecutor(ids), FakeExecutor(ids)
    oq.worker(log, ts, POLICY, "w1", first, poll=0, out=lambda *_: None, shared=shared)
    oq.worker(log, ts, POLICY, "w2", second, poll=0, out=lambda *_: None, shared=shared)
    assert first.setups == [None]  # computed, once
    assert (
        len(second.setups) == 1 and second.setups[0]["prepared_digest"] == "P1"
    )  # taken
    assert oq.finalize(log, ts, POLICY, CATALOGUE)["statuses"] == {
        "KILLED": 4,
        "LIVED": 1,
    }


def test_a_dear_object_is_cut_into_parts_that_partition_it(remote):
    cost = {
        "files": {"p/f.go": {"mutants": 1, "seconds_per_mutant": 10.0}},
        "default_seconds_per_mutant": 1.0,
    }
    ts = oq.make_tasks(
        CATALOGUE,
        INV,
        "mod",
        str(remote),
        cost,
        oq.tree_of(str(remote)),
        {"t": 1},
        1,
        0.0,
        15.0,
    )
    parts = [t for t in ts["tasks"] if t["objects"][0].startswith("go:mod/p.A#")]
    assert sorted(t["objects"][0] for t in parts) == [
        "go:mod/p.A#part1/2",
        "go:mod/p.A#part2/2",
    ]
    assert sorted(i for t in parts for i in t["expected"]) == [mid(1), mid(2)]
    assert len({t["task_id"] for t in ts["tasks"]}) == len(ts["tasks"])
    oq.check_taskset(ts)


def test_when_only_running_tasks_are_left_one_worker_stands_by_and_the_others_leave(
    remote,
):
    ts = taskset(remote)
    clock = Clock()
    holder = oq.GitRefLog(remote, "origin", "objq/run11", clock=clock)
    holder.refresh()
    claimed = []
    while (
        got := mp.claim(holder, ts, POLICY, "holder")
    ) is not None:  # every task running elsewhere
        claimed.append(got)
        holder.refresh()
    assert len(claimed) == len(ts["tasks"])
    lines: list[str] = []
    other = oq.GitRefLog(other_clone(remote, "b"), "origin", "objq/run11", clock=clock)
    two = dict(POLICY, standby_workers=2)
    other.write_once("standby/1.json", {"kind": "standby", "worker": "w-standby"})
    other.write_once("standby/2.json", {"kind": "standby", "worker": "w-reserve"})
    acct = oq.worker(
        other,
        ts,
        two,
        "w2",
        FakeExecutor(ts["catalogue_ids"]),
        poll=0,
        out=lines.append,
    )
    assert acct["tasks"] == 0 and "2 standby worker(s) stay; leaving" in lines[-1]
    # the standby: once the holder's leases run out it takes every task over and finishes the run
    clock.t += POLICY["lease_seconds"] + 1
    standby = oq.GitRefLog(
        other_clone(remote, "c"), "origin", "objq/run11", clock=clock
    )
    acct = oq.worker(
        standby,
        ts,
        POLICY,
        "w-standby",
        FakeExecutor(ts["catalogue_ids"]),
        poll=0,
        out=lambda *_: None,
    )
    assert acct["tasks"] == len(ts["tasks"])
    assert oq.finalize(standby, ts, POLICY, CATALOGUE)["epochs"] == {
        "2": len(ts["tasks"])
    }


def test_a_late_worker_is_not_wanted_once_every_task_is_claimed_and_every_slot_taken(
    remote, tmp_path, capsys
):
    ts = taskset(remote)
    clock = Clock()
    log = oq.GitRefLog(remote, "origin", "objq/run12", clock=clock)
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    assert oq.work_for(log, ts, POLICY) == f"{len(ts['tasks'])} task(s) to claim"
    while mp.claim(log, ts, POLICY, "holder") is not None:  # every task running
        log.refresh()
    assert oq.work_for(log, ts, POLICY) == "standby slot 1 of 1 is free"
    log.write_once("standby/1.json", {"kind": "standby", "worker": "w-standby"})
    assert oq.work_for(log, ts, POLICY) is None
    # a lease that runs out makes its task claimable again: wanted
    clock.t += POLICY["lease_seconds"] + 1
    assert oq.work_for(log, ts, POLICY) == f"{len(ts['tasks'])} task(s) to claim"
    clock.t -= POLICY["lease_seconds"] + 1
    # the command line (its log runs on the wall clock, so the leases here do too): `wanted` writes the step output,
    # `worker` leaves before it starts its executor
    live = oq.GitRefLog(remote, "origin", "objq/run13")
    live.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    while mp.claim(live, ts, POLICY, "holder") is not None:
        live.refresh()
    live.write_once("standby/1.json", {"kind": "standby", "worker": "w-standby"})
    out = tmp_path / "gh-output"
    (tmp_path / "policy.json").write_text(json.dumps(POLICY))
    common = ["--repo", str(remote), "--namespace", "objq/run13"]
    common += ["--policy", str(tmp_path / "policy.json")]
    assert oq.main(["wanted", *common, "--github-output", str(out)]) == 0
    assert out.read_text() == "wanted=false\n"
    never = ["--name", "w9", "--executor", "/nonexistent/objmutexec", "serve"]
    assert oq.main(["worker", *common, *never]) == 0  # never started: it would fail
    assert "leaving before preparing" in capsys.readouterr().out


def test_diff_mode_measures_the_selected_objects_and_what_changed_tests_cover(
    remote,
):
    sel = {
        "schema": "object-diff-selection/1",
        "base": "b",
        "head": "h",
        "full": False,
        "include": ["p/*.go"],
        "packages": {},
        "objects": {"go:mod/p.C": "p/f.go: a changed line"},
        "tests": {"p": ["TestB"]},
    }
    # TestB covers z := 3 (in B); TestA, not changed, covers x := 1 (in A); a test of another package is not ours
    covering = {
        "tests": [["mod/p", "TestA"], ["mod/p", "TestB"], ["mod/q", "TestB"]],
        "covering": {mid(1): [0, 2], mid(3): [1]},
    }
    cost = {"files": {}, "default_seconds_per_mutant": 1.0}
    args = (
        CATALOGUE,
        INV,
        "mod",
        str(remote),
        cost,
        oq.tree_of(str(remote)),
        {"t": 1},
        1,
        0.0,
    )
    ts = oq.make_tasks(*args, selection=sel, covering=covering)
    oq.check_taskset(ts)
    assert ts["selected_ids"] == [
        mid(3),
        mid(4),
    ]  # B through TestB, C changed; not A, not the cut mutant 5
    assert ts["catalogue_ids"] == sorted(m["id"] for m in CATALOGUE["mutants"])
    assert sorted(o for t in ts["tasks"] for o in t["objects"]) == [
        "go:mod/p.B",
        "go:mod/p.C",
    ]
    assert ts["selection"]["include"] == ["p/*.go"]
    assert ts["selection"]["tests_covering_nothing"] == []
    silent = dict(sel, tests={"p": ["TestB", "TestSkipped"]})
    skipped = oq.make_tasks(*args, selection=silent, covering=covering)
    assert skipped["selection"]["tests_covering_nothing"] == ["p.TestSkipped"]
    # a whole package: every mutant of it, the unattributed one too
    whole = dict(sel, objects={}, tests={}, packages={"p": "a test changed"})
    assert oq.make_tasks(*args, selection=whole)["selected_ids"] == ts["catalogue_ids"]
    with pytest.raises(mp.PoolError, match="covering map"):
        oq.make_tasks(*args, selection=sel)
    # the workers measure only the selection, and finalize accepts exactly it
    log = oq.GitRefLog(remote, "origin", "objq/run14")
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    acct = oq.worker(
        log,
        ts,
        POLICY,
        "w1",
        FakeExecutor(ts["catalogue_ids"]),
        poll=0,
        out=lambda *_: None,
    )
    assert acct["tasks"] == len(ts["tasks"])
    final = oq.finalize(log, ts, POLICY, CATALOGUE)
    assert [m["id"] for m in final["mutants"]] == [mid(3), mid(4)]


FAKE_OBJMUTEXEC = r"""
import json, sys
ids = json.loads(sys.argv[1])
out = lambda d: (sys.stdout.write(json.dumps(d) + "\n"), sys.stdout.flush())
out({"schema": "objmutexec-prepared/1", "prepared_digest": "P9", "mutants": [{"id": i} for i in ids]})
setup = json.loads(sys.stdin.readline())
out({"schema": "objmutexec-ready/2", "prepare_ms": 1, "shared_from_another_session": "shared" in setup,
     "shared": {"prepared_digest": "P9", "tests": [], "covering": {}, "timeout_ms": 1}})
for line in sys.stdin:
    req = json.loads(line)
    out({"task": req["task"], "mutants": [{"id": i, "status": "KILLED", "duration_ms": 1} for i in req["mutants"]]})
"""


def test_the_plan_measures_in_its_own_session_when_one_worker_is_enough(
    remote, tmp_path, capsys
):
    ts = taskset(remote)
    fake = tmp_path / "objmutexec.py"
    fake.write_text(FAKE_OBJMUTEXEC)
    (tmp_path / "policy.json").write_text(json.dumps(POLICY))
    log = oq.GitRefLog(remote, "origin", "objq/run15")
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    common = ["--repo", str(remote), "--namespace", "objq/run15"]
    exe = ["--executor", sys.executable, str(fake), json.dumps(ts["catalogue_ids"])]
    decision = tmp_path / "decision"
    decision.write_text("work\n")
    cov = tmp_path / "cov.json"
    args = ["covering", *common, "--out", str(cov), "--decision", str(decision)]
    assert oq.main([*args, "--policy", str(tmp_path / "policy.json"), *exe]) == 0
    assert json.loads(cov.read_text())["prepared_digest"] == "P9"
    acct = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert acct["worker"] == "plan" and acct["tasks"] == len(ts["tasks"])
    final = oq.finalize(log, ts, POLICY, CATALOGUE)
    assert final["epochs"] == {"1": len(ts["tasks"])} and "plan" in final["workers"]
    # `leave`: the map only, the queue is the workers'
    decision.write_text("leave\n")
    args = ["covering", *common[:2], "--namespace", "objq/run16", "--out", str(cov)]
    assert oq.main([*args, "--decision", str(decision), *exe]) == 0
    assert "leaving the queue to the workers (leave)" in capsys.readouterr().out


def test_the_plan_measures_alone_in_batches_under_a_batch_policy(
    remote, tmp_path, capsys
):
    # diff mode with the batch policy: the plan's own run claims as the workers would (batch_worker)
    ts = taskset(remote)
    fake = tmp_path / "objmutexec.py"
    fake.write_text(FAKE_OBJMUTEXEC)
    batch = dict(POLICY, batch_size=10, batch_weight_seconds=60.0, jobs=1)
    (tmp_path / "policy.json").write_text(json.dumps(batch))
    log = oq.GitRefLog(remote, "origin", "objq/run17")
    log.write_once("taskset.json", {"kind": "taskset", "taskset": ts})
    decision = tmp_path / "decision"
    decision.write_text("work\n")
    args = [
        "covering",
        "--repo",
        str(remote),
        "--namespace",
        "objq/run17",
        "--out",
        str(tmp_path / "c.json"),
    ]
    args += ["--decision", str(decision), "--policy", str(tmp_path / "policy.json")]
    assert (
        oq.main(
            [
                *args,
                "--executor",
                sys.executable,
                str(fake),
                json.dumps(ts["catalogue_ids"]),
            ]
        )
        == 0
    )
    acct = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert acct["worker"] == "plan" and "batches" in acct
    assert oq.finalize(log, ts, batch, CATALOGUE)["epochs"] == {"1": len(ts["tasks"])}


def test_worker_plan_gives_one_worker_per_worker_seconds_and_the_plan_measures_one(
    tmp_path,
):
    out, decision = tmp_path / "out", tmp_path / "decision"
    ts = {"tasks": [{"cost": 100.0}, {"cost": 150.0}]}
    assert oq.worker_plan(ts, 16, 100.0, None, str(out)) == [1, 2, 3]
    assert oq.worker_plan(ts, 2, 100.0, None, str(out)) == [1, 2]  # at most max_workers
    assert oq.worker_plan(ts, 4, 0.0, None, str(out)) == [1, 2, 3, 4]  # 0: every worker
    assert (
        oq.worker_plan(ts, 16, 300.0, str(decision), str(out)) == []
    )  # one: the plan itself
    assert decision.read_text() == "work\n"
    assert oq.worker_plan(ts, 16, 100.0, str(decision), str(out)) == [1, 2, 3]
    assert decision.read_text() == "leave\n"
    assert oq.worker_plan(ts, 16, 200.0, str(decision), str(out)) == [
        1,
        2,
    ]  # two: the workers, not the plan
    assert decision.read_text() == "leave\n"
    assert oq.worker_plan({"tasks": []}, 16, 100.0, str(decision), str(out)) == []
    assert decision.read_text() == "leave\n"  # nothing to measure: nobody works
    lines = out.read_text().splitlines()
    assert lines[-3:] == ["measure=false", "solo=false", "workers=[]"]
    assert "solo=true" in lines


def test_worker_plan_leaves_a_task_set_over_its_budget_unmeasured_and_says_so(
    tmp_path, capsys
):
    out, decision = tmp_path / "out", tmp_path / "decision"
    ts = {"tasks": [{"cost": 600.0}, {"cost": 400.0}]}
    assert oq.worker_plan(ts, 1, 240.0, str(decision), str(out), 900.0) == []
    assert decision.read_text() == "leave\n"
    assert out.read_text().splitlines() == ["measure=false", "solo=false", "workers=[]"]
    assert "NOT MEASURED HERE" in capsys.readouterr().out
    assert oq.worker_plan(ts, 1, 240.0, str(decision), str(out), 1000.0) == []
    assert decision.read_text() == "work\n"  # at the budget: the plan measures it
    assert oq.worker_plan(ts, 16, 240.0, None, str(out), 0.0) == [1, 2, 3, 4, 5]


# --------------------------------------------------------------------------- static shares (CIR-01 P3)


def test_write_many_creates_all_records_or_none(remote):
    log = oq.GitRefLog(remote, "origin", "objq/many")
    assert log.write_many([("a/1.json", {"k": 1}), ("a/2.json", {"k": 2})])
    # one of the two exists already: the atomic push creates neither
    assert not log.write_many([("a/3.json", {"k": 3}), ("a/2.json", {"k": 9})])
    other = oq.GitRefLog(other_clone(remote, "many"), "origin", "objq/many")
    other.refresh()
    assert sorted(other.records("a")) == ["1.json", "2.json"]
    assert other.one("a/2.json")["k"] == 2


def test_static_shares_partition_the_task_set_the_same_way_everywhere(remote):
    ts = taskset(remote)
    shares = oq.static_assignment(ts, 2)
    ids = sorted(t["task_id"] for s in shares for t in s)
    assert ids == sorted(
        t["task_id"] for t in ts["tasks"]
    )  # each task in exactly one share
    assert shares == oq.static_assignment(ts, 2)  # decided by the task set alone
    assert shares[0][0] == ts["tasks"][0]  # the dearest task goes first, to share 1
    assert all(len(s) for s in oq.static_assignment(ts, len(ts["tasks"])))
    with pytest.raises(mp.PoolError):
        oq.static_assignment(ts, 0)


def test_two_static_workers_measure_their_shares_once_and_finalize_accepts(remote):
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    a = oq.GitRefLog(remote, "origin", "objq/st1")
    b = oq.GitRefLog(other_clone(remote, "st1"), "origin", "objq/st1")
    ea, eb = FakeExecutor(ids), FakeExecutor(ids)
    acct_a = oq.static_worker(a, ts, POLICY, "w1", ea, 1, 2, out=lambda *_: None)
    acct_b = oq.static_worker(b, ts, POLICY, "w2", eb, 2, 2, out=lambda *_: None)
    shares = oq.static_assignment(ts, 2)
    assert ea.requests == [t["task_id"] for t in shares[0]]
    assert eb.requests == [t["task_id"] for t in shares[1]]
    assert acct_a["tasks"] + acct_b["tasks"] == len(ts["tasks"])
    final = oq.finalize(b, ts, POLICY, CATALOGUE)
    assert [m["id"] for m in final["mutants"]] == ids
    assert final["epochs"] == {"1": len(ts["tasks"])}
    assert set(final["workers"]) == {"w1", "w2"}


def test_a_static_worker_refuses_a_task_someone_else_claimed(remote):
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    log = oq.GitRefLog(remote, "origin", "objq/st2")
    first = oq.static_assignment(ts, 1)[0][0]
    assert (
        mp.claim(log, ts, POLICY, "dyn")[0] == first
    )  # a dynamic worker took the dearest task
    ex = FakeExecutor(ids)
    with pytest.raises(mp.PoolError) as e:
        oq.static_worker(log, ts, POLICY, "w1", ex, 1, 1, out=lambda *_: None)
    assert (
        e.value.code == "STATIC_CONFLICT" and ex.requests == []
    )  # never measured twice


def test_a_failed_static_task_is_not_retried_and_finalize_refuses(remote):
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    log = oq.GitRefLog(remote, "origin", "objq/st3")
    ex = FakeExecutor(ids, fail_first=1)
    acct = oq.static_worker(log, ts, POLICY, "w1", ex, 1, 1, out=lambda *_: None)
    assert acct["failed"] == 1 and acct["tasks"] == len(ts["tasks"]) - 1
    assert len(ex.requests) == len(ts["tasks"])  # each task asked once
    with pytest.raises(mp.PoolError) as e:
        oq.finalize(log, ts, POLICY, CATALOGUE)
    assert e.value.code == "NOT_DONE"


# --------------------------------------------------------------------------- weighted batches (CIR-01 P3)

BATCH = dict(POLICY, batch_size=3, batch_weight_seconds=5.0, jobs=2)


def test_task_weight_is_the_longest_mutant_or_the_sum_over_jobs_else_the_cost(remote):
    ts = taskset(remote)
    t = next(
        t for t in ts["tasks"] if t["objects"] == ["go:mod/p.A"]
    )  # mutants 1 and 2
    assert (
        oq.task_weight(t, {mid(1): 9.0, mid(2): 1.0}, 2) == 9.0
    )  # one endless mutant holds the task
    assert oq.task_weight(t, {mid(1): 4.0, mid(2): 4.0}, 2) == 4.0  # two run at once
    assert (
        oq.task_weight(t, {mid(1): 4.0}, 2) == t["cost"]
    )  # not every mutant measured: the prediction
    assert oq.task_weight(t, None, 2) == t["cost"]


def test_a_batch_takes_the_heaviest_first_a_heavy_task_alone_and_small_ones_together(
    remote,
):
    ts = taskset(remote)
    log = oq.GitRefLog(remote, "origin", "objq/b1")
    w = {t["task_id"]: 1.0 for t in ts["tasks"]}
    heavy = ts["tasks"][-1][
        "task_id"
    ]  # the cheapest by prediction is the heaviest by measurement
    w[heavy] = 50.0
    got = oq.claim_batch(log, ts, BATCH, "w1", w)
    assert [t["task_id"] for t, _ in got] == [
        heavy
    ]  # 50 s: above the 5 s batch weight, alone
    got = oq.claim_batch(log, ts, BATCH, "w2", w)
    assert len(got) == 3 and all(
        e == 1 for _, e in got
    )  # three small ones in one push (batch_size 3)
    for t, e in got:
        rec = log.one(f"claims/{mp.plain(t['task_id'])}/{mp.epoch_name(e)}")
        assert rec["worker"] == "w2" and rec["batch"] == 3
    assert oq.claim_batch(log, ts, BATCH, "w3", w) == []  # nothing READY is left


def test_a_refused_atomic_push_names_the_record_that_exists(remote):
    log = oq.GitRefLog(remote, "origin", "objq/many2")
    assert log.write_many([("a/1.json", {"k": 1})])
    assert not log.write_many([("a/2.json", {"k": 2}), ("a/1.json", {"k": 9})])
    assert log.last_conflicts == [
        "a/1.json"
    ]  # a/2.json was refused only because the push is atomic


def test_after_a_refused_batch_the_worker_moves_on_without_reading_the_log_again(
    remote, monkeypatch
):
    ts = taskset(remote)
    a = oq.GitRefLog(remote, "origin", "objq/b2")
    b = oq.GitRefLog(other_clone(remote, "b2"), "origin", "objq/b2")
    w = {t["task_id"]: float(10 - i) for i, t in enumerate(ts["tasks"])}
    b.refresh()  # b reads the empty log, then a takes the heaviest task
    first = oq.claim_batch(a, ts, dict(BATCH, batch_size=1), "wa", w)
    assert first[0][0]["task_id"] == ts["tasks"][0]["task_id"]
    reads = []
    monkeypatch.setattr(b, "refresh", lambda: reads.append(1))
    got = oq.claim_batch(b, ts, dict(BATCH, batch_weight_seconds=100.0), "wb", w)
    assert (
        reads == []
    )  # refused once, it struck that task and went on: no second read of the log
    ids = [t["task_id"] for t, _ in got]
    assert first[0][0]["task_id"] not in ids and len(ids) == 3
    assert ids[0] == ts["tasks"][1]["task_id"]  # the heaviest task still free
    monkeypatch.undo()
    b.refresh()
    owners = Counter(
        r["worker"] for k, r in b.snapshot.items() if k.startswith("claims/")
    )
    assert owners == {"wa": 1, "wb": 3}  # no task claimed twice


def test_two_batch_workers_measure_every_task_once_heaviest_first_and_finalize_accepts(
    remote,
):
    ts = taskset(remote)
    ids = ts["catalogue_ids"]
    secs = {i: 1.0 for i in ids}
    last = ts["tasks"][-1]
    for i in last["expected"]:
        secs[i] = 40.0  # the measured heaviest task, predicted the cheapest
    a = oq.GitRefLog(remote, "origin", "objq/b3")
    b = oq.GitRefLog(other_clone(remote, "b3"), "origin", "objq/b3")
    ea = FakeExecutor(ids, fail_first=1)
    acct_a = oq.batch_worker(a, ts, BATCH, "w1", ea, secs, poll=0, out=lambda *_: None)
    acct_b = oq.batch_worker(
        b, ts, BATCH, "w2", FakeExecutor(ids), secs, poll=0, out=lambda *_: None
    )
    assert ea.requests[0] == last["task_id"]  # the heaviest first
    assert acct_a["tasks"] + acct_b["tasks"] == len(ts["tasks"])
    final = oq.finalize(b, ts, BATCH, CATALOGUE)
    assert [m["id"] for m in final["mutants"]] == ids
    assert final["epochs"] == {
        "1": len(ts["tasks"]) - 1,
        "2": 1,
    }  # the failed attempt claimed again
    assert final["statuses"] == {"KILLED": 4, "LIVED": 1}


def test_the_batch_heartbeat_beats_every_unfinished_task_of_the_batch(remote):
    log = oq.GitRefLog(remote, "origin", "objq/b4")
    hb = oq.BatchHeartbeat(log, "w1", 0.05)
    hb.add("t:1", 1)
    hb.add("t:2", 1)
    hb.start()
    time.sleep(0.4)
    hb.done("t:1", 1)
    time.sleep(0.2)  # a beat already on its way when it finished may still land
    log.refresh()
    n1 = len(log.records("beats/" + mp.plain("t:1") + "/000001"))
    time.sleep(0.3)
    hb.stop()
    log.refresh()
    assert (
        len(log.records("beats/" + mp.plain("t:1") + "/000001")) == n1 >= 1
    )  # no beat after it finished
    assert len(log.records("beats/" + mp.plain("t:2") + "/000001")) > n1
