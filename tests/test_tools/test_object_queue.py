"""Tests of scripts/object_queue.py: the log on git refs (against a real bare remote), the object task set, the worker
loop with a fake executor, fencing and the final check."""

import json
import subprocess
import sys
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
