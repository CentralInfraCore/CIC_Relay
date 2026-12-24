#!/usr/bin/env python3
"""A dynamic queue of go-mutants work per object, shared by GitHub runners through git refs (CIR-01; a report, no gate).

The P1A pool (scripts/mutation_pool.py) is used as it is: its write-once log interface, the fold that derives the
state of a task from the log (task_state, fold), the claim (create claims/<task>/<epoch+1>; a newer epoch fences every
older one), the content check of a result (result_problem) and the Heartbeat. What is new here is only:

  GitRefLog  the log on a git remote (scripts/pool_gitref.py, shared with the Gremlins pool): a record is a blob, its name a ref under refs/<namespace>/; a record is created
             with a create-only push (--force-with-lease=<ref>:), which the server refuses atomically when the ref
             exists, so of two workers that claim the same epoch exactly one wins (measured on the fork: 6 concurrent
             creates, 1 winner). A ref is never moved or replaced; a record whose digest does not match is ignored.
  tasks      the task set: the objects (object-id/1) of the catalogue, a task holding whole objects (a small object is
             bundled with others of its file up to min_task_seconds), the cost from measured seconds per mutant
  worker     one prepared go-mutants session (tools/objmutexec, D5) per worker, then claim -> measure -> result, until
             every task is final; the worker checks that its session's catalogue is the task set's
  finalize   every task DONE (else refused), every catalogued mutant measured exactly once, the result per object

Time: a lease is judged by wall clock across machines. A lease that runs out too early (clock skew, a slow push) only
costs a repeated measurement: the newer epoch fences the older one, so a result is never accepted twice. Correctness
does not depend on the clocks.

Refusals print `REFUSED <CODE>: detail` and exit 2.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutation_pool as mp  # noqa: E402  (unchanged: the log interface, fold, claim, result_problem, Heartbeat)
import object_mutation as om  # noqa: E402  (attribution to object-id/1, the per-object report)
import pool_gitref as pg  # noqa: E402  (the log on git refs)

TASKSET_SCHEMA = "object-queue-task-set/1"
FINAL_SCHEMA = "object-queue-final/1"
EXECUTOR_RULES = "tools/objmutexec/covering-tests-then-kill/1"
STATUS_OUTCOME = {
    "KILLED": "killed",
    "LIVED": "survived",
    "TIMED OUT": "timed-out",
    "NOT COVERED": "survived",
    "NOT VIABLE": "not-viable",
}


# --------------------------------------------------------------------------- the log on git refs


# The log on git refs is scripts/pool_gitref.py, shared with the Gremlins pool (one implementation); the queue keeps
# its own mirror prefix so that a queue and a pool in one clone never read each other's refs.
class GitRefLog(pg.GitRefLog):
    """The queue's log: pool_gitref.GitRefLog under refs/<namespace>/, mirrored under refs/objq-mirror/."""

    def __init__(
        self,
        repo: str | Path,
        remote: str,
        namespace: str,
        clock: Callable[[], float] = time.time,
        git: Callable[..., subprocess.CompletedProcess] | None = None,
    ):
        """repo: a local clone that holds the objects; remote: where the refs live; namespace: refs/<namespace>/."""
        super().__init__(
            repo, remote, namespace, clock=clock, git=git, mirror="refs/objq-mirror/"
        )


# --------------------------------------------------------------------------- the task set


def tree_of(repo: str) -> str:
    """The tree id of HEAD: what is measured."""
    return subprocess.run(
        ["git", "-C", repo, "rev-parse", "HEAD^{tree}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def make_tasks(
    catalogue: dict,
    inventory: dict,
    module: str,
    root: str,
    cost: dict,
    tree: str,
    tools: dict,
    jobs: int,
    min_task_seconds: float,
    max_task_seconds: float = float("inf"),
    selection: dict | None = None,
    covering: dict | None = None,
) -> dict:
    """Whole objects as tasks, the dearest first; the small objects of a file bundled up to min_task_seconds.

    An object dearer than max_task_seconds is cut into parts (its mutants in source order); the parts are tasks of
    their own, the result stays the object's (finalize and the report attribute by the catalogue, not by the task).
    """
    all_muts = om.catalogue_mutants(catalogue)
    owner = om.attribute(all_muts, inventory, module, root)
    muts = (
        selected_mutants(all_muts, owner, selection, covering, module)
        if selection
        else all_muts
    )
    groups: dict[tuple[str, str], list[dict]] = {}
    for m in muts:
        # a mutant in no single object is a group of its file's own: measured, never attributed
        key = (m["path"], owner[m["id"]] or f"unattributed:{m['path']}")
        groups.setdefault(key, []).append(m)

    def seconds(ms: list[dict]) -> float:
        spm = (
            cost["files"]
            .get(ms[0]["path"], {})
            .get("seconds_per_mutant", cost["default_seconds_per_mutant"])
        )
        return spm * len(ms) / max(1, jobs)

    units = sorted(groups.items(), key=lambda kv: (-seconds(kv[1]), kv[0]))
    bundles: list[tuple[list[str], list[dict]]] = []
    open_by_file: dict[str, int] = {}
    for (path, oid), ms in list(units):
        n = (
            math.ceil(seconds(ms) / max_task_seconds)
            if seconds(ms) > max_task_seconds
            else 1
        )
        if n > 1:
            units.remove(((path, oid), ms))
            ordered = sorted(ms, key=lambda m: (m["start_byte"], m["id"]))
            size = math.ceil(len(ordered) / n)
            for k in range(0, len(ordered), size):
                bundles.append(
                    (
                        [f"{oid}#part{k // size + 1}/{math.ceil(len(ordered) / size)}"],
                        ordered[k : k + size],
                    )
                )
    for (path, oid), ms in units:
        i = open_by_file.get(path)
        if i is not None and seconds(bundles[i][1]) < min_task_seconds:
            bundles[i][0].append(oid)
            bundles[i][1].extend(ms)
            continue
        bundles.append(([oid], list(ms)))
        open_by_file[path] = len(bundles) - 1
    input_hash = mp.digest(
        {
            "tree": tree,
            "catalogue": om.digest(catalogue["mutants"]),
            "tools": tools,
            "rules": EXECUTOR_RULES,
        },
        mp.INPUT_PREFIX,
    )
    tasks = []
    for objs, ms in bundles:
        expected = sorted(m["id"] for m in ms)
        body: dict[str, Any] = {"objects": sorted(objs), "expected": expected}
        tasks.append(
            {
                "task_id": mp.digest(body, mp.TASK_PREFIX),
                **body,
                "input_merkle_hash": input_hash,
                "cost": round(seconds(ms), 3),
                "unit": {
                    "pkg": ms[0].get("package", ""),
                    "files": sorted({m["path"] for m in ms}),
                },
            }
        )
    tasks.sort(key=lambda t: (-t["cost"], t["task_id"]))
    ts_body: dict[str, Any] = {
        "schema": TASKSET_SCHEMA,
        "tree": tree,
        "tools": tools,
        "catalogue_digest": om.digest(catalogue["mutants"]),
        "catalogue_ids": sorted(m["id"] for m in all_muts),
        "tasks": tasks,
    }
    if selection:
        # diff mode: the tasks hold the selected mutants only; the session still prepares the whole catalogue
        ts_body["selected_ids"] = sorted(m["id"] for m in muts)
        ts_body["selection"] = {
            k: selection[k] for k in ("base", "head", "full", "include")
        } | {
            "digest": om.digest(selection),
            "tests_covering_nothing": tests_covering_nothing(
                all_muts, selection, covering, module
            ),
        }
    return {**ts_body, "plan_digest": mp.digest(ts_body)}


def planned_ids(ts: dict) -> list[str]:
    """The mutants the task set measures: its selection in diff mode, else its whole catalogue."""
    ids: list[str] = ts.get("selected_ids", ts["catalogue_ids"])
    return ids


def selected_mutants(
    muts: list[dict],
    owner: dict[str, str | None],
    selection: dict,
    covering: dict | None,
    module: str,
) -> list[dict]:
    """The mutants an object-diff-selection/1 reaches (scripts/object_diff.py).

    Whole packages: every mutant of the package. Objects: the mutants attributed to them. Changed test functions: the
    objects of their own package (mutation_plan selects that package for a test change) whose mutants they cover in
    the covering map of the prepared session; so a test change reaches what it tests, not its whole package.
    """
    if selection.get("schema") != "object-diff-selection/1":
        raise mp.PoolError("SELECTION", "not an object-diff-selection/1")
    whole = set(selection["packages"])
    objs = set(selection["objects"])
    tests = selection.get("tests", {})
    if tests:
        if not covering:
            raise mp.PoolError(
                "SELECTION", "changed tests need the covering map of the session"
            )
        names = [tuple(t) for t in covering["tests"]]
        wanted = {
            i
            for i, (pkg, name) in enumerate(names)
            for d, ts_ in tests.items()
            if pkg in (f"{module}/{d}", f"{module}/{d}_test") and name in ts_
        }
        for m in muts:
            if owner[m["id"]] and wanted & set(covering["covering"].get(m["id"], [])):
                if os.path.dirname(m["path"]) in tests:
                    objs.add(owner[m["id"]])  # type: ignore[arg-type]
    return [
        m
        for m in muts
        if os.path.dirname(m["path"]) in whole or (owner[m["id"]] in objs)
    ]


def tests_covering_nothing(
    muts: list[dict], selection: dict, covering: dict | None, module: str
) -> list[str]:
    """The changed test functions that cover no mutant of their package in this session: said, not swallowed.

    Such a test is skipped here (e.g. an e2e test that needs CIC_ORACLE_MODULE: upstream e99eb60) or covers nothing
    of the package; neither diff mode nor mutation-pr's package mode can measure what it changes in this environment.
    """
    if not covering:
        return []
    names = [tuple(t) for t in covering["tests"]]
    hit: set[int] = set()
    for m in muts:
        hit.update(covering["covering"].get(m["id"], []))
    out = []
    for d, tests in sorted(selection.get("tests", {}).items()):
        for name in tests:
            idx = {
                i
                for i, (pkg, n) in enumerate(names)
                if n == name and pkg in (f"{module}/{d}", f"{module}/{d}_test")
            }
            if not idx & hit:
                out.append(f"{d}.{name}")
    return out


def check_taskset(ts: dict) -> None:
    """The task set is intact and partitions its catalogue."""
    body = {k: v for k, v in ts.items() if k != "plan_digest"}
    if ts.get("schema") != TASKSET_SCHEMA or ts.get("plan_digest") != mp.digest(body):
        raise mp.PoolError("TASKSET", "not an intact object-queue-task-set/1")
    held = [i for t in ts["tasks"] for i in t["expected"]]
    if sorted(held) != planned_ids(ts) or len(held) != len(set(held)):
        raise mp.PoolError("TASKSET", "the tasks do not partition the planned mutants")
    if not set(planned_ids(ts)) <= set(ts["catalogue_ids"]):
        raise mp.PoolError("TASKSET", "a selected mutant is not in the catalogue")


# --------------------------------------------------------------------------- the worker


class Executor:
    """tools/objmutexec serve as a child: one prepared session, then one request per task."""

    def __init__(self, argv: list[str]):
        """Start it and read its prepared line (the catalogue and the PreparedDigest)."""
        self.proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )
        self.prepared = self._line("before it was prepared")
        self.ready: dict = {}

    def _line(self, when: str) -> dict:
        """One JSON line of the executor, or a refusal if it ended."""
        line = self.proc.stdout.readline() if self.proc.stdout else ""
        if not line:
            raise mp.PoolError(
                "EXECUTOR", f"objmutexec ended {when} (exit {self.proc.wait()})"
            )
        return json.loads(line)

    def setup(self, shared: dict | None) -> dict:
        """Hand it a shared covering map, or let it compute one; returns the ready line."""
        assert self.proc.stdin
        self.proc.stdin.write(
            json.dumps({"shared": shared} if shared else {"compute": True}) + "\n"
        )
        self.proc.stdin.flush()
        self.ready = self._line("during its setup")
        return self.ready

    def measure(self, task: str, ids: list[str]) -> dict:
        """One request, one answer."""
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps({"task": task, "mutants": ids}) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise mp.PoolError(
                "EXECUTOR",
                f"objmutexec ended during task {task[:20]} (exit {self.proc.wait()})",
            )
        return json.loads(line)

    def close(self) -> None:
        """End the session."""
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=120)


def shared_setup(
    shared: GitRefLog, executor: Executor, name: str, wait: float, out=print
) -> dict | None:
    """The covering map of this prepared session from another worker, or None after computing it here.

    The first worker to create <PreparedDigest>/claim.json computes the map (executor.setup) and publishes it; the
    others wait for it. A map is taken only for the same PreparedDigest (go-mutants' key for reusing evidence between
    sessions; objmutexec refuses any other). If it does not come within `wait`, a worker computes its own.
    """
    key = executor.prepared["prepared_digest"]
    shared.refresh()
    rec = shared.one(f"{key}/covering.json")
    if rec:
        return rec["shared"]
    if shared.write_once(
        f"{key}/claim.json", {"kind": "covering-claim", "worker": name}
    ):
        ready = executor.setup(None)
        shared.write_once(
            f"{key}/covering.json",
            {"kind": "covering", "worker": name, "shared": ready["shared"]},
        )
        out(f"{name}: computed and shared the covering map of {key[:16]}")
        return None
    deadline = time.time() + wait
    while time.time() < deadline:
        time.sleep(5)
        shared.refresh()
        rec = shared.one(f"{key}/covering.json")
        if rec:
            out(f"{name}: took the covering map of {key[:16]} from {rec['worker']}")
            return rec["shared"]
    out(f"{name}: no shared covering map within {wait:.0f}s, computing its own")
    return None


def work_for(log: GitRefLog, ts: dict, policy: dict) -> str | None:
    """Why a worker that has not prepared yet is still wanted; None: it would only prepare to leave.

    Preparing costs a runner one to one and a half minutes (round 4: four workers got a runner after the others had
    taken every task). A worker is wanted while a task can be claimed (READY: never claimed, or its lease ran out and
    an attempt is left), or while a standby slot is free and some task is not final (it may still need taking over).
    The same rule as the loop of worker(), asked before the session instead of after it.
    """
    log.refresh()
    states = mp.fold(log, ts, policy, log.clock())
    if mp.all_final(states):
        return None
    ready = sum(st["state"] == "READY" for st in states.values())
    if ready:
        return f"{ready} task(s) to claim"
    slots = int(policy.get("standby_workers", 1))
    taken = len(log.records("standby"))
    if taken < slots:
        return f"standby slot {taken + 1} of {slots} is free"
    return None


def wait_file(path: str, seconds: float) -> str | None:
    """The stripped content of path once it exists, None after `seconds`."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        if os.path.exists(path):
            return Path(path).read_text().strip()
        time.sleep(1)
    return None


def wait_taskset(log: GitRefLog, seconds: float) -> dict:
    """The published task set, waited for up to `seconds` (the plan job publishes it while workers start)."""
    deadline = time.time() + seconds
    while True:
        log.refresh()
        rec = log.one("taskset.json")
        if rec:
            return rec["taskset"]
        if time.time() > deadline:
            raise mp.PoolError("TASKSET", "no task set was published")
        time.sleep(5)


def worker(
    log: GitRefLog,
    ts: dict,
    policy: dict,
    name: str,
    executor: Executor,
    poll: float = 5.0,
    out=print,
    shared: GitRefLog | None = None,
    share_wait: float = 600.0,
) -> dict:
    """Claim, measure and record tasks until every task is final; returns this worker's account.

    shared: where the covering map of the prepared session is shared (shared_setup). None: computed here.
    """
    check_taskset(ts)
    session_ids = sorted(m["id"] for m in executor.prepared["mutants"])
    if session_ids != ts["catalogue_ids"]:
        raise mp.PoolError(
            "CATALOGUE_DRIFT",
            f"the prepared session holds {len(session_ids)} mutants, the task set {len(ts['catalogue_ids'])}",
        )
    taken = shared_setup(shared, executor, name, share_wait, out) if shared else None
    if (
        not executor.ready
    ):  # shared_setup's winner has already computed and handed it over
        executor.setup(taken)
    out(
        f"{name}: session ready {json.dumps({k: v for k, v in executor.ready.items() if k not in ('mutants', 'shared')})}"
    )
    log.refresh()
    log.write_once(
        f"workers/{name}.json",
        {
            "kind": "worker",
            "worker": name,
            "ready": {
                k: v
                for k, v in executor.ready.items()
                if k not in ("mutants", "shared")
            },
        },
    )
    done = 0
    busy = 0.0
    standby = False
    while True:
        log.refresh()
        states = mp.fold(log, ts, policy, log.clock())
        if mp.all_final(states):
            break
        got = mp.claim(log, ts, policy, name)
        if got is None:
            if not standby and not any(
                st["state"] == "READY" for st in states.values()
            ):
                # nothing left to claim, only running tasks: policy["standby_workers"] workers stay, each to take over
                # a task whose lease runs out (the creators of standby/1..K.json; a standby that takes a task over is
                # busy, and the next one is still free). Every other worker leaves instead of idling on a runner.
                slots = int(policy.get("standby_workers", 1))
                standby = any(
                    log.write_once(
                        f"standby/{k}.json",
                        {"kind": "standby", "worker": name, "slot": k},
                    )
                    for k in range(1, slots + 1)
                )
                if not standby:
                    out(
                        f"{name}: nothing left to claim, {slots} standby worker(s) stay; leaving"
                    )
                    break
                out(
                    f"{name}: nothing left to claim; standing by until every task is final"
                )
            time.sleep(poll)
            continue
        task, epoch = got
        tid = mp.plain(task["task_id"])
        beat = mp.Heartbeat(
            log, task["task_id"], epoch, name, policy["heartbeat_seconds"]
        )
        beat.start()
        t0 = time.time()
        try:
            resp = executor.measure(task["task_id"], task["expected"])
        finally:
            beat.stop()
        busy += time.time() - t0
        if resp.get("error"):
            log.write_once(
                f"failed/{tid}/{mp.epoch_name(epoch)}",
                {
                    "kind": "failed",
                    "task_id": task["task_id"],
                    "epoch": epoch,
                    "worker": name,
                    "error": resp["error"],
                },
            )
            out(f"{name}: task {tid[:12]} epoch {epoch} FAILED: {resp['error'][:200]}")
            continue
        log.write_once(
            f"results/{tid}/{mp.epoch_name(epoch)}",
            {
                "kind": "result",
                "plan_digest": ts["plan_digest"],
                "task_id": task["task_id"],
                "epoch": epoch,
                "input_merkle_hash": task["input_merkle_hash"],
                "worker": name,
                "seconds": round(time.time() - t0, 3),
                "mutants": [
                    {
                        "id": v["id"],
                        "status": v["status"],
                        "duration_ms": v.get("duration_ms", 0),
                        **({"retimed": True} if v.get("retimed") else {}),
                        **({"attempts": v["attempts"]} if v.get("attempts") else {}),
                    }
                    for v in resp["mutants"]
                ],
            },
        )
        log.write_once(
            f"cleanup/{tid}/{mp.epoch_name(epoch)}",
            {
                "kind": "cleanup",
                "task_id": task["task_id"],
                "epoch": epoch,
                "worker": name,
                "ok": True,
                "problems": [],
            },
        )
        done += 1
        out(
            f"{name}: task {tid[:12]} ({len(task['expected'])} mutants, {len(task['objects'])} objects) in {time.time() - t0:.1f}s"
        )
    return {"worker": name, "tasks": done, "busy_seconds": round(busy, 1)}


# --------------------------------------------------------------------------- finalize


def finalize(log: GitRefLog, ts: dict, policy: dict, catalogue: dict) -> dict:
    """Every task DONE, its accepted result the planned mutants exactly once; the merged mutants for the report."""
    check_taskset(ts)
    if om.digest(catalogue["mutants"]) != ts["catalogue_digest"]:
        raise mp.PoolError("CATALOGUE", "not the catalogue of the task set")
    log.refresh()
    states = mp.fold(log, ts, policy, log.clock())
    bad = Counter(s["state"] for s in states.values() if s["state"] != "DONE")
    if bad:
        reasons = sorted(
            {
                s.get("reason", s["state"])
                for s in states.values()
                if s["state"] != "DONE"
            }
        )
        raise mp.PoolError("NOT_DONE", f"{dict(bad)}: {reasons[:5]}")
    by_id = {m["id"]: m for m in catalogue["mutants"]}
    seen: dict[str, dict] = {}
    epochs: Counter = Counter()
    for t in ts["tasks"]:
        st = states[t["task_id"]]
        problem = mp.result_problem(st["result"], t, ts["plan_digest"], st["epoch"])
        if problem:
            raise mp.PoolError("RESULT", f"{t['task_id'][:20]}: {problem}")
        epochs[st["epoch"]] += 1
        for v in st["result"]["mutants"]:
            if v["id"] in seen:
                raise mp.PoolError("DUPLICATE", v["id"])
            m = by_id[v["id"]]
            seen[v["id"]] = {
                "id": v["id"],
                "path": m["path"],
                "line": m.get("line"),
                "column": m.get("column"),
                "start_byte": m["start_byte"],
                "end_byte": m["end_byte"],
                "rule": m.get("rule"),
                "status": v["status"],
                "outcome": STATUS_OUTCOME[v["status"]],
                "uncovered": v["status"] == "NOT COVERED",
                "duration_ms": v.get("duration_ms", 0),
                "retimed": bool(v.get("retimed")),
                # the raw runs of a retimed execution (objmutexec Attempt), the timed-out one first
                **({"attempts": v["attempts"]} if v.get("attempts") else {}),
                "worker": st["result"]["worker"],
            }
    if sorted(seen) != planned_ids(ts):
        raise mp.PoolError(
            "MUTANT_MISSING",
            f"{len(planned_ids(ts)) - len(seen)} mutants without a result",
        )
    workers = log.records("workers")
    return {
        "schema": FINAL_SCHEMA,
        "plan_digest": ts["plan_digest"],
        "tasks": len(ts["tasks"]),
        "epochs": {str(k): v for k, v in sorted(epochs.items())},
        "statuses": dict(Counter(m["status"] for m in seen.values())),
        # a timed-out execution is run once more with a longer timeout (objmutexec exec): the status after it
        "retimed": dict(Counter(m["status"] for m in seen.values() if m["retimed"])),
        "workers": {k[:-5]: v.get("ready") for k, v in workers.items()},
        "corrupt_records": len(log.corrupt),
        "mutants": [seen[i] for i in sorted(seen)],
    }


def save_log(log: GitRefLog, path: str) -> None:
    """Every record of the namespace, as evidence, before the refs are deleted."""
    log.refresh()
    om.write(
        path,
        {"schema": "object-queue-log/1", "namespace": log.ns, "records": log.snapshot},
    )


# --------------------------------------------------------------------------- command line


def main(argv: list[str] | None = None) -> int:
    """Command line entry; a refusal exits 2."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("tasks")
    for n in ("catalogue", "inventory", "module", "root", "costs", "tools", "out"):
        p.add_argument(f"--{n}", required=True)
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--min-task-seconds", type=float, default=30.0)
    p.add_argument("--max-task-seconds", type=float, default=float("inf"))
    p.add_argument("--selection", help="diff mode: an object-diff-selection/1")
    p.add_argument(
        "--covering", help="the covering map of the session (`covering --out`)"
    )
    p.add_argument(
        "--worker-seconds",
        type=float,
        default=0.0,
        help="with --github-output: one worker per this many seconds of tasks (1..--max-workers)",
    )
    p.add_argument("--max-workers", type=int, default=16)
    p.add_argument(
        "--decision",
        help="the plan measures too (`covering --decision`): write `work` here when one worker is enough, so no "
        "worker job starts (workers=[]); else `leave`",
    )
    p.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT"))
    c = sub.add_parser(
        "covering",
        help="prepare a session, compute its covering map, share it (the workers take it) and write it",
    )
    c.add_argument("--repo", default=".")
    c.add_argument("--remote", default="origin")
    c.add_argument("--namespace", required=True)
    c.add_argument("--out", required=True)
    c.add_argument(
        "--decision",
        help="after the map: wait for this file; `work` measures the queue in this session (as worker `plan`), "
        "anything else leaves",
    )
    c.add_argument("--policy", help="with --decision: the queue policy")
    c.add_argument("--wait-decision", type=float, default=900.0)
    c.add_argument("--executor", nargs=argparse.REMAINDER, required=True)
    for name in ("worker", "wanted", "finalize", "publish", "cleanup"):
        q = sub.add_parser(name)
        q.add_argument("--repo", default=".")
        q.add_argument("--remote", default="origin")
        q.add_argument("--namespace", required=True)
        if name in ("worker", "wanted", "finalize"):
            q.add_argument("--policy", required=True)
        if name == "publish":
            q.add_argument("--taskset", required=True)
    w = sub.choices["worker"]
    w.add_argument("--name", required=True)
    w.add_argument("--executor", nargs=argparse.REMAINDER, required=True)
    w.add_argument("--wait-taskset", type=float, default=900.0)
    wq = sub.choices["wanted"]
    wq.add_argument("--wait-taskset", type=float, default=900.0)
    wq.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT"),
        help="where to write wanted=true|false (default: $GITHUB_OUTPUT)",
    )
    f = sub.choices["finalize"]
    f.add_argument("--catalogue", required=True)
    f.add_argument("--out", required=True)
    f.add_argument("--log-out", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "tasks":
            ts = make_tasks(
                om.read(a.catalogue, "catalogue"),
                om.read(a.inventory, "inventory"),
                a.module,
                a.root,
                om.read(a.costs, "costs"),
                tree_of(a.root),
                om.read(a.tools, "tools"),
                a.jobs,
                a.min_task_seconds,
                a.max_task_seconds,
                om.read(a.selection, "selection") if a.selection else None,
                om.read(a.covering, "covering map") if a.covering else None,
            )
            om.write(a.out, ts)
            if a.github_output:
                total = sum(t["cost"] for t in ts["tasks"])
                n = (
                    min(a.max_workers, max(1, math.ceil(total / a.worker_seconds)))
                    if a.worker_seconds > 0
                    else a.max_workers
                )
                solo = bool(a.decision) and n == 1 and bool(ts["tasks"])
                if a.decision:
                    Path(a.decision).write_text("work\n" if solo else "leave\n")
                with open(a.github_output, "a", encoding="utf-8") as fh:
                    fh.write(f"measure={'true' if ts['tasks'] else 'false'}\n")
                    fh.write(f"solo={'true' if solo else 'false'}\n")
                    workers = [] if solo else list(range(1, n + 1))
                    fh.write(f"workers={json.dumps(workers)}\n")
            print(
                f"{len(ts['tasks'])} tasks, {len(ts['catalogue_ids'])} mutants, plan {ts['plan_digest']}"
            )
            return 0
        log = GitRefLog(a.repo, a.remote, a.namespace)
        if a.cmd == "covering":
            ex = Executor(a.executor)
            shared_log = GitRefLog(
                a.repo, a.remote, a.namespace.rstrip("/") + "-shared"
            )
            taken = shared_setup(shared_log, ex, "plan", 600.0)
            if not ex.ready:
                ex.setup(taken)
            om.write(a.out, taken or ex.ready["shared"])
            if a.decision:
                # the plan already holds a prepared session: when one worker is enough it measures here, and the
                # worker job does not start at all (no second runner, no second preparation)
                said = wait_file(a.decision, a.wait_decision)
                if said == "work":
                    policy = json.loads(Path(a.policy).read_text())
                    ts = wait_taskset(log, a.wait_decision)
                    acct = worker(log, ts, policy, "plan", ex, shared=shared_log)
                    print(json.dumps(acct))
                else:
                    print(
                        f"plan: leaving the queue to the workers ({said or 'no decision'})"
                    )
            ex.close()
            return 0
        if a.cmd == "publish":
            ts = om.read(a.taskset, "task set")
            check_taskset(ts)
            if not log.write_once("taskset.json", {"kind": "taskset", "taskset": ts}):
                raise mp.PoolError(
                    "TASKSET", "a task set is already published in this namespace"
                )
            return 0
        shared = GitRefLog(a.repo, a.remote, a.namespace.rstrip("/") + "-shared")
        if a.cmd == "cleanup":
            print(
                f"deleted {log.delete_all()} refs of {log.ns}, {shared.delete_all()} of {shared.ns}"
            )
            return 0
        policy = json.loads(Path(a.policy).read_text())
        if a.cmd == "wanted":
            why = work_for(log, wait_taskset(log, a.wait_taskset), policy)
            print(
                f"wanted: {why}"
                if why
                else "not wanted: every task is claimed and every standby slot taken"
            )
            if a.github_output:
                with open(a.github_output, "a", encoding="utf-8") as fh:
                    fh.write(f"wanted={'true' if why else 'false'}\n")
            return 0
        if a.cmd == "worker":
            ts = wait_taskset(log, a.wait_taskset)
            if tree_of(a.repo) != ts["tree"]:
                raise mp.PoolError(
                    "TREE", "this checkout is not the tree of the task set"
                )
            why = work_for(log, ts, policy)
            if not why:
                print(
                    "nothing to do: every task is claimed and every standby slot taken; leaving before preparing"
                )
                return 0
            print(f"{why}; preparing")
            ex = Executor(a.executor)
            print(
                f"{a.name}: session prepared {json.dumps({k: v for k, v in ex.prepared.items() if k != 'mutants'})}"
            )
            acct = worker(log, ts, policy, a.name, ex, shared=shared)
            ex.close()
            print(json.dumps(acct))
            return 0
        log.refresh()
        rec = log.one("taskset.json")
        if not rec:
            raise mp.PoolError("TASKSET", "no task set was published")
        save_log(log, a.log_out)
        om.write(
            a.out,
            finalize(log, rec["taskset"], policy, om.read(a.catalogue, "catalogue")),
        )
        print("final: every task DONE, every mutant measured once")
        return 0
    except (mp.PoolError, om.Refused) as exc:
        print(f"REFUSED {exc.code}: {exc.detail}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
