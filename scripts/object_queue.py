#!/usr/bin/env python3
"""CIR-01 (research fork, D4 + D5): a dynamic queue of objects, shared by GitHub runners through git refs.

The P1A pool (scripts/mutation_pool.py) is used as it is: its write-once log interface, the fold that derives the
state of a task from the log (task_state, fold), the claim (create claims/<task>/<epoch+1>; a newer epoch fences every
older one), the content check of a result (result_problem) and the Heartbeat. What is new here is only:

  GitRefLog  the log on a git remote: a record is a blob, its name a ref under refs/<namespace>/; a record is created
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
import base64
import hashlib
import json
import math
import os
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutation_pool as mp  # noqa: E402  (unchanged: the log interface, fold, claim, result_problem, Heartbeat)
import object_mutation as om  # noqa: E402  (attribution to object-id/1, the per-object report)
import pool_gitref  # noqa: E402  (the one git-ref log)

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

AUTH_ENV = "OBJQ_GIT_TOKEN"


def take_git_auth(environ: Any = None) -> dict[str, str]:
    """The queue's own credentials, taken OUT of the environment.

    The checkouts of the queue persist no credentials (persist-credentials: false), so no git command of an executor,
    a test or a mutant finds a token in .git/config. The job token reaches the queue as OBJQ_GIT_TOKEN; it is removed
    from this process's environment here, before any executor starts (so none inherits it), and handed only to the
    queue's own git calls, as the http.extraheader actions/checkout would have persisted. Empty: no token (a local
    remote, as in diff mode). It does not separate users: a process of the same user can still read an ancestor's
    initial environment; that separation is the task sandbox's (#337)."""
    env = os.environ if environ is None else environ
    token = env.pop(AUTH_ENV, "")
    if not token:
        return {}
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
    }


class GitRefLog(pool_gitref.GitRefLog):
    """The one git-ref log (scripts/pool_gitref.py, shared with the Gremlins pool), under the queue's own mirror
    prefix, plus write_many: the atomic push of a batch's claims."""

    def __init__(
        self,
        repo: str | Path,
        remote: str,
        namespace: str,
        clock: Callable[[], float] = time.time,
        git: Callable[..., subprocess.CompletedProcess] | None = None,
        auth: dict[str, str] | None = None,
    ):
        """repo: a local clone that holds the objects; remote: where the refs live; namespace: refs/<namespace>/;
        auth: take_git_auth's config, given to this log's git calls only."""
        super().__init__(
            repo,
            remote,
            namespace,
            clock=clock,
            git=git,
            mirror="refs/objq-mirror/",
            auth=auth,
        )

    def write_many(self, items: list[tuple[str, dict]]) -> bool:
        """Create several records in ONE atomic push (git push --atomic, a create-only lease per ref): all are created,
        or none (False when one of them exists already; last_conflicts then names those that exist, as far as the
        push said). Retried on an I/O error, then refused.
        """
        self.last_conflicts: list[str] = []
        recs, specs = [], []
        for rel, body in items:
            rec = {
                "schema": mp.RECORD_SCHEMA,
                **body,
                "at": self.clock(),
                "wall": self.wall(),
            }
            rec["digest"] = mp.digest(rec)
            blob = self._git("hash-object", "-w", "--stdin", data=mp.canon(rec))
            if blob.returncode:
                raise mp.PoolError(
                    "LOG_IO",
                    f"{rel}: hash-object: {blob.stderr.decode(errors='replace').strip()}",
                )
            ref = self.ref(rel)
            recs.append((rel, rec))
            specs += [
                f"--force-with-lease={ref}:",
                f"{blob.stdout.decode().strip()}:{ref}",
            ]
        leases = [x for x in specs if x.startswith("--")]
        refspecs = [x for x in specs if not x.startswith("--")]
        for attempt in range(5):
            r = self._git(
                "push", "--porcelain", "--atomic", self.remote, *leases, *refspecs
            )
            text = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
            if r.returncode == 0:
                for rel, rec in recs:
                    self.snapshot[rel] = rec
                return True
            if "already exists" in text or "stale info" in text:
                # the records whose ref exists already (the others are refused only because the push is atomic)
                self.last_conflicts = [
                    rel
                    for rel, _ in recs
                    if any(
                        self.ref(rel) in ln
                        and ("already exists" in ln or "stale info" in ln)
                        for ln in text.splitlines()
                    )
                ]
                return False
            if attempt == 4:
                raise mp.PoolError("LOG_IO", f"atomic push: {text.strip()[-400:]}")
            time.sleep(1.0 * (attempt + 1))
        return False  # not reached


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
    ts_body = taskset_body(
        all_muts,
        muts,
        owner,
        om.digest(catalogue["mutants"]),
        cost,
        tree,
        tools,
        jobs,
        min_task_seconds,
        max_task_seconds,
    )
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


def taskset_body(
    all_muts: list[dict],
    muts: list[dict],
    owner: dict[str, str | None],
    catalogue_digest: str,
    cost: dict,
    tree: str,
    tools: dict,
    jobs: int,
    min_task_seconds: float,
    max_task_seconds: float = float("inf"),
) -> dict[str, Any]:
    """The task set of any language (Go: make_tasks, Rust: make_rust_tasks): the mutants grouped by their object
    (owner; a mutant in no single object is a group of its file), the dearest object first, an object dearer than
    max_task_seconds cut into parts in source order (start_byte), the small objects of a file bundled up to
    min_task_seconds.
    """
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
            "catalogue": catalogue_digest,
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
    return {
        "schema": TASKSET_SCHEMA,
        "tree": tree,
        "tools": tools,
        "catalogue_digest": catalogue_digest,
        "catalogue_ids": sorted(m["id"] for m in all_muts),
        "tasks": tasks,
    }


def worker_plan(
    ts: dict,
    max_workers: int,
    worker_seconds: float,
    decision: str | None,
    github_output: str,
    max_seconds: float = 0.0,
) -> list[int]:
    """How many workers a task set gets: one per worker_seconds of predicted task cost, at most max_workers (all of
    them when worker_seconds is 0). With a decision file, one worker is the plan itself ("work"; the plan's prepared
    session measures, no worker job starts), else "leave". Writes measure, solo and workers to github_output; returns
    the workers. Shared by the Go and the Rust task sets.

    max_seconds (0: none): a task set predicted to cost more is not measured here at all (measure=false, "leave"),
    said aloud: a pull request has one runner and no write token, so a diff that escalates to FULL or reaches too much
    is left to mutation-pr and the nightly FULL instead of a run that cannot finish."""
    total = sum(t["cost"] for t in ts["tasks"])
    if max_seconds > 0 and total > max_seconds:
        print(
            f"NOT MEASURED HERE: the tasks are predicted at {total:.0f} s, over the {max_seconds:.0f} s of one runner "
            "(an escalation to FULL or a large diff); mutation-pr and the nightly FULL measure them"
        )
        if decision:
            Path(decision).write_text("leave\n")
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write("measure=false\nsolo=false\nworkers=[]\n")
        return []
    n = (
        min(max_workers, max(1, math.ceil(total / worker_seconds)))
        if worker_seconds > 0
        else max_workers
    )
    solo = bool(decision) and n == 1 and bool(ts["tasks"])
    if decision:
        Path(decision).write_text("work\n" if solo else "leave\n")
    workers = [] if solo or not ts["tasks"] else list(range(1, n + 1))
    with open(github_output, "a", encoding="utf-8") as fh:
        fh.write(f"measure={'true' if ts['tasks'] else 'false'}\n")
        fh.write(f"solo={'true' if solo else 'false'}\n")
        fh.write(f"workers={json.dumps(workers)}\n")
    return workers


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

    def covering_only(self) -> dict:
        """The covering map alone (its controls split over the workers): the covering line."""
        assert self.proc.stdin
        self.proc.stdin.write(json.dumps({"covering": True}) + "\n")
        self.proc.stdin.flush()
        return self._line("while computing the covering map")

    def control(self, package: str) -> dict:
        """The two control runs of one package: the control line (second_ns)."""
        assert self.proc.stdin
        self.proc.stdin.write(json.dumps({"control": package}) + "\n")
        self.proc.stdin.flush()
        return self._line(f"in the control runs of {package}")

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


class SandboxedExecutor(Executor):
    """The same session inside the task sandbox of #337 (scripts/executor_sandbox.py): every answer is checked before
    the worker records it, and a refused answer quarantines the session (its later requests are refused).
    """

    def __init__(self, argv: list[str], **session: Any):
        """Probe, start the sandboxed session and read its prepared line."""
        import executor_sandbox as xs

        self.session = xs.SandboxSession(argv=argv, **session)
        self.proc = self.session.proc  # type: ignore[assignment]
        self.quarantined = ""
        self.closed: list[str] | None = None
        self.prepared = self._line("before it was prepared")
        self.session.ready()  # the executor's own processes, before any test of it runs
        self.ready = {}

    def _line(self, when: str) -> dict:
        """As Executor._line; a refusal carries the end of the executor's stderr (it goes to a file of the session,
        not to the worker's log)."""
        try:
            return super()._line(when)
        except mp.PoolError as exc:
            raise mp.PoolError(
                exc.code, f"{exc.detail}: {self.session._log_tail()}"
            ) from exc

    def setup(self, shared: dict | None) -> dict:
        """As Executor.setup; then the executor's own processes are known."""
        ready = super().setup(shared)
        self.session.ready()
        return ready

    def measure(self, task: str, ids: list[str]) -> dict:
        """One request, one answer, proven: no process left, the worktree unchanged; else an error answer."""
        if self.quarantined:
            raise mp.PoolError(
                "ISOLATION", f"the session is quarantined: {self.quarantined}"
            )
        resp = super().measure(task, ids)
        problems = self.session.check()
        if problems:
            self.quarantined = "; ".join(problems)[:400]
            return {"task": task, "error": f"ISOLATION: {self.quarantined}"}
        return resp

    def close(self) -> None:
        """End the session; its problems are kept for the session record."""
        if self.closed is None:
            self.closed = self.session.close()
            if self.quarantined:
                self.closed.insert(0, f"QUARANTINED: {self.quarantined}")


def make_executor(a: argparse.Namespace, name: str) -> Executor:
    """The executor of a worker: a plain child, or (--isolation sandbox) the sandboxed session."""
    if getattr(a, "isolation", "process") != "sandbox":
        return Executor(a.executor)
    env = {k: os.environ[k] for k in a.sandbox_pass if k in os.environ}
    env.update(dict(kv.split("=", 1) for kv in a.sandbox_env))
    return SandboxedExecutor(
        a.executor,
        worker=name,
        repo=Path(a.repo).resolve(),
        commit=subprocess.run(
            ["git", "-C", a.repo, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip(),
        state_dir=Path(a.sandbox_state).resolve(),
        env=env,
        ro=a.sandbox_ro,
        lower=Path(a.sandbox_lower).resolve(),
        modcache=a.sandbox_modcache,
        cache_env=a.sandbox_cache_env,
        timeout=a.sandbox_timeout,
        home_copies=[
            (rel, src) for rel, src in (kv.split("=", 1) for kv in a.sandbox_home_copy)
        ],
    )


def end_session(log: GitRefLog, ex: Executor, name: str) -> list[str]:
    """Close the executor; a sandboxed one writes its session record (finalize reads it). Its problems."""
    ex.close()
    if not isinstance(ex, SandboxedExecutor):
        return []
    problems = list(ex.closed or [])
    log.write_once(f"sessions/{name}.json", ex.session.record(problems))
    return problems


def with_isolation(ts: dict, isolation: str) -> dict:
    """The task set bound to an isolation (its plan digest covers it): sandbox makes finalize require clean
    session records of every worker whose results it accepts."""
    if isolation == "process":
        return ts
    body = {k: v for k, v in ts.items() if k != "plan_digest"}
    body["isolation"] = isolation
    return {**body, "plan_digest": mp.digest(body)}


def control_timeout_ms(second_ns: list[int]) -> int:
    """objmutexec's timeoutRule: max(10 s, 5 x the slowest second control run), in whole milliseconds."""
    return max(10_000_000_000, 5 * max(second_ns, default=0)) // 1_000_000


CONTROL_CHUNK = (
    3  # packages with tests per claimed chunk of control runs (shared_setup_split)
)


def test_packages(root: str = ".") -> list[str]:
    """The packages of the module with tests (go list), sorted: every package a covering test can come from."""
    r = subprocess.run(
        [
            "go",
            "list",
            "-f",
            "{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}",
            "./...",
        ],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if r.returncode:
        raise mp.PoolError("CONTROL", f"go list: {r.stderr.strip()[-300:]}")
    return sorted(p for p in r.stdout.split() if p)


def shared_setup_split(
    shared: GitRefLog,
    executor: Executor,
    name: str,
    wait: float,
    out=print,
    packages=test_packages,
) -> dict | None:
    """shared_setup with the control runs split over the workers, run WHILE the covering map is computed (CIR-01 P3):
    the shared map, or None after a fallback to computing everything here.

    Every worker announces itself (<key>/present/<worker>). The first to create <key>/claim.json publishes the packages
    with tests (packages(); every covering package is one of them) in chunks of CONTROL_CHUNK
    (<key>/control-deal.json), then computes the covering map alone and publishes it (<key>/covering-map.json). The
    others claim free chunks meanwhile, one at a time (create-only <key>/control-claim/<i>.json; who is free takes the
    next, so nobody has to know in advance which workers come), and publish each package's second run's duration, or
    that it does not pass (<key>/control/<i>.json); the claiming worker joins after its map. The timeout rule (control_timeout_ms, objmutexec's) is applied to the
    covering packages only, so a package that covers nothing changes nothing, as before; a covering package that does
    not pass unmutated is refused (CONTROL), as objmutexec refuses it. Every worker applies it to the same records;
    the first publishes <key>/covering.json, which a later worker takes as it is. Controls a dealt worker does not
    publish within `wait` are run by the waiting workers; no deal or map within `wait`: computed here.
    """
    key = executor.prepared["prepared_digest"]
    shared.write_once(f"{key}/present/{name}.json", {"kind": "present", "worker": name})
    shared.refresh()
    rec = shared.one(f"{key}/covering.json")
    if rec:
        return rec["shared"]
    if shared.write_once(
        f"{key}/claim.json", {"kind": "covering-claim", "worker": name}
    ):
        pkgs = packages()
        deal = {
            "kind": "control-deal",
            "worker": name,
            "packages": pkgs,
            "chunks": [
                pkgs[i : i + CONTROL_CHUNK] for i in range(0, len(pkgs), CONTROL_CHUNK)
            ],
        }
        shared.write_once(f"{key}/control-deal.json", deal)
        cov = executor.covering_only()
        cmap_new = {
            "kind": "covering-map",
            "worker": name,
            "shared": cov["shared"],
            "packages": list(cov["packages"]),
            "covering_ms": cov.get("covering_ms", 0),
        }
        shared.write_once(f"{key}/covering-map.json", cmap_new)
        cmap: dict | None = cmap_new
        out(
            f"{name}: computed and shared the covering map of {key[:16]} (covering {cov.get('covering_ms', 0)} ms;"
            f" the controls of {len(pkgs)} packages with tests in {len(deal['chunks'])} chunks claimed by the others"
            " meanwhile)"
        )
    else:
        deadline = time.time() + wait
        deal = None
        while deal is None:
            shared.refresh()
            rec = shared.one(f"{key}/covering.json")
            if rec:
                out(f"{name}: took the covering map of {key[:16]} from {rec['worker']}")
                return rec["shared"]
            deal = shared.one(f"{key}/control-deal.json")
            if deal is None:
                if time.time() >= deadline:
                    out(
                        f"{name}: no control deal within {wait:.0f}s, computing its own"
                    )
                    return None
                time.sleep(2)
        cmap = None
    assert deal is not None
    t0 = time.time()

    def run(pkgs: list[str]) -> dict[str, dict]:
        res = {}
        for p in pkgs:
            c = executor.control(p)
            res[p] = {
                "passed": bool(c.get("passed", True)),
                "second_ns": int(c["second_ns"]),
                "exit_code": c.get("exit_code", 0),
            }
        return res

    # claim free chunks one by one (create-only), from a place of this worker's own in the list, and run them
    mine: list[str] = []
    chunks = deal["chunks"]
    start = int(hashlib.sha256(name.encode()).hexdigest(), 16) % max(len(chunks), 1)
    shared.refresh()
    for i in [(start + j) % len(chunks) for j in range(len(chunks))] if chunks else []:
        if shared.one(f"{key}/control-claim/{i}.json") or shared.one(
            f"{key}/covering.json"
        ):
            continue
        if shared.write_once(
            f"{key}/control-claim/{i}.json",
            {"kind": "control-claim", "worker": name, "chunk": i},
        ):
            shared.write_once(
                f"{key}/control/{i}.json",
                {
                    "kind": "control",
                    "worker": name,
                    "chunk": i,
                    "controls": run(chunks[i]),
                },
            )
            mine += chunks[i]
    deadline = time.time() + wait
    while True:
        shared.refresh()
        rec = shared.one(f"{key}/covering.json")
        if rec:
            full = rec["shared"]
            break
        cmap = cmap or shared.one(f"{key}/covering-map.json")
        got: dict[str, dict] = {}
        for r in shared.records(f"{key}/control").values():
            got.update(r["controls"])
        need = cmap["packages"] if cmap else deal["packages"]
        missing = [p for p in need if p not in got]
        if cmap and not missing:
            full = None
            break
        if time.time() >= deadline:
            if cmap is None:
                out(f"{name}: no covering map within {wait:.0f}s, computing its own")
                return None
            out(
                f"{name}: the controls of {len(missing)} package(s) did not come within {wait:.0f}s; running them here"
            )
            late = run(missing)
            shared.write_once(
                f"{key}/control/{name}-takeover.json",
                {"kind": "control", "worker": name, "controls": late},
            )
            got.update(late)
            full = None
            break
        time.sleep(1)
    if full is None:
        assert cmap is not None
        failing = [p for p in cmap["packages"] if not got[p]["passed"]]
        if failing:
            raise mp.PoolError(
                "CONTROL",
                f"covering package(s) do not pass unmutated: {', '.join(failing[:5])}"
                f" (exit {got[failing[0]]['exit_code']})",
            )
        full = dict(
            cmap["shared"],
            timeout_ms=control_timeout_ms(
                [got[p]["second_ns"] for p in cmap["packages"]]
            ),
        )
        if not shared.write_once(
            f"{key}/covering.json",
            {"kind": "covering", "worker": name, "shared": full, "split": True},
        ):
            shared.refresh()
            rec = shared.one(f"{key}/covering.json")
            if rec:
                full = rec["shared"]
    out(
        f"{name}: timeout {full['timeout_ms']} ms from the controls of the covering packages"
        f" ({len(mine)} of {len(deal['packages'])} packages with tests here, {time.time() - t0:.1f}s from the deal)"
    )
    return full


def shared_setup(
    shared: GitRefLog,
    executor: Executor,
    name: str,
    wait: float,
    out=print,
    split_control: bool = False,
) -> dict | None:
    """The covering map of this prepared session from another worker, or None after computing it here.

    The first worker to create <PreparedDigest>/claim.json computes the map (executor.setup) and publishes it; the
    others wait for it. A map is taken only for the same PreparedDigest (go-mutants' key for reusing evidence between
    sessions; objmutexec refuses any other). If it does not come within `wait`, a worker computes its own.
    """
    if split_control:
        return shared_setup_split(shared, executor, name, wait, out)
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
        out(
            f"{name}: computed and shared the covering map of {key[:16]}"
            f" (prepare {ready.get('prepare_ms', 0)} ms, covering {ready.get('covering_ms', 0)} ms,"
            f" control {ready.get('control_ms', 0)} ms, timeout {ready.get('timeout_ms', 0)} ms)"
        )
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


# --------------------------------------------------------------------------- weighted, batched claims (CIR-01 P3)


def task_weight(task: dict, seconds: dict[str, float] | None, jobs: int) -> float:
    """The expected wall seconds of a task: from measured seconds per mutant when every mutant of the task has one
    (a task runs `jobs` mutants at once, so it lasts at least its longest mutant and at least its sum over `jobs`),
    else the task set's predicted cost. Only the order of claims depends on it, never what is measured.
    """
    if seconds and all(i in seconds for i in task["expected"]):
        d = [seconds[i] for i in task["expected"]]
        return max(max(d, default=0.0), sum(d) / max(jobs, 1))
    return float(task["cost"])


def claim_batch(
    log: GitRefLog,
    ts: dict,
    policy: dict,
    worker: str,
    weights: dict[str, float],
    states: dict[str, dict] | None = None,
) -> list[tuple[dict, int]]:
    """Claim a batch of READY tasks in ONE atomic push: the heaviest READY task first, then the next heaviest while the
    batch holds fewer than policy["batch_size"] tasks and its weight stays within max(the first task's weight,
    policy["batch_weight_seconds"]); so a heavy task is claimed alone and small ones together.

    Every task keeps its own claim record and epoch (claims/<task>/<epoch+1>), exactly as a single claim; the push
    creates all of them or none. When another worker got a task of the batch first, the refused push says which one:
    it is struck from this worker's candidates and the next batch is built from the rest, WITHOUT reading the log
    again (as mutation_pool.claim moves on to its next candidate); so the workers spread over the head of the list
    instead of all re-reading and aiming at the same task. A worker that starts late begins with the heaviest task
    still free. [] when no candidate is left (the caller reads the log again) or the log is sealed.
    """
    if log.sealed():
        return []
    size = int(policy.get("batch_size", 1))
    cap = float(policy.get("batch_weight_seconds", 0.0))
    if states is None:
        states = mp.fold(log, ts, policy, log.clock())
    ready = sorted(
        (t for t in ts["tasks"] if states[t["task_id"]]["state"] == "READY"),
        key=lambda t: (-weights[t["task_id"]], t["task_id"]),
    )
    while ready:
        limit = max(weights[ready[0]["task_id"]], cap)
        batch, load = [ready[0]], weights[ready[0]["task_id"]]
        for t in ready[1:]:
            if len(batch) >= size:
                break
            if load + weights[t["task_id"]] <= limit:
                batch.append(t)
                load += weights[t["task_id"]]
        got = [(t, states[t["task_id"]]["epoch"] + 1) for t in batch]
        recs = [
            (
                f"claims/{mp.plain(t['task_id'])}/{mp.epoch_name(e)}",
                {
                    "kind": "claim",
                    "task_id": t["task_id"],
                    "epoch": e,
                    "worker": worker,
                    "lease_seconds": policy["lease_seconds"],
                    "batch": len(got),
                },
            )
            for t, e in got
        ]
        if log.write_many(recs):
            return got
        # unnamed by the push: strike the whole batch (its free tasks come back with the next read of the log)
        taken = set(log.last_conflicts) or {r for r, _ in recs}
        gone = {t["task_id"] for (t, _), (r, _) in zip(got, recs) if r in taken}
        ready = [t for t in ready if t["task_id"] not in gone]
    return []


class BatchHeartbeat(threading.Thread):
    """Beats for every claimed task of a batch that is not finished yet, all in one atomic push per interval, so a task
    waiting behind others of its batch keeps its lease (the records are mutation_pool.Heartbeat's).
    """

    def __init__(self, log: GitRefLog, worker: str, interval: float):
        """Beats of `worker` every `interval` seconds into `log`."""
        super().__init__(daemon=True)
        self.log, self.worker, self.interval = log, worker, interval
        self.pending: dict[tuple[str, int], int] = {}
        self.lock = threading.Lock()
        self.halt = threading.Event()

    def add(self, task_id: str, epoch: int) -> None:
        """Beat for (task, epoch) from now on: it is claimed and waits or runs."""
        with self.lock:
            self.pending[(task_id, epoch)] = 0

    def done(self, task_id: str, epoch: int) -> None:
        """No more beats for (task, epoch): its records are written."""
        with self.lock:
            self.pending.pop((task_id, epoch), None)

    def run(self) -> None:
        """Every interval, one atomic push of a beat for every pending task, until stopped."""
        while not self.halt.wait(self.interval):
            with self.lock:
                for k in self.pending:
                    self.pending[k] += 1
                items = [
                    (
                        f"beats/{mp.plain(tid)}/{e:06d}/{n:06d}.json",
                        {
                            "kind": "beat",
                            "task_id": tid,
                            "epoch": e,
                            "worker": self.worker,
                        },
                    )
                    for (tid, e), n in self.pending.items()
                ]
            if items:
                self.log.write_many(items)

    def stop(self) -> None:
        """Stop beating and wait for the thread."""
        self.halt.set()
        self.join()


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


def batch_worker(
    log: GitRefLog,
    ts: dict,
    policy: dict,
    name: str,
    executor: Executor,
    seconds: dict[str, float] | None = None,
    poll: float = 5.0,
    out=print,
    shared: GitRefLog | None = None,
    share_wait: float = 600.0,
) -> dict:
    """worker() with weighted, batched claims (claim_batch): the heaviest tasks first, small ones claimed together.

    The log is read once per batch, not once per task; the tasks of a batch are measured one after the other, each
    with its own result and cleanup (created in one atomic push), and BatchHeartbeat keeps every unfinished task of the
    batch alive. Standby and leaving are worker()'s. Records, epochs, fencing and finalize are unchanged.
    """
    check_taskset(ts)
    session_ids = sorted(m["id"] for m in executor.prepared["mutants"])
    if session_ids != ts["catalogue_ids"]:
        raise mp.PoolError(
            "CATALOGUE_DRIFT",
            f"the prepared session holds {len(session_ids)} mutants, the task set {len(ts['catalogue_ids'])}",
        )
    jobs = int(policy.get("jobs", 4))
    weights = {t["task_id"]: task_weight(t, seconds, jobs) for t in ts["tasks"]}
    t_setup = time.time()
    taken = (
        shared_setup(
            shared,
            executor,
            name,
            share_wait,
            out,
            split_control=bool(policy.get("split_control")),
        )
        if shared
        else None
    )
    if not executor.ready:
        executor.setup(taken)
    setup_s = time.time() - t_setup
    log.refresh()
    log.write_once(
        f"workers/{name}.json",
        {
            "kind": "worker",
            "worker": name,
            "batch": {
                "size": int(policy.get("batch_size", 1)),
                "weight_seconds": float(policy.get("batch_weight_seconds", 0.0)),
                "weighted_by_measured_seconds": bool(seconds),
            },
            "ready": {
                k: v
                for k, v in executor.ready.items()
                if k not in ("mutants", "shared")
            },
        },
    )
    done = batches = 0
    measure_s = push_s = claim_s = 0.0
    standby = False
    beat = BatchHeartbeat(log, name, policy["heartbeat_seconds"])
    beat.start()
    try:
        while True:
            t0 = time.time()
            log.refresh()
            states = mp.fold(log, ts, policy, log.clock())
            if mp.all_final(states):
                break
            got = claim_batch(log, ts, policy, name, weights, states)
            claim_s += time.time() - t0
            if not got:
                if not standby and not any(
                    st["state"] == "READY" for st in states.values()
                ):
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
            batches += 1
            for task, epoch in got:
                beat.add(task["task_id"], epoch)
            for task, epoch in got:
                tid = mp.plain(task["task_id"])
                t1 = time.time()
                resp = executor.measure(task["task_id"], task["expected"])
                secs = time.time() - t1
                measure_s += secs
                if resp.get("error"):
                    recs = [
                        (
                            f"failed/{tid}/{mp.epoch_name(epoch)}",
                            {
                                "kind": "failed",
                                "task_id": task["task_id"],
                                "epoch": epoch,
                                "worker": name,
                                "error": resp["error"],
                            },
                        )
                    ]
                    out(
                        f"{name}: task {tid[:12]} epoch {epoch} FAILED: {resp['error'][:200]}"
                    )
                else:
                    recs = [
                        (
                            f"results/{tid}/{mp.epoch_name(epoch)}",
                            {
                                "kind": "result",
                                "plan_digest": ts["plan_digest"],
                                "task_id": task["task_id"],
                                "epoch": epoch,
                                "input_merkle_hash": task["input_merkle_hash"],
                                "worker": name,
                                "seconds": round(secs, 3),
                                "mutants": [
                                    {
                                        "id": v["id"],
                                        "status": v["status"],
                                        "duration_ms": v.get("duration_ms", 0),
                                        **(
                                            {"retimed": True}
                                            if v.get("retimed")
                                            else {}
                                        ),
                                        **(
                                            {"attempts": v["attempts"]}
                                            if v.get("attempts")
                                            else {}
                                        ),
                                    }
                                    for v in resp["mutants"]
                                ],
                            },
                        ),
                        (
                            f"cleanup/{tid}/{mp.epoch_name(epoch)}",
                            {
                                "kind": "cleanup",
                                "task_id": task["task_id"],
                                "epoch": epoch,
                                "worker": name,
                                "ok": True,
                                "problems": [],
                            },
                        ),
                    ]
                t2 = time.time()
                written = log.write_many(recs)
                push_s += time.time() - t2
                beat.done(task["task_id"], epoch)
                if not written:
                    # a newer epoch fenced this one (its lease ran out): the records of this epoch are not accepted
                    out(
                        f"{name}: task {tid[:12]} epoch {epoch}: records exist already, fenced"
                    )
                    continue
                if not resp.get("error"):
                    done += 1
                out(
                    f"{name}: task {tid[:12]} ({len(task['expected'])} mutants, weight "
                    f"{weights[task['task_id']]:.0f}s, batch of {len(got)}) in {secs:.1f}s"
                )
    finally:
        beat.stop()
    return {
        "worker": name,
        "tasks": done,
        "batches": batches,
        "setup_seconds": round(setup_s, 1),
        "measure_seconds": round(measure_s, 1),
        "record_push_seconds": round(push_s, 1),
        "claim_seconds": round(claim_s, 1),
    }


# --------------------------------------------------------------------------- static assignment (CIR-01 P3)


def static_assignment(ts: dict, count: int) -> list[list[dict]]:
    """The tasks of the task set in `count` fixed shares, decided before any worker starts: longest processing time
    first (dearest task to the least loaded share; ties by task id, then by share number), so every worker computes
    the same shares from the task set alone. The tasks, their ids and their content are the task set's, unchanged.
    """
    if count < 1:
        raise mp.PoolError("STATIC", f"{count} shares")
    shares: list[list[dict]] = [[] for _ in range(count)]
    load = [0.0] * count
    for t in sorted(ts["tasks"], key=lambda t: (-t["cost"], t["task_id"])):
        k = min(range(count), key=lambda i: (load[i], i))
        shares[k].append(t)
        load[k] += t["cost"]
    return shares


def static_worker(
    log: GitRefLog,
    ts: dict,
    policy: dict,
    name: str,
    executor: Executor,
    index: int,
    count: int,
    out=print,
    shared: GitRefLog | None = None,
    share_wait: float = 600.0,
) -> dict:
    """Measure share `index` (1-based) of static_assignment(ts, count), with the queue's records but without its
    coordination: no refresh of the log between tasks and no race for a claim.

    The records are the dynamic worker's, unchanged (claim, heartbeat, result, cleanup, failed; epoch 1), so finalize,
    the fencing of epochs and the exactly-once acceptance are the same. Only their writing differs: the result and the
    cleanup of a task and the claim of the next one are created in one atomic push. A claim that already exists means
    that someone else holds the task: refused (STATIC_CONFLICT), never measured twice. A failed task is recorded and
    not retried: like a static shard, the run then has a task that is not DONE and finalize refuses it.
    """
    check_taskset(ts)
    if not 1 <= index <= count:
        raise mp.PoolError("STATIC", f"share {index} of {count}")
    session_ids = sorted(m["id"] for m in executor.prepared["mutants"])
    if session_ids != ts["catalogue_ids"]:
        raise mp.PoolError(
            "CATALOGUE_DRIFT",
            f"the prepared session holds {len(session_ids)} mutants, the task set {len(ts['catalogue_ids'])}",
        )
    t_setup = time.time()
    taken = shared_setup(shared, executor, name, share_wait, out) if shared else None
    if not executor.ready:
        executor.setup(taken)
    setup_s = time.time() - t_setup
    mine = static_assignment(ts, count)[index - 1]
    out(
        f"{name}: static share {index}/{count}: {len(mine)} tasks, {sum(t['cost'] for t in mine):.0f} s predicted"
    )
    log.write_once(
        f"workers/{name}.json",
        {
            "kind": "worker",
            "worker": name,
            "static": {"index": index, "count": count, "tasks": len(mine)},
            "ready": {
                k: v
                for k, v in executor.ready.items()
                if k not in ("mutants", "shared")
            },
        },
    )

    def claim_body(t: dict) -> tuple[str, dict]:
        return (
            f"claims/{mp.plain(t['task_id'])}/{mp.epoch_name(1)}",
            {
                "kind": "claim",
                "task_id": t["task_id"],
                "epoch": 1,
                "worker": name,
                "lease_seconds": policy["lease_seconds"],
            },
        )

    push_s = measure_s = 0.0
    done = failed = 0
    t0 = time.time()
    if mine and not log.write_many([claim_body(mine[0])]):
        raise mp.PoolError(
            "STATIC_CONFLICT", f"{mine[0]['task_id'][:20]} is claimed already"
        )
    push_s += time.time() - t0
    for i, task in enumerate(mine):
        tid = mp.plain(task["task_id"])
        beat = mp.Heartbeat(log, task["task_id"], 1, name, policy["heartbeat_seconds"])
        beat.start()
        t0 = time.time()
        try:
            resp = executor.measure(task["task_id"], task["expected"])
        finally:
            beat.stop()
        seconds = time.time() - t0
        measure_s += seconds
        nxt = [claim_body(mine[i + 1])] if i + 1 < len(mine) else []
        if resp.get("error"):
            recs = [
                (
                    f"failed/{tid}/{mp.epoch_name(1)}",
                    {
                        "kind": "failed",
                        "task_id": task["task_id"],
                        "epoch": 1,
                        "worker": name,
                        "error": resp["error"],
                    },
                )
            ]
            failed += 1
            out(f"{name}: task {tid[:12]} FAILED (not retried): {resp['error'][:200]}")
        else:
            recs = [
                (
                    f"results/{tid}/{mp.epoch_name(1)}",
                    {
                        "kind": "result",
                        "plan_digest": ts["plan_digest"],
                        "task_id": task["task_id"],
                        "epoch": 1,
                        "input_merkle_hash": task["input_merkle_hash"],
                        "worker": name,
                        "seconds": round(seconds, 3),
                        "mutants": [
                            {
                                "id": v["id"],
                                "status": v["status"],
                                "duration_ms": v.get("duration_ms", 0),
                                **({"retimed": True} if v.get("retimed") else {}),
                                **(
                                    {"attempts": v["attempts"]}
                                    if v.get("attempts")
                                    else {}
                                ),
                            }
                            for v in resp["mutants"]
                        ],
                    },
                ),
                (
                    f"cleanup/{tid}/{mp.epoch_name(1)}",
                    {
                        "kind": "cleanup",
                        "task_id": task["task_id"],
                        "epoch": 1,
                        "worker": name,
                        "ok": True,
                        "problems": [],
                    },
                ),
            ]
            done += 1
        t1 = time.time()
        if not log.write_many(recs + nxt):
            raise mp.PoolError(
                "STATIC_CONFLICT",
                f"a record of {tid[:20]} or the claim of the next task exists already",
            )
        push_s += time.time() - t1
        out(
            f"{name}: task {tid[:12]} ({len(task['expected'])} mutants) in {seconds:.1f}s"
        )
    return {
        "worker": name,
        "static": f"{index}/{count}",
        "tasks": done,
        "failed": failed,
        "setup_seconds": round(setup_s, 1),
        "measure_seconds": round(measure_s, 1),
        "record_push_seconds": round(push_s, 1),
    }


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
        if ts.get("isolation") == "sandbox":
            w = st["result"]["worker"]
            rec = log.one(f"sessions/{w}.json")
            if not rec or rec.get("isolation") != "sandbox" or rec.get("problems"):
                raise mp.PoolError(
                    "ISOLATION",
                    f"{t['task_id'][:20]}: worker {w} has "
                    + (
                        f"session problems {rec['problems'][:3]}"
                        if rec
                        else "no sandboxed session record"
                    ),
                )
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


def add_isolation_args(p: argparse.ArgumentParser) -> None:
    """--isolation and the sandbox's paths (covering and worker: the commands that run an executor)."""
    p.add_argument("--isolation", choices=("process", "sandbox"), default="process")
    p.add_argument(
        "--sandbox-state",
        default=os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "objq-sandbox"),
    )
    p.add_argument(
        "--sandbox-lower",
        default=os.path.join(os.environ.get("RUNNER_TEMP", "/tmp"), "objq-lower"),
    )
    p.add_argument("--sandbox-modcache", default="/usr")
    p.add_argument(
        "--sandbox-ro",
        action="append",
        default=[],
        help="a path put back read-only (repeatable)",
    )
    p.add_argument(
        "--sandbox-env",
        action="append",
        default=[],
        help="K=V in the session's environment",
    )
    p.add_argument(
        "--sandbox-pass",
        action="append",
        default=["PATH", "LANG"],
        help="a variable copied in",
    )
    p.add_argument(
        "--sandbox-cache-env",
        default="GOCACHE",
        help="the variable naming the overlaid build cache",
    )
    p.add_argument("--sandbox-timeout", type=float, default=10800.0)
    p.add_argument(
        "--sandbox-home-copy",
        action="append",
        default=[],
        help="REL=SRC: a copy of SRC at HOME/REL of the session, writable by it (repeatable)",
    )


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
    p.add_argument("--isolation", choices=("process", "sandbox"), default="process")
    p.add_argument(
        "--max-seconds",
        type=float,
        default=0.0,
        help="with --github-output: a task set predicted over this many seconds is not measured (0: no limit)",
    )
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
    add_isolation_args(c)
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
            q.add_argument(
                "--if-absent",
                action="store_true",
                help="every worker publishes the plan's task set: the first creates it, the others find the same one "
                "(another one is refused)",
            )
    w = sub.choices["worker"]
    add_isolation_args(w)
    w.add_argument("--name", required=True)
    w.add_argument("--executor", nargs=argparse.REMAINDER, required=True)
    w.add_argument("--wait-taskset", type=float, default=900.0)
    w.add_argument(
        "--seconds",
        help="measured seconds per mutant (objqueue-mutant-seconds/1): with a policy batch_size, the weight of a task",
    )
    w.add_argument(
        "--static",
        metavar="K/N",
        help="measure share K of N fixed shares of the task set (static_assignment), without the queue's coordination",
    )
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
            ts = with_isolation(ts, a.isolation)
            om.write(a.out, ts)
            if a.github_output:
                worker_plan(
                    ts,
                    a.max_workers,
                    a.worker_seconds,
                    a.decision,
                    a.github_output,
                    a.max_seconds,
                )
            print(
                f"{len(ts['tasks'])} tasks, {len(ts['catalogue_ids'])} mutants, plan {ts['plan_digest']}"
            )
            return 0
        auth = take_git_auth()  # before any executor starts: none inherits the token
        log = GitRefLog(a.repo, a.remote, a.namespace, auth=auth)
        if a.cmd == "covering":
            ex = make_executor(a, "plan")
            shared_log = GitRefLog(
                a.repo, a.remote, a.namespace.rstrip("/") + "-shared", auth=auth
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
                    if "batch_size" in policy:  # as the worker command decides
                        acct = batch_worker(
                            log, ts, policy, "plan", ex, None, shared=shared_log
                        )
                    else:
                        acct = worker(log, ts, policy, "plan", ex, shared=shared_log)
                    print(json.dumps(acct))
                else:
                    print(
                        f"plan: leaving the queue to the workers ({said or 'no decision'})"
                    )
            problems = end_session(log, ex, "plan")
            if problems:
                raise mp.PoolError("ISOLATION", f"plan: {problems[:5]}")
            return 0
        if a.cmd == "publish":
            ts = om.read(a.taskset, "task set")
            check_taskset(ts)
            if not log.write_once("taskset.json", {"kind": "taskset", "taskset": ts}):
                if not a.if_absent:
                    raise mp.PoolError(
                        "TASKSET", "a task set is already published in this namespace"
                    )
                if wait_taskset(log, 60.0) != ts:
                    raise mp.PoolError(
                        "TASKSET",
                        "another task set is already published in this namespace",
                    )
                print("the same task set is already published")
            return 0
        shared = GitRefLog(
            a.repo, a.remote, a.namespace.rstrip("/") + "-shared", auth=auth
        )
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
            if a.static:
                share, shares = (int(x) for x in a.static.split("/"))
                ex = make_executor(a, a.name)
                print(
                    f"{a.name}: session prepared {json.dumps({key: v for key, v in ex.prepared.items() if key != 'mutants'})}"
                )
                try:
                    acct = static_worker(
                        log, ts, policy, a.name, ex, share, shares, shared=shared
                    )
                finally:
                    problems = end_session(log, ex, a.name)
                print(json.dumps(acct))
                if problems:
                    raise mp.PoolError("ISOLATION", f"{a.name}: {problems[:5]}")
                return 0 if not acct["failed"] else 2
            why = work_for(log, ts, policy)
            if not why:
                print(
                    "nothing to do: every task is claimed and every standby slot taken; leaving before preparing"
                )
                return 0
            print(f"{why}; preparing")
            ex = make_executor(a, a.name)
            print(
                f"{a.name}: session prepared {json.dumps({k: v for k, v in ex.prepared.items() if k != 'mutants'})}"
            )
            if "batch_size" in policy:
                secs = (
                    om.read(a.seconds, "mutant seconds")["seconds"]
                    if a.seconds
                    else None
                )
                try:
                    acct = batch_worker(
                        log, ts, policy, a.name, ex, secs, shared=shared
                    )
                finally:
                    problems = end_session(log, ex, a.name)
            else:
                try:
                    acct = worker(log, ts, policy, a.name, ex, shared=shared)
                finally:
                    problems = end_session(log, ex, a.name)
            print(json.dumps(acct))
            if problems:
                raise mp.PoolError("ISOLATION", f"{a.name}: {problems[:5]}")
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
