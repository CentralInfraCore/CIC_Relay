#!/usr/bin/env python3
"""A dynamic worker pool over the unchanged Go mutation plan (CIR-01; not used by any gate).

The plan (`go_shards.py plan`, mutation-plan/2), the measurement of one unit (`go_shards.run_unit`), the completeness
check (`go_shards.verify`) and the judgement (`go_shards.judge` -> gremlins_gate) are used as they are. What is new is
only how the units of the plan reach a machine: long-lived workers pull them from an append-only log, one at a time,
each in a disposable worktree, and the accepted results are handed back to the verifier as the very shard reports
the plan describes (CentralInfraResearch/CIC_Relay docs/research/cir-01/P0-FELTARAS.md, sections 5-6). The log is a
local directory, or with --log-remote git refs shared by workers on several machines (scripts/pool_gitref.py).

  tasks      the task view of a plan: one task per unit, derived from the plan, never a second source of truth
  run        start W workers on a plan, wait until every task is final, then seal
  worker     one long-lived worker: initialise once, then claim -> worktree -> run_unit -> result -> cleanup
  seal       fold the log, rebuild the shard reports, run the unchanged verify + judge, write the seal once
  check-seal recompute a sealed evidence package from its files and refuse any change
  audit      every record that arrived after the seal, as an audit event; the seal never changes
  compare    mutant by mutant: two verdict sources over one plan (B vs B, B vs C)
  remeasure  the mutants a comparison found split, measured again one at a time on both paths
  exec-unit  (internal) measure one unit inside a worktree, in its own session and environment

Contracts (versioned):
  pool-policy/1     lease, heartbeat, attempts, workers, gremlins workers, the environment of a task; only the order
                    and place of work depend on it, never the task set, the mutants or the thresholds
  pool-task-set/1   the tasks of one plan at one commit: task_id, owner shard, expected mutants, cost, input hash
  pool-record/1     one write-once log record (claim, beat, result, cleanup, failed, init, quarantine), self-digested
  pool-seal/1       the sealed verdict: accepted result per task, the rebuilt reports, verify + judge, the cidag root
  pool-audit/1      an event after the seal (a late result, a late claim, a conflict); it never alters the seal

Identities: task_id = H("CICTASKv1\\0" || canon({plan, unit})) names a task of one plan. input_merkle_hash =
H("CICINPUTv1\\0" || canon(...)) names what is measured: the mutants, the blobs of the package and of its in-module
import closure, go.mod, go.sum, the tool pins, the gremlins configuration, the timeout rule and the build environment.
The number of workers, the policy, the cost table and the order do not enter it.

A result is accepted only if it belongs to the highest epoch of its task (fencing), its content is exactly what the
plan expects (plan digest, task, input hash, the planned mutants) and the worker proved a clean teardown afterwards
(no process left, no file left, the worktree removed). A result of an older epoch is never accepted: before the seal
it is compared with the accepted one (a differing verdict other than KILLED <-> TIMED OUT is a MEASUREMENT_CONFLICT,
the verdict fails); after the seal it becomes an audit event.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, cast

sys.path.insert(0, str(Path(__file__).resolve().parent))

import go_shards as g  # noqa: E402  the plan, the unit measurement, verify and judge, unchanged
import pool_sandbox as sb  # noqa: E402  the life-cycle isolation of a task (policy isolation = sandbox)

POLICY_SCHEMA = "pool-policy/1"
TASKSET_SCHEMA = "pool-task-set/1"
RECORD_SCHEMA = "pool-record/1"
SEAL_SCHEMA = "pool-seal/1"
AUDIT_SCHEMA = "pool-audit/1"
COMPARE_SCHEMA = "pool-compare/1"
REMEASURE_SCHEMA = "pool-remeasure/1"
TASK_PREFIX = b"CICTASKv1\x00"
INPUT_PREFIX = b"CICINPUTv1\x00"
# the rule of go_shards.run_unit that repeats a unit with one gremlins worker when timeouts dominate; part of what
# is measured, so a change of it is a change of the input hash
RULES = "go_shards.run_unit/timeouts-dominate-repeat/1+git-ceiling-at-the-worktree/1+git-hidden-from-the-task/1"
# git-ceiling-at-the-worktree: a task runs with GIT_CEILING_DIRECTORIES at its worktree, so a git command of a test (or
# of a mutant of the code it tests) run inside a package directory cannot find and change the measured repository.
# Measured: the mutant `if dir != ""` -> `if dir == ""` of core/nexus/iac/source_git.go runs `git fetch origin` and
# `git checkout main` in the package directory; without the ceiling it survives and moves the measured tree to main.
# git-hidden-from-the-task: the ceiling does not reach a copy of the tree that a tool makes elsewhere (gremlins measures
# in copies of the module, and a copied .git link still names the worktree's repository: measured, HEAD moved under the
# ceiling). So while the task runs, the worktree has no .git at all; the teardown puts it back before checking.
DETECTED = frozenset(
    {"KILLED", "TIMED OUT"}
)  # gremlins_gate: killed + timed out is a detection, the split is load
WORKFLOW = "cir-01-pool"
STEP_IDS = ("plan", "execute", "verify")
PR_SET_CHILD_SUBREAPER = 36


class PoolError(Exception):
    """A refusal of the pool; carries a machine-readable code like go_shards.ShardError."""

    def __init__(self, code: str, detail: str):
        """Keep the code and the sentence."""
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------- canonical bytes and digests


def canon(obj: object) -> bytes:
    """The canonical JSON bytes (sorted keys, no whitespace); within the cidag profile they equal pkg/canonicaljson."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def digest(obj: object, prefix: bytes = b"") -> str:
    """`sha256:<hex>` of prefix || canon(obj)."""
    return "sha256:" + hashlib.sha256(prefix + canon(obj)).hexdigest()


def file_digest(path: str | Path) -> str:
    """`sha256:<hex>` of the raw bytes of a file."""
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def plain(d: str) -> str:
    """The hex part of a `sha256:` digest, for a file or directory name."""
    return d.split(":", 1)[1]


# --------------------------------------------------------------------------- policy and CPU quota


def load_policy(path: str | Path) -> dict:
    """Read and check a pool-policy/1 document; anything outside its shape is refused (POLICY_INVALID)."""
    p = g.read_json(path, "policy")

    def num(key: str, integer: bool = False, low: float = 0) -> None:
        """A positive number (an integer if asked) above low."""
        v = p.get(key)
        ok = isinstance(v, (int, float)) and not isinstance(v, bool) and v > low
        if not ok or (integer and not isinstance(v, int)):
            raise PoolError("POLICY_INVALID", f"{path}: {key} is {v!r}")

    if p.get("schema") != POLICY_SCHEMA:
        raise PoolError("POLICY_INVALID", f"{path}: schema is not {POLICY_SCHEMA}")
    for key in ("lease_seconds", "heartbeat_seconds", "task_timeout_seconds"):
        num(key)
    for key in ("max_attempts", "workers", "gremlins_workers"):
        num(key, integer=True)
    if "gocache_max_mb" in p:
        num("gocache_max_mb", integer=True)
    if p["heartbeat_seconds"] * 2 > p["lease_seconds"]:
        raise PoolError(
            "POLICY_INVALID", f"{path}: two heartbeats must fit into one lease"
        )
    if p.get("priority") != "longest-first" or not isinstance(p.get("affinity"), bool):
        raise PoolError(
            "POLICY_INVALID", f"{path}: priority longest-first, affinity a bool"
        )
    if not isinstance(p.get("env_pass"), list) or not all(
        isinstance(k, str) for k in p["env_pass"]
    ):
        raise PoolError("POLICY_INVALID", f"{path}: env_pass is a list of names")
    if not isinstance(p.get("env_set"), dict) or not all(
        isinstance(v, str) for v in p["env_set"].values()
    ):
        raise PoolError("POLICY_INVALID", f"{path}: env_set maps names to strings")
    if p.get("isolation", "process") not in ("process", "sandbox"):
        raise PoolError("POLICY_INVALID", f"{path}: isolation is process or sandbox")
    reserved = {"HOME", "TMPDIR", "GOTMPDIR", "GOCACHE", "GOMODCACHE"}
    if reserved & (set(p["env_pass"]) | set(p["env_set"])):
        raise PoolError(
            "POLICY_INVALID", f"{path}: {sorted(reserved)} are set by the worker"
        )
    return p


def cgroup_cpu_limit(proc_cgroup: str, root: str) -> float | None:
    """The tightest cgroup v2 cpu.max quota (CPUs) on the path of this process up to the root; None if unlimited."""
    rel = None
    for line in Path(proc_cgroup).read_text(encoding="utf-8").splitlines():
        if line.startswith("0::"):
            rel = line[3:]
    if rel is None:
        return None
    best = None
    node = Path(root + rel)
    while True:
        f = node / "cpu.max"
        if f.is_file():
            quota, period = (f.read_text(encoding="utf-8").split() + ["100000"])[:2]
            if quota != "max":
                cpus = int(quota) / int(period)
                best = cpus if best is None else min(best, cpus)
        if str(node) == root or node == node.parent:
            break
        node = node.parent
    return best


def cpu_quota(
    proc_cgroup: str = "/proc/self/cgroup", root: str = "/sys/fs/cgroup"
) -> int:
    """The CPUs this process may actually use: its affinity set, cut by the cgroup quota (floored, at least 1)."""
    n = len(os.sched_getaffinity(0))
    try:
        limit = cgroup_cpu_limit(proc_cgroup, root)
    except (OSError, ValueError):
        limit = None
    if limit is not None:
        n = min(n, math.floor(limit))
    return max(1, n)


def check_cpu(policy: dict, quota: int) -> None:
    """workers x gremlins workers must fit the quota: an overcommitted machine makes timeouts that are not the tests'."""
    need = policy["workers"] * policy["gremlins_workers"]
    if need > quota:
        raise PoolError(
            "CPU_OVERCOMMIT",
            f"{policy['workers']} workers x {policy['gremlins_workers']} gremlins workers = {need} > {quota} CPUs",
        )


# --------------------------------------------------------------------------- git


def git(repo: str | Path, *args: str, check: bool = True) -> str:
    """Run git in repo and return its standard output; a failure is a PoolError (GIT_FAILED)."""
    r = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=False
    )
    if check and r.returncode != 0:
        raise PoolError(
            "GIT_FAILED", f"git {' '.join(args)}: {r.stderr.strip()[-300:]}"
        )
    return r.stdout


def tree_blobs(repo: str | Path, commit: str) -> dict[str, str]:
    """{path: blob id} of every file of a commit (git's own content address)."""
    out = {}
    for line in git(repo, "ls-tree", "-r", "--full-tree", "-z", commit).split("\0"):
        if line:
            meta, path = line.split("\t", 1)
            out[path] = meta.split()[2]
    return out


# --------------------------------------------------------------------------- the task view (N1)


def go_closure(checkout: str | Path, pkg: str) -> list[str]:
    """The in-module files a package and its tests build from: `go list -deps -test`, main module only (relative)."""
    r = subprocess.run(
        ["go", "list", "-deps", "-test", "-json", pkg],
        cwd=checkout,
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "GOFLAGS": "-mod=readonly"},
    )
    if r.returncode != 0:
        raise PoolError("INPUT_CLOSURE", f"go list {pkg}: {r.stderr.strip()[-300:]}")
    files: set[str] = set()
    dec = json.JSONDecoder()
    text, i = r.stdout, 0
    root = Path(checkout).resolve()
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        obj, i = dec.raw_decode(text, i)
        if not (obj.get("Module") or {}).get("Main"):
            continue
        if obj.get("ImportPath", "").endswith(".test"):
            continue  # the test main go generates into its cache: derived, not a source
        d = Path(obj["Dir"])
        for key in ("GoFiles", "CgoFiles", "EmbedFiles", "TestGoFiles", "XTestGoFiles"):
            for f in obj.get(key) or []:
                path = (d / f).resolve()
                if not path.is_relative_to(root):
                    raise PoolError(
                        "INPUT_CLOSURE",
                        f"{obj['ImportPath']} builds from {path}, outside the checkout",
                    )
                files.add(str(path.relative_to(root)))
    return sorted(files)


def input_hash(
    unit: dict,
    expected: list[str],
    blobs: dict[str, str],
    closure: list[str],
    env_set: dict,
    isolation: str = "process",
) -> str:
    """input_merkle_hash of one unit: what is measured, never how or where (no workers, no policy, no costs).

    The isolation of a task is part of what is measured (a test that can reach git or the network measures something
    else in a sandbox), so a sandboxed unit has another input hash than an unsandboxed one.
    """
    pkg_dir = unit["pkg"].removeprefix("./").rstrip("/")
    own = [p for p in blobs if pkg_dir == "" or p.startswith(pkg_dir + "/")]
    sources = {}
    for p in sorted(set(own) | set(closure)):
        if p not in blobs:
            raise PoolError("INPUT_UNTRACKED", f"{p} is built from but not committed")
        sources[p] = blobs[p]
    fixed = {}
    for name in ("go.mod", "go.sum", ".measurement-tools.json", ".gremlins.yaml"):
        fixed[name] = blobs.get(name)
    body = {
        "mutants": expected,
        "sources": sources,
        "fixed": fixed,
        "rules": RULES,
        "build_env": {
            k: v
            for k, v in sorted(env_set.items())
            if k.startswith("GO") or k == "CGO_ENABLED"
        },
    }
    if isolation != "process":
        body["isolation"] = isolation + "/" + sb.SCHEMA
    return digest(body, INPUT_PREFIX)


def unit_cost(unit: dict, costs: dict, budget: dict) -> float:
    """The predicted seconds of a unit (only the order of work depends on it)."""
    spm, setup, _ = g.package_cost(costs, budget, unit["pkg"])
    if unit["files"] and len(unit["files"]) == 1:
        rows = (costs["packages"].get(unit["pkg"]) or {}).get("files") or {}
        spm = float(rows.get(unit["files"][0], 0)) or spm
    return round(setup + spm * unit["runnable"], 3)


def task_view(
    plan: dict,
    costs: dict,
    budget: dict,
    commit: str,
    blobs: dict[str, str],
    closure: Callable[[str], list[str]],
    env_set: dict,
    isolation: str = "process",
) -> dict:
    """The pool-task-set/1 of a plan at a commit. The tasks partition the planned mutants (I1) or nothing is returned."""
    if g.canonical_digest(costs) != plan["costs_digest"]:
        raise PoolError("COSTS_STALE", "the plan was cut with another cost table")
    if g.canonical_digest(budget) != plan["budget_digest"]:
        raise PoolError("BUDGET_STALE", "the plan was cut with another budget")
    tasks, seen, closures = [], [], {}
    for sh in plan["shards"]:
        for u in sh["units"]:
            unit = {"pkg": u["pkg"], "files": u["files"]}
            expected = g.unit_expectation(plan, u)
            if u["pkg"] not in closures:
                closures[u["pkg"]] = closure(u["pkg"])
            tasks.append(
                {
                    "task_id": digest(
                        {"plan": plan["digest"], "unit": unit}, TASK_PREFIX
                    ),
                    "shard": sh["index"],
                    "unit": u,
                    "expected": expected,
                    "cost": unit_cost(u, costs, budget),
                    "input_merkle_hash": input_hash(
                        u, expected, blobs, closures[u["pkg"]], env_set, isolation
                    ),
                }
            )
            seen += expected
    if sorted(seen) != plan["ids"]:
        raise PoolError(
            "TASK_PARTITION", "the tasks do not hold every planned mutant exactly once"
        )
    body = {
        "schema": TASKSET_SCHEMA,
        "plan_digest": plan["digest"],
        "commit": commit,
        "tasks": tasks,
    }
    return {**body, "digest": digest(body)}


def load_taskset(path: str | Path, plan: dict) -> dict:
    """A task set bound to the plan, with an intact digest (TASKSET_INVALID otherwise)."""
    ts = g.read_json(path, "task set")
    body = {k: v for k, v in ts.items() if k != "digest"}
    if (
        ts.get("schema") != TASKSET_SCHEMA
        or ts.get("digest") != digest(body)
        or ts.get("plan_digest") != plan["digest"]
    ):
        raise PoolError("TASKSET_INVALID", f"{path} is not the task set of this plan")
    return ts


# --------------------------------------------------------------------------- the event log (N2)


class Log:
    """An append-only directory of write-once, self-digested records.

    A record is written to a private temporary file, flushed and fsynced, then hard-linked to its final name: the link
    either creates the name with the whole content or fails because the name exists. A half-written record is never
    visible under a final name, and no record is ever replaced. A record whose digest does not match is ignored.
    """

    def __init__(
        self,
        root: str | Path,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ):
        """Use root as the log; clock orders and times leases (one machine: CLOCK_MONOTONIC is shared by processes)."""
        self.root = Path(root)
        self.clock = clock
        self.wall = wall
        self.corrupt: list[str] = []

    def write_once(self, rel: str, body: dict) -> bool:
        """Create the record rel with body (stamped, digested); False if it exists already."""
        rec = {"schema": RECORD_SCHEMA, **body, "at": self.clock(), "wall": self.wall()}
        rec["digest"] = digest(rec)
        path = self.root / rel
        for attempt in range(
            5
        ):  # an I/O error (a full disk) is retried, then refused; never a torn record
            tmp = path.parent / f".tmp-{os.getpid()}-{uuid.uuid4().hex}"
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                with open(tmp, "xb") as fh:
                    fh.write(canon(rec))
                    fh.flush()
                    os.fsync(fh.fileno())
                try:
                    os.link(tmp, path)
                    ok = True
                except FileExistsError:
                    ok = False
                fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
                break
            except OSError as exc:
                if attempt == 4:
                    raise PoolError("LOG_IO", f"{rel}: {exc}") from exc
                time.sleep(0.2 * (attempt + 1))
            finally:
                try:
                    os.unlink(tmp)
                except FileNotFoundError:
                    pass
        return ok

    def read(self, path: Path) -> dict | None:
        """One record, or None if it is unreadable or its digest does not match (remembered in corrupt)."""
        try:
            rec = json.loads(path.read_bytes())
        except (OSError, ValueError):
            self.corrupt.append(str(path))
            return None
        if not isinstance(rec, dict) or rec.get("digest") != digest(
            {k: v for k, v in rec.items() if k != "digest"}
        ):
            self.corrupt.append(str(path))
            return None
        return rec

    def records(self, rel: str) -> dict[str, dict]:
        """{name: record} of the valid records of a directory (temporary files are not records)."""
        d = self.root / rel
        if not d.is_dir():
            return {}
        out = {}
        for f in sorted(d.iterdir()):
            if f.is_file() and not f.name.startswith("."):
                rec = self.read(f)
                if rec is not None:
                    out[f.name] = rec
        return out

    def one(self, rel: str) -> dict | None:
        """The record at rel, if it exists and is valid."""
        p = self.root / rel
        return self.read(p) if p.is_file() else None

    def sealed(self) -> dict | None:
        """The seal, if there is one."""
        return self.one("seal.json")

    def refresh(self) -> None:
        """Bring the view of the log up to date before a decision; a local directory is always current."""


def epoch_name(e: int) -> str:
    """The file name of an epoch."""
    return f"{e:06d}.json"


# --------------------------------------------------------------------------- the fold: the state of a task


def result_problem(rec: dict, task: dict, plan_digest: str, epoch: int) -> str | None:
    """Why a result record cannot be accepted for (task, epoch) by its content (I3); None if it can."""
    if rec.get("kind") != "result":
        return "RESULT_INVALID: not a result"
    if rec.get("plan_digest") != plan_digest:
        return "RESULT_INVALID: another plan"
    if rec.get("task_id") != task["task_id"] or rec.get("epoch") != epoch:
        return "RESULT_INVALID: another task or epoch"
    if rec.get("input_merkle_hash") != task["input_merkle_hash"]:
        return "RESULT_INVALID: another input"
    if rec.get("error"):
        return f"RESULT_INVALID: {rec['error']}"
    muts = rec.get("mutants")
    if not isinstance(muts, list) or not all(isinstance(m, dict) for m in muts):
        return "RESULT_INVALID: no mutant list"
    ids = [m.get("id") for m in muts]
    if sorted(ids) != task["expected"] or len(ids) != len(set(ids)):
        return "RESULT_INVALID: not exactly the planned mutants"
    if any(m.get("status") not in g.VERDICTS for m in muts):
        return "RESULT_INVALID: an unknown status"
    return None


def task_state(
    log: Log, task: dict, plan_digest: str, policy: dict, now: float
) -> dict:
    """state(t) = fold(P, E, now, policy): READY, RUNNING, DONE (accepted) or FAILED. Never a stored field.

    The highest epoch decides (fencing). An epoch is DONE only with a content-valid result and a clean teardown; it is
    dead if it failed, was not torn down cleanly, or its lease ran out (no record of it for lease_seconds).
    """
    tid = plain(task["task_id"])
    claims = {
        int(n.split(".")[0]): r
        for n, r in log.records(f"claims/{tid}").items()
        if r.get("task_id") == task["task_id"] and r.get("kind") == "claim"
    }
    if not claims:
        return {"state": "READY", "epoch": 0, "attempts": 0}
    e = max(claims)
    attempts = len(claims)
    res = log.one(f"results/{tid}/{epoch_name(e)}")
    clean = log.one(f"cleanup/{tid}/{epoch_name(e)}")
    failed = log.one(f"failed/{tid}/{epoch_name(e)}")
    beats = log.records(f"beats/{tid}/{e:06d}")
    last = max(
        [claims[e]["at"]]
        + [r["at"] for r in (res, clean, failed) if r]
        + [b["at"] for b in beats.values()]
    )
    out = {"epoch": e, "attempts": attempts, "worker": claims[e].get("worker")}
    reason = None
    if failed:
        reason = f"FAILED: {failed.get('error')}"
    elif res and clean:
        problem = result_problem(res, task, plan_digest, e)
        if problem:
            reason = problem
        elif not clean.get("ok"):
            reason = "ISOLATION: " + "; ".join(clean.get("problems") or [])
        elif policy.get("isolation") == "sandbox" and not (
            clean.get("sandbox") or {}
        ).get("proven"):
            reason = "ISOLATION: the sandbox of the task is not proven"
        else:
            return {**out, "state": "DONE", "result": res}
    elif now - last > policy["lease_seconds"]:
        reason = "EXPIRED"
    if reason is None:
        return {**out, "state": "RUNNING"}
    final = attempts >= policy["max_attempts"]
    return {**out, "state": "FAILED" if final else "READY", "reason": reason}


def fold(log: Log, taskset: dict, policy: dict, now: float) -> dict[str, dict]:
    """{task_id: state} of every task."""
    return {
        t["task_id"]: task_state(log, t, taskset["plan_digest"], policy, now)
        for t in taskset["tasks"]
    }


def claim(
    log: Log,
    taskset: dict,
    policy: dict,
    worker: str,
    last_pkg: str | None = None,
) -> tuple[dict, int] | None:
    """Claim the next READY task (longest first, then the package this worker built last); None if there is none.

    The claim is the creation of claims/<task>/<epoch+1>: of two workers that read the same state, exactly one creates
    it (I2). The state is read before the claim is written, and the lease of the previous epoch is judged at that
    moment; a claim that wins makes every older epoch of the task dead, whatever arrives from it later (fencing).
    """
    log.refresh()
    if log.sealed():
        return None
    now = log.clock()
    states = fold(log, taskset, policy, now)
    ready = [t for t in taskset["tasks"] if states[t["task_id"]]["state"] == "READY"]
    key = (
        (lambda t: (-t["cost"], t["unit"]["pkg"] != last_pkg, t["task_id"]))
        if policy["affinity"]
        else (lambda t: (-t["cost"], t["task_id"]))
    )
    for t in sorted(ready, key=key):
        e = states[t["task_id"]]["epoch"] + 1
        body = {
            "kind": "claim",
            "task_id": t["task_id"],
            "epoch": e,
            "worker": worker,
            "lease_seconds": policy["lease_seconds"],
        }
        if log.write_once(f"claims/{plain(t['task_id'])}/{epoch_name(e)}", body):
            return t, e
    return None


def all_final(states: dict[str, dict]) -> bool:
    """Every task is DONE or FAILED."""
    return all(s["state"] in ("DONE", "FAILED") for s in states.values())


# --------------------------------------------------------------------------- isolation (I9)


def set_subreaper() -> bool:
    """Make this process the reaper of its orphaned descendants, so a daemon a task leaves behind stays visible."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        return libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


def descendants(pid: int) -> list[int]:
    """The live descendants of pid (zombies are reaped first, they are not processes any more)."""
    while True:
        try:
            if os.waitpid(-1, os.WNOHANG) == (0, 0):
                break
        except ChildProcessError:
            break
    parent: dict[int, int] = {}
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            stat = (d / "stat").read_text()
        except OSError:
            continue
        fields = stat[stat.rindex(")") + 2 :].split()
        if fields[0] != "Z":
            parent[int(d.name)] = int(fields[1])
    out, frontier = [], [pid]
    while frontier:
        p = frontier.pop()
        kids = [c for c, pp in parent.items() if pp == p]
        out += kids
        frontier += kids
    return sorted(out)


def cmdline(pid: int) -> str:
    """The command line of a process, shortened (for the record of what a task left behind)."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return f"{pid}: gone"
    return f"{pid}: " + raw.replace(b"\0", b" ").decode(errors="replace").strip()[:160]


def kill_all(pids: list[int]) -> None:
    """SIGKILL every pid and reap the ones that are our children."""
    for p in pids:
        try:
            os.kill(p, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and descendants(os.getpid()):
        time.sleep(0.05)


def workspace_status(wt: Path) -> str:
    """Everything git sees in a worktree beyond its commit: changed, untracked and ignored files."""
    return git(wt, "status", "--porcelain=v1", "--ignored", "--untracked-files=all")


def make_workspace(repo: Path, commit: str, base: Path) -> dict:
    """A disposable worktree at the plan commit, with its own HOME and TMPDIR, proven clean before use."""
    base.mkdir(parents=True, exist_ok=True)
    ws = {"base": base, "wt": base / "wt", "home": base / "home", "tmp": base / "tmp"}
    ws["home"].mkdir()
    ws["tmp"].mkdir()
    for attempt in range(
        5
    ):  # two workers adding a worktree at once can meet git's lock
        r = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "worktree",
                "add",
                "--detach",
                "--force",
                "--lock",  # its .git link is hidden while the task runs: no prune may take the worktree away
                str(ws["wt"]),
                commit,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode == 0:
            break
        time.sleep(0.2 * (attempt + 1))
    else:
        raise PoolError("WORKSPACE", f"worktree add: {r.stderr.strip()[-300:]}")
    if git(ws["wt"], "rev-parse", "HEAD").strip() != commit:
        raise PoolError("WORKSPACE", "the worktree is not at the plan commit")
    if workspace_status(ws["wt"]):
        raise PoolError("WORKSPACE", "a fresh worktree is not clean")
    ws["gitlink"] = base / "gitlink"
    (ws["wt"] / ".git").rename(ws["gitlink"])  # RULES: git-hidden-from-the-task
    return ws


def teardown(repo: Path, ws: dict | None, commit: str) -> list[str]:
    """Kill what the task left, prove the worktree unchanged, remove everything; the problems found (none = clean)."""
    problems = []
    left = descendants(os.getpid())
    if left:
        problems.append(
            f"PROCESS_LEFTOVER: {len(left)} processes outlived the task: "
            + "; ".join(cmdline(p) for p in left[:5])
        )
        kill_all(left)
    if ws is None:
        return problems
    wt = ws["wt"]
    link = ws.get("gitlink")
    if wt.exists() and link is not None:
        if os.path.lexists(wt / ".git"):
            problems.append("WORKSPACE_DIRTY: the task created .git")
            shutil.rmtree(wt / ".git", ignore_errors=True)
            if os.path.lexists(wt / ".git"):
                os.unlink(wt / ".git")
        if link.exists():
            link.rename(wt / ".git")
        else:
            problems.append("WORKSPACE_DIRTY: the hidden .git link is gone")
    if wt.exists():
        try:
            st = workspace_status(wt)
            if st:
                problems.append(
                    "WORKSPACE_DIRTY: " + "; ".join(st.strip().splitlines()[:5])
                )
            if git(wt, "rev-parse", "HEAD").strip() != commit:
                problems.append("WORKSPACE_DIRTY: HEAD moved")
        except PoolError as exc:
            problems.append(f"WORKSPACE_UNREADABLE: {exc}")
    git(
        repo, "worktree", "remove", "--force", "--force", str(wt), check=False
    )  # locked
    shutil.rmtree(ws["base"], ignore_errors=True)
    git(repo, "worktree", "prune", check=False)
    if ws["base"].exists():
        problems.append("WORKSPACE_NOT_REMOVED")
    return problems


def task_env(policy: dict, ws: dict, gocache: Path, modcache: str) -> dict:
    """The whole environment of a task: an allowlist, the policy's settings, and the worker's own paths. Nothing else."""
    env = {k: os.environ[k] for k in policy["env_pass"] if k in os.environ}
    env.update(policy["env_set"])
    env.update(
        {
            "HOME": str(ws["home"]),
            "TMPDIR": str(ws["tmp"]),
            "GOTMPDIR": str(ws["tmp"]),
            "GOCACHE": str(gocache),
            "GOMODCACHE": modcache,
            "GIT_CEILING_DIRECTORIES": str(
                ws["wt"]
            ),  # RULES: git-ceiling-at-the-worktree
        }
    )
    return env


# --------------------------------------------------------------------------- the worker (N3)


class TimedLog:
    """A Log whose writes and refreshes are timed: the coordination and logging cost of a worker. Instrumentation
    only: every call goes to the log unchanged, in the same order, with the same result.
    """

    def __init__(self, log: Log):
        """Time the calls to log."""
        self._log = log
        self._lock = threading.Lock()
        self._cost: dict[str, dict[str, float]] = {}

    def __getattr__(self, name: str) -> Any:
        """Everything else is the log's own."""
        return getattr(self._log, name)

    def _add(self, key: str, seconds: float) -> None:
        """Count one call of key (the heartbeat thread writes too)."""
        with self._lock:
            c = self._cost.setdefault(key, {"n": 0, "seconds": 0.0})
            c["n"] += 1
            c["seconds"] += seconds

    def write_once(self, rel: str, body: dict) -> bool:
        """Log.write_once, timed per record kind (the first path segment)."""
        t = time.monotonic()
        try:
            return self._log.write_once(rel, body)
        finally:
            self._add("write:" + rel.split("/")[0], time.monotonic() - t)

    def refresh(self) -> None:
        """Log.refresh, timed."""
        t = time.monotonic()
        try:
            self._log.refresh()
        finally:
            self._add("refresh", time.monotonic() - t)

    def cost(self) -> dict[str, dict[str, float]]:
        """{kind: {n, seconds}} so far."""
        with self._lock:
            return {
                k: {"n": v["n"], "seconds": round(v["seconds"], 3)}
                for k, v in self._cost.items()
            }


class Heartbeat(threading.Thread):
    """Writes beats/<task>/<epoch>/<n> every interval until stopped: the lease stays alive while the worker is."""

    def __init__(
        self, log: Log, task_id: str, epoch: int, worker: str, interval: float
    ):
        """Beat for (task, epoch)."""
        super().__init__(daemon=True)
        self.log, self.tid, self.epoch, self.worker = log, task_id, epoch, worker
        self.interval = interval
        self.halt = threading.Event()
        self.n = 0

    def run(self) -> None:
        """Beat until halted."""
        while not self.halt.wait(self.interval):
            self.n += 1
            try:
                self.log.write_once(
                    f"beats/{plain(self.tid)}/{self.epoch:06d}/{self.n:06d}.json",
                    {
                        "kind": "beat",
                        "task_id": self.tid,
                        "epoch": self.epoch,
                        "worker": self.worker,
                    },
                )
            except (
                PoolError
            ) as exc:  # a lost beat costs at most the lease; the next beat tries again
                print(f"beat {self.n} not written: {exc}", file=sys.stderr)

    def stop(self) -> None:
        """Stop beating and wait for the thread."""
        self.halt.set()
        self.join()


def tool_versions() -> list[str]:
    """NAME=VERSION of go and gremlins, read the way mutation-pr.yml reads them."""
    go = subprocess.run(
        ["go", "version"], capture_output=True, text=True, check=False
    ).stdout.split()
    path = shutil.which("gremlins") or "gremlins"
    mod = subprocess.run(
        ["go", "version", "-m", path], capture_output=True, text=True, check=False
    ).stdout
    grem = next(
        (
            f"{p[2]} {p[3]}"
            for p in (line.split() for line in mod.splitlines())
            if len(p) >= 4 and p[0] == "mod" and p[1].endswith("go-gremlins/gremlins")
        ),
        "",
    )
    return [f"go={go[2] if len(go) > 2 else ''}", f"gremlins={grem}"]


def check_tools(repo: Path) -> tuple[bool, str]:
    """The unchanged fail-closed tool check (quality_gate.py check-tools, surface mutation-go) against the pins of
    the measured checkout."""
    cmd = [
        sys.executable,
        str(Path(__file__).resolve().parent / "quality_gate.py"),
        "check-tools",
        "--pins",
        str(repo / ".measurement-tools.json"),
        "--surface",
        "mutation-go",
    ]
    for t in tool_versions():
        cmd += ["--tool", t]
    r = subprocess.run(cmd, capture_output=True, text=True, check=False, cwd=repo)
    return r.returncode == 0, (r.stdout + r.stderr).strip()[-500:]


def exec_unit(
    ws: dict,
    plan_path: Path,
    task: dict,
    env: dict,
    gremlins_workers: int,
    timeout: float,
) -> dict:
    """Measure one unit with go_shards.run_unit in the worktree, in a new session, with exactly env.

    The output goes to a file, not a pipe: a process the task leaves behind must not hold the worker up. What the task
    leaves behind is not killed here; the teardown finds it (I9) and reports it.
    """
    tf = ws["base"] / "task.json"
    out = ws["base"] / "out.json"
    tf.write_text(json.dumps(task), encoding="utf-8")
    with open(ws["base"] / "exec.log", "w", encoding="utf-8") as lf:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-I",
                str(Path(__file__).resolve()),
                "exec-unit",
                "--plan",
                str(plan_path),
                "--task",
                str(tf),
                "--workers",
                str(gremlins_workers),
                "--out",
                str(out),
            ],
            cwd=ws["wt"],
            env=env,
            start_new_session=True,
            stdout=lf,
            stderr=subprocess.STDOUT,
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise PoolError("TASK_TIMEOUT", f"the unit ran longer than {timeout} s")
    if proc.returncode != 0 or not out.is_file():
        tail = (ws["base"] / "exec.log").read_text(encoding="utf-8", errors="replace")[
            -400:
        ]
        raise PoolError("TASK_FAILED", f"exec-unit exit {proc.returncode}: {tail}")
    doc = json.loads(out.read_text(encoding="utf-8"))
    out.unlink()
    tf.unlink()
    return doc


def dir_mb(d: Path) -> float:
    """The size of a directory tree in MiB."""
    total = 0
    for root, _, files in os.walk(d):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total / 2**20


def trim_cache(gocache: Path, cap_mb: int | None, modcache: str) -> dict:
    """Keep the worker's build cache under cap_mb: above it, `go clean -cache` (the Go cache never trims itself
    within a run, and every mutant gremlins builds adds to it). The cache stays the worker's; nothing else changes.
    """
    before = round(dir_mb(gocache), 1)
    if not cap_mb or before <= cap_mb:
        return {"mb": before, "trimmed": False}
    env = {**os.environ, "GOCACHE": str(gocache), "GOMODCACHE": modcache}
    subprocess.run(["go", "clean", "-cache"], env=env, capture_output=True, check=False)
    return {"mb": before, "trimmed": True, "after_mb": round(dir_mb(gocache), 1)}


def sandbox_init(
    worker: str, state_dir: Path, lower: Path, modcache: str
) -> tuple[dict, list[str]]:
    """Once per worker, policy isolation = sandbox: the task user, the read-only build cache below the per-task
    overlay, and a probe run inside a sandbox exactly like a task's. A worker whose probe finds anything a task must
    not have claims nothing."""
    user = sb.task_user(worker)
    facts = sb.prepare(user)
    problems = [
        f"the sandbox needs {k[4:]}"
        for k, v in facts.items()
        if k.startswith("has_") and not v
    ]
    if facts.get("task_user_sudo"):
        problems.append(f"the task user {user} may run sudo")
    token_sha = os.environ.get("POOL_TOKEN_SHA256")
    if not token_sha:
        problems.append("POOL_TOKEN_SHA256 is not set: the token check cannot run")
    if problems:
        return facts, problems
    uid, gid = facts["uid"], facts["gid"]
    facts["lower_cache"] = tree_size(
        lower
    )  # what every task of this worker may reuse, read-only
    lower.mkdir(parents=True, exist_ok=True)
    sb.own_paths(
        [str(lower)], uid, gid
    )  # below the overlay: never written through it, only copied up per task
    base = state_dir / "probe" / worker
    shutil.rmtree(base, ignore_errors=True)
    (base / "io").mkdir(parents=True)
    sb.own_paths([str(base / "io")], uid, gid)
    s = sb.spec(
        argv=[
            sys.executable,
            "-I",
            str(Path(sb.__file__).resolve()),
            "probe-inside",
            "--out",
            str(base / "io" / "probe.json"),
            "--root",
            "/",
        ],
        env={"PATH": "/usr/bin:/bin", "HOME": str(base / "io"), "LANG": "C.UTF-8"},
        cwd=str(base / "io"),
        rw=[str(base / "io")],
        ro=sorted({str(Path(sb.__file__).resolve().parent), modcache, *tool_dirs()}),
        overlay={
            "lower": str(lower),
            "upper": str(base / "ov" / "upper"),
            "work": str(base / "ov" / "work"),
            "target": str(base / "gocache"),
        },
        report=str(base / "report.json"),
        uid=uid,
        gid=gid,
    )
    rep = sb.run(s, f"cirpool-{sb.task_user(worker)}-probe", base / "spec.json", 600)
    problems += sb.problems(rep)
    _run_quiet(["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(base)])
    try:
        probe = json.loads((base / "io" / "probe.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        probe = {}
        problems.append("the probe wrote no report")
    problems += sb.probe_verdict(probe, token_sha)
    facts["probe"] = {
        k: probe.get(k)
        for k in (
            "uid",
            "visible_pids",
            "network",
            "writable_system_dirs",
            "files_scanned",
            "env_keys",
        )
    }
    facts["probe"]["token_candidates"] = len(probe.get("token_candidate_sha256", []))
    facts["probe_sandbox"] = {
        k: rep.get(k)
        for k in ("pidns", "netns", "mntns", "cgroup", "leftovers", "exit")
    }
    shutil.rmtree(base, ignore_errors=True)
    return facts, problems


def _run_quiet(argv: list[str]) -> None:
    """Run a fixed command (sudo chown back to the worker), its outcome checked by what follows it."""
    subprocess.run(argv, capture_output=True, check=False)  # nosec B603 - fixed argv


def tool_dirs() -> list[str]:
    """The directories of go and gremlins (put back read-only in a sandbox; /opt and /usr stay visible anyway)."""
    out = []
    for tool in ("go", "gremlins"):
        p = shutil.which(tool)
        if p:
            out.append(str(Path(p).resolve().parent))
    return out


def tree_size(d: Path) -> dict:
    """{files, bytes} of a directory tree (no links followed); zeros if it is not there."""
    files = size = 0
    for root, _, names in os.walk(d):
        for n in names:
            try:
                size += os.lstat(os.path.join(root, n)).st_size
                files += 1
            except OSError:
                pass
    return {"files": files, "bytes": size}


def exec_unit_sandboxed(
    ws: dict,
    plan_path: Path,
    task: dict,
    env: dict,
    policy: dict,
    ids: tuple[int, int],
    unit: str,
    modcache: str,
    lower: Path,
) -> tuple[dict | None, str | None, dict]:
    """exec_unit inside the task's sandbox: (the unit's document or None, an error or None, the sandbox report)."""
    uid, gid = ids
    t_pre = time.monotonic()
    io = ws["base"] / "io"
    io.mkdir()
    shutil.copyfile(plan_path, io / "plan.json")
    (io / "task.json").write_text(json.dumps(task), encoding="utf-8")
    sb.own_paths([str(ws["wt"]), str(ws["home"]), str(ws["tmp"]), str(io)], uid, gid)
    gocache = ws["base"] / "gocache"
    env = {**env, "GOCACHE": str(gocache), "EXEC_LOG": str(io / "exec.log")}
    s = sb.spec(
        argv=[
            "/bin/sh",
            "-c",
            'exec "$0" "$@" >"$EXEC_LOG" 2>&1',
            sys.executable,
            "-I",
            str(ws["wt"] / "scripts" / "mutation_pool.py"),
            "exec-unit",
            "--plan",
            str(io / "plan.json"),
            "--task",
            str(io / "task.json"),
            "--workers",
            str(policy["gremlins_workers"]),
            "--out",
            str(io / "out.json"),
        ],
        env=env,
        cwd=str(ws["wt"]),
        rw=[str(ws["wt"]), str(ws["home"]), str(ws["tmp"]), str(io)],
        ro=sorted({modcache, *tool_dirs()}),
        overlay={
            "lower": str(lower),
            "upper": str(ws["base"] / "ov" / "upper"),
            "work": str(ws["base"] / "ov" / "work"),
            "target": str(gocache),
        },
        report=str(ws["base"] / "report.json"),
        uid=uid,
        gid=gid,
    )
    pre = time.monotonic() - t_pre
    rep = sb.run(s, unit, ws["base"] / "spec.json", policy["task_timeout_seconds"])
    t_post = time.monotonic()
    # everything of the task back to the worker: the teardown reads the worktree and removes the base
    _run_quiet(
        ["sudo", "-n", "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(ws["base"])]
    )
    rep["pre_seconds"] = round(pre, 3)
    rep["post_seconds"] = round(time.monotonic() - t_post, 3)
    rep["cache_upper"] = tree_size(
        ws["base"] / "ov" / "upper"
    )  # what the task wrote to its build cache
    log_text = ""
    if (io / "exec.log").is_file():
        log_text = (io / "exec.log").read_text(encoding="utf-8", errors="replace")
    rep["exec_log"] = log_text
    if rep.get("exit") != 0 or not (io / "out.json").is_file():
        return None, f"exec-unit exit {rep.get('exit')}: {log_text[-400:]}", rep
    doc = json.loads((io / "out.json").read_text(encoding="utf-8"))
    return doc, None, rep


def sandbox_summary(rep: dict, problems: list[str]) -> dict:
    """What a cleanup record keeps of a sandbox report (the log goes to its own file, bound by its digest)."""
    keep = (
        "pidns",
        "netns",
        "mntns",
        "cgroup",
        "leftovers",
        "cgroup_left",
        "uid_processes",
        "exit",
        "seconds",
        "outer_seconds",
        "timed_out",
        "unit",
        "setup_seconds",
        "pre_seconds",
        "post_seconds",
        "cache_upper",
    )
    out = {k: rep.get(k) for k in keep}
    out["exec_log_sha256"] = hashlib.sha256(
        rep.get("exec_log", "").encode()
    ).hexdigest()
    out["proven"] = not problems
    return out


def worker_loop(
    log: Log,
    repo: Path,
    plan_path: Path,
    taskset: dict,
    policy: dict,
    worker: str,
    state_dir: Path,
    tools: Callable[[Path], tuple[bool, str]] = check_tools,
    poll: float = 0.5,
) -> int:
    """One worker: initialise once, then claim and measure until no task is left. Exit 0, or 3 if quarantined.

    Every phase is timed (instrumentation, recorded in the cleanup records and in workers/<id>/summary.json): the
    wait for a task, the claims, the worktree, the sandbox's preparation, set-up and teardown, the task itself,
    the teardown, and every write and refresh of the log."""
    set_subreaper()
    tlog = TimedLog(log)
    log = cast(Log, tlog)
    t0 = time.monotonic()
    wall0 = time.time()
    ok, text = tools(repo)
    modcache = os.environ.get("GOMODCACHE") or str(Path.home() / "go" / "pkg" / "mod")
    init_steps = {"check_tools_seconds": round(time.monotonic() - t0, 3)}
    if ok:
        for step in (["go", "mod", "download"], ["go", "mod", "verify"]):
            t1 = time.monotonic()
            r = subprocess.run(
                step, cwd=repo, capture_output=True, text=True, check=False
            )
            init_steps[f"{step[2]}_seconds"] = round(time.monotonic() - t1, 3)
            if r.returncode != 0:
                ok, text = False, f"{' '.join(step)}: {r.stderr.strip()[-300:]}"
                break
    sandboxed = policy.get("isolation") == "sandbox"
    sandbox_facts: dict | None = None
    lower = Path(".")
    if ok and sandboxed:
        t1 = time.monotonic()
        lower = Path(
            subprocess.run(
                ["go", "env", "GOCACHE"], capture_output=True, text=True, check=False
            ).stdout.strip()
            or str(state_dir / "gocache-lower")
        )
        try:
            sandbox_facts, init_problems = sandbox_init(
                worker, state_dir, lower, modcache
            )
        except (OSError, RuntimeError, KeyError) as exc:
            sandbox_facts, init_problems = {}, [f"sandbox init: {exc}"]
        init_steps["sandbox_seconds"] = round(time.monotonic() - t1, 3)
        if init_problems:
            ok, text = False, "SANDBOX: " + "; ".join(init_problems)
    log.write_once(
        f"workers/{worker}/init.json",
        {
            "kind": "init",
            "worker": worker,
            "ok": ok,
            "detail": text,
            "steps": init_steps,
            "seconds": round(time.monotonic() - t0, 3),
            "wall_start": wall0,
            "pid": os.getpid(),
            "isolation": policy.get("isolation", "process"),
            "sandbox": sandbox_facts,
        },
    )
    if not ok:
        return 4  # a worker that cannot prove its tools (or its sandbox) claims nothing (K10)
    ids = (sandbox_facts["uid"], sandbox_facts["gid"]) if sandbox_facts else (0, 0)
    logs_dir = state_dir / "task-logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    gocache = state_dir / "gocache" / worker
    gocache.mkdir(parents=True, exist_ok=True)
    last_pkg = None
    commit = taskset["commit"]
    init_seconds = time.monotonic() - t0
    totals: dict[str, float] = {}
    tasks_done = 0

    def finish(code: int) -> int:
        """The worker's own account of its time, then its exit code."""
        log.write_once(
            f"workers/{worker}/summary.json",
            {
                "kind": "worker-summary",
                "worker": worker,
                "exit": code,
                "tasks": tasks_done,
                "init_seconds": round(init_seconds, 3),
                "phase_seconds": {k: round(v, 3) for k, v in sorted(totals.items())},
                "log_cost": tlog.cost(),
                "wall_start": wall0,
                "wall_end": time.time(),
                "seconds": round(time.monotonic() - t0, 3),
            },
        )
        return code

    idle_from = time.monotonic()
    claim_s = 0.0
    claims = 0
    while True:
        tc = time.monotonic()
        got = claim(log, taskset, policy, worker, last_pkg)
        claim_s += time.monotonic() - tc
        claims += 1
        if got is None:
            if log.sealed() or all_final(fold(log, taskset, policy, log.clock())):
                totals["wait_after_last_task"] = time.monotonic() - idle_from
                totals["claim_calls"] = totals.get("claim_calls", 0.0) + claim_s
                return finish(0)
            time.sleep(poll)
            continue
        task, epoch = got
        phases: dict[str, Any] = {
            "wait": round(time.monotonic() - idle_from, 3),
            "claim_calls": round(claim_s, 3),
            "claim_attempts": claims,
        }
        wall_claimed = time.time()
        claim_s, claims = 0.0, 0
        tid = plain(task["task_id"])
        hb = Heartbeat(log, task["task_id"], epoch, worker, policy["heartbeat_seconds"])
        hb.start()
        ws = None
        sb_rep: dict | None = None
        sb_problems: list[str] = []
        exec_log_sha = None
        started = time.monotonic()
        try:
            try:
                tp = time.monotonic()
                ws = make_workspace(
                    repo, commit, state_dir / "ws" / worker / f"{tid[:16]}-{epoch}"
                )
                phases["workspace"] = round(time.monotonic() - tp, 3)
                tp = time.monotonic()
                env = task_env(policy, ws, gocache, modcache)
                if sandboxed:
                    got_doc, err, sb_rep = exec_unit_sandboxed(
                        ws,
                        plan_path,
                        task,
                        env,
                        policy,
                        ids,
                        f"cirpool-{sb.task_user(worker)}-{tid[:12]}-{epoch}",
                        modcache,
                        lower,
                    )
                    sb_problems = sb.problems(sb_rep)
                    exec_log = sb_rep.get("exec_log", "")
                    (logs_dir / f"{tid}-{epoch_name(epoch)}.log").write_text(
                        exec_log, encoding="utf-8"
                    )
                    exec_log_sha = hashlib.sha256(exec_log.encode()).hexdigest()
                    if err is not None or got_doc is None:
                        raise PoolError("TASK_FAILED", err or "no result")
                    doc = got_doc
                else:
                    doc = exec_unit(
                        ws,
                        plan_path,
                        task,
                        env,
                        policy["gremlins_workers"],
                        policy["task_timeout_seconds"],
                    )
                phases["execute"] = round(time.monotonic() - tp, 3)
                tp = time.monotonic()
                log.write_once(
                    f"results/{tid}/{epoch_name(epoch)}",
                    {
                        "kind": "result",
                        "task_id": task["task_id"],
                        "epoch": epoch,
                        "worker": worker,
                        "plan_digest": taskset["plan_digest"],
                        "input_merkle_hash": task["input_merkle_hash"],
                        "mutants": doc.get("mutants"),
                        "error": doc.get("error"),
                        "timings": doc.get("timings"),
                        "seconds": round(time.monotonic() - started, 3),
                        "exec_log_sha256": exec_log_sha,
                    },
                )
                phases["result_log"] = round(time.monotonic() - tp, 3)
            except PoolError as exc:
                log.write_once(
                    f"failed/{tid}/{epoch_name(epoch)}",
                    {
                        "kind": "failed",
                        "task_id": task["task_id"],
                        "epoch": epoch,
                        "worker": worker,
                        "error": str(exc),
                    },
                )
        finally:
            # the beats stop first: a log on git refs writes through git child processes of this worker, which the
            # teardown would otherwise count (and kill) as what the task left behind
            tp = time.monotonic()
            hb.stop()
            phases["heartbeat_stop"] = round(time.monotonic() - tp, 3)
            tp = time.monotonic()
            problems = sb_problems + teardown(
                repo, ws, commit
            )  # whatever happened above, the task is torn down
            phases["teardown"] = round(time.monotonic() - tp, 3)
            phases["heartbeats"] = hb.n
        cache = (
            {"mb": 0.0, "trimmed": False, "note": "per-task overlay, thrown away"}
            if sandboxed
            else trim_cache(gocache, policy.get("gocache_max_mb"), modcache)
        )
        log.write_once(
            f"cleanup/{tid}/{epoch_name(epoch)}",
            {
                "kind": "cleanup",
                "task_id": task["task_id"],
                "epoch": epoch,
                "worker": worker,
                "ok": not problems,
                "problems": problems,
                "gocache": cache,
                "sandbox": (
                    sandbox_summary(sb_rep, problems) if sb_rep is not None else None
                ),
                "phases": phases,
                "wall_stamps": {"claimed": wall_claimed, "done": time.time()},
            },
        )
        for k, v in phases.items():
            if k not in ("claim_attempts", "heartbeats"):
                totals[k] = totals.get(k, 0.0) + v
        if sb_rep is not None:
            for k in (
                "pre_seconds",
                "setup_seconds",
                "seconds",
                "outer_seconds",
                "post_seconds",
            ):
                totals["sandbox_" + k] = totals.get("sandbox_" + k, 0.0) + (
                    sb_rep.get(k) or 0.0
                )
        tasks_done += 1
        idle_from = time.monotonic()
        last_pkg = task["unit"]["pkg"]
        if problems:
            log.write_once(
                f"workers/{worker}/quarantine.json",
                {
                    "kind": "quarantine",
                    "worker": worker,
                    "task_id": task["task_id"],
                    "problems": problems,
                },
            )
            return finish(
                3
            )  # a worker whose task left something behind takes no further task


def cmd_exec_unit(a: argparse.Namespace) -> int:
    """`exec-unit`: run go_shards.run_unit on one unit here (the worktree) and write its mutants and step timings."""
    plan = g.load_plan(a.plan)
    task = json.loads(Path(a.task).read_text(encoding="utf-8"))
    timings: list[dict] = []
    original = g.measure

    def timed(pkg, excluded, dry, workers, tag=""):
        """go_shards.measure, timed: instrumentation of the step, not of its result."""
        t = time.monotonic()
        try:
            return original(pkg, excluded, dry, workers, tag)
        finally:
            timings.append(
                {
                    "step": "dry-run" if dry else "measure",
                    "workers": workers,
                    "seconds": round(time.monotonic() - t, 3),
                }
            )

    g.measure = timed
    try:
        muts = g.run_unit(plan, task["shard"], task["unit"], a.workers)
        doc: dict[str, Any] = {
            "mutants": [{"id": m["id"], "status": m["status"]} for m in muts],
            "error": None,
        }
    except g.ShardError as exc:
        doc = {"mutants": None, "error": str(exc)}
    doc["timings"] = timings
    Path(a.out).write_text(json.dumps(doc), encoding="utf-8")
    return 0


# --------------------------------------------------------------------------- comparison of executions


def classify(a: str, b: str) -> str:
    """SAME, DETECTED_SPLIT (KILLED <-> TIMED OUT: the split follows the load) or CONFLICT (anything else)."""
    if a == b:
        return "SAME"
    if {a, b} <= DETECTED:
        return "DETECTED_SPLIT"
    return "CONFLICT"


def compare_maps(a: dict[str, str], b: dict[str, str]) -> dict:
    """Mutant-level comparison of two complete verdict maps over the same mutants."""
    if set(a) != set(b):
        raise PoolError("COMPARE_SCOPE", "the two sides do not hold the same mutants")
    rows: dict[str, list] = {"SAME": [], "DETECTED_SPLIT": [], "CONFLICT": []}
    for mid in sorted(a):
        rows[classify(a[mid], b[mid])].append(mid)
    return {
        "mutants": len(a),
        "same": len(rows["SAME"]),
        "detected_split": [
            {"id": m, "a": a[m], "b": b[m]} for m in rows["DETECTED_SPLIT"]
        ],
        "conflict": [{"id": m, "a": a[m], "b": b[m]} for m in rows["CONFLICT"]],
    }


def executions(log: Log, task: dict, plan_digest: str) -> list[dict]:
    """Every content-valid, cleanly torn-down result of a task, of any epoch (the accepted one and the stale ones)."""
    tid = plain(task["task_id"])
    out = []
    for name, rec in log.records(f"results/{tid}").items():
        e = int(name.split(".")[0])
        clean = log.one(f"cleanup/{tid}/{name}")
        if (
            clean
            and clean.get("ok")
            and result_problem(rec, task, plan_digest, e) is None
        ):
            out.append(rec)
    return out


# --------------------------------------------------------------------------- the adapter (N5), seal, audit


def adapter_reports(
    plan: dict, taskset: dict, states: dict[str, dict]
) -> list[tuple[str, dict]]:
    """The planned shard reports (mutation-shard-report/2) rebuilt from the accepted results, one per shard.

    A shard holds the accepted mutants of the tasks the plan gave it; a task that FAILED for good makes its shard's
    report carry the error, so the unchanged verify refuses it (SHARD_FAILED) instead of reading a gap as a pass.
    """
    reports = []
    by_shard: dict[int, list[dict]] = {}
    for t in taskset["tasks"]:
        by_shard.setdefault(t["shard"], []).append(t)
    for sh in plan["shards"]:
        rep = {
            "schema": g.REPORT_SCHEMA,
            "plan_digest": plan["digest"],
            "shard": sh["index"],
            "shards": len(plan["shards"]),
            "mutants": [],
            "units": [],
            "error": None,
        }
        errors = []
        for t in by_shard.get(sh["index"], []):
            st = states[t["task_id"]]
            if st["state"] != "DONE":
                errors.append(
                    f"task {t['task_id'][:19]} {st['state']}: {st.get('reason')}"
                )
                continue
            res = st["result"]
            rep["mutants"] += [
                {"id": m["id"], "status": m["status"]} for m in res["mutants"]
            ]
            rep["units"].append(
                {
                    "pkg": t["unit"]["pkg"],
                    "files": t["unit"]["files"],
                    "runnable": t["unit"]["runnable"],
                    "seconds": res.get("seconds"),
                }
            )
        if errors:
            rep["error"] = "; ".join(errors)
        rep["mutants"].sort(key=lambda m: m["id"])
        reports.append((f"go-shard-{sh['index']}.json", rep))
    return reports


def cidag_evidence(
    plan: dict,
    plan_path: Path,
    policy: dict,
    taskset: dict,
    reports_digest: str,
    verdict_digest: str,
    ok: bool,
    definitions: dict[str, str],
) -> dict:
    """{template, evidence} for `cidag build`: plan -> execute -> verify. The execute step's inputs are the plan and
    the configuration fixed before the run; the accepted evidence is on its result side (the reports' digest).
    """
    needs = {"plan": [], "execute": ["plan"], "verify": ["execute"]}
    template = {
        "workflow": WORKFLOW,
        "steps": [
            {"id": s, "definition_digest": definitions[s], "needs": needs[s]}
            for s in STEP_IDS
        ],
    }
    status = "success" if ok else "failure"
    evidence = {
        "plan": {
            "inputs": {"budget": plan["budget_digest"], "costs": plan["costs_digest"]},
            "result": {"digest": plan["digest"], "status": "success"},
        },
        "execute": {
            "inputs": {
                "plan": plan["digest"],
                "policy": digest(policy),
                "plan_file": file_digest(plan_path),
            },
            "result": {"digest": reports_digest, "status": "success"},
        },
        "verify": {
            "inputs": {
                "plan": plan["digest"],
                "reports": reports_digest,
                "task_set": taskset["digest"],
            },
            "result": {"digest": verdict_digest, "status": status},
        },
    }
    return {"template": template, "evidence": evidence}


def run_cidag(cidag: str | None, doc: dict) -> dict:
    """Build the bundle with tools/cidag and verify it again; the CI root, or the reason it is missing."""
    if not cidag:
        return {"ci_root": None, "note": "no cidag binary given"}
    b = subprocess.run(
        [cidag, "build"],
        input=json.dumps(doc),
        capture_output=True,
        text=True,
        check=False,
    )
    if b.returncode != 0:
        raise PoolError("CIDAG", f"cidag build: {b.stderr.strip()}")
    bundle = json.loads(b.stdout)
    v = subprocess.run(
        [cidag, "verify"], input=b.stdout, capture_output=True, text=True, check=False
    )
    if v.returncode != 0 or not v.stdout.startswith("OK "):
        raise PoolError("CIDAG", f"cidag verify: {v.stderr.strip()}")
    return {"ci_root": v.stdout.split()[1], "bundle": bundle}


def seal(
    log: Log,
    plan: dict,
    plan_path: Path,
    taskset: dict,
    policy: dict,
    baseline: str,
    cidag: str | None = None,
    definitions: dict[str, str] | None = None,
) -> dict:
    """Fold the log, rebuild the reports, run the unchanged verify and judge, and write the seal once.

    An existing seal is never rewritten (SEALED). The evidence files are written once, read-only, and named by
    their digest in the seal, so `check-seal` can prove that nothing of the package changed afterwards.
    """
    log.refresh()
    if log.sealed():
        raise PoolError(
            "SEALED", "the verdict of this log is sealed; it does not change"
        )
    states = fold(log, taskset, policy, log.clock())
    if not all_final(states):
        open_ = [t for t, s in states.items() if s["state"] not in ("DONE", "FAILED")]
        raise PoolError("NOT_FINAL", f"{len(open_)} tasks are still open")
    reports = adapter_reports(plan, taskset, states)
    ev = log.root / "evidence"
    ev.mkdir(exist_ok=True)
    files = {}
    for name, rep in reports:
        p = ev / name
        with open(p, "xb") as fh:
            fh.write(canon(rep))
        p.chmod(0o444)
        files[name] = file_digest(p)
    reports_digest = digest(files)
    lines: list[str] = []
    verify_error, counts, judged = None, None, False
    try:
        counts = g.verify(plan, reports)
        judged = g.judge(counts, baseline, out=lines.append)
    except g.ShardError as exc:
        verify_error = exc.code
        lines.append(str(exc))
    conflicts, stale = [], []
    for t in taskset["tasks"]:
        st = states[t["task_id"]]
        if st["state"] != "DONE":
            continue
        acc = {m["id"]: m["status"] for m in st["result"]["mutants"]}
        for rec in executions(log, t, taskset["plan_digest"]):
            if rec["epoch"] == st["epoch"]:
                continue
            cmp_ = compare_maps(acc, {m["id"]: m["status"] for m in rec["mutants"]})
            stale.append(
                {
                    "task_id": t["task_id"],
                    "epoch": rec["epoch"],
                    "accepted_epoch": st["epoch"],
                    "detected_split": len(cmp_["detected_split"]),
                    "conflict": len(cmp_["conflict"]),
                }
            )
            if cmp_["conflict"]:
                conflicts.append(
                    {
                        "task_id": t["task_id"],
                        "epochs": [st["epoch"], rec["epoch"]],
                        "mutants": cmp_["conflict"][:20],
                    }
                )
    ok = verify_error is None and judged and not conflicts
    verdict = {
        "pass": ok,
        "verify_error": verify_error,
        "measurement_conflicts": len(conflicts),
        "counts": counts,
        "judge": lines,
    }
    defs = definitions or {k: file_digest(__file__) for k in STEP_IDS}
    dag = run_cidag(
        cidag,
        cidag_evidence(
            plan, plan_path, policy, taskset, reports_digest, digest(verdict), ok, defs
        ),
    )
    body = {
        "kind": "seal",
        "seal_schema": SEAL_SCHEMA,
        "plan_digest": plan["digest"],
        "policy_digest": digest(policy),
        "task_set_digest": taskset["digest"],
        "commit": taskset["commit"],
        "tasks": {
            t: {
                "state": s["state"],
                "epoch": s["epoch"],
                "attempts": s["attempts"],
                "result_digest": (s.get("result") or {}).get("digest"),
                "reason": s.get("reason"),
            }
            for t, s in sorted(states.items())
        },
        "evidence_files": files,
        "reports_digest": reports_digest,
        "stale": stale,
        "conflicts": conflicts,
        "verdict": verdict,
        "verdict_digest": digest(verdict),
        "ci_root": dag.get("ci_root"),
        "corrupt_records": len(log.corrupt),
    }
    if "bundle" in dag:
        bp = ev / "cidag-bundle.json"
        with open(bp, "xb") as fh:
            fh.write(canon(dag["bundle"]))
        bp.chmod(0o444)
        body["cidag_bundle_digest"] = file_digest(bp)
    if not log.write_once("seal.json", body):
        raise PoolError("SEALED", "another seal was written first")
    return log.sealed() or body


def check_seal(log: Log, plan: dict) -> dict:
    """Recompute a sealed package: the seal's own digest, every evidence file's digest, and verify on the files."""
    s = log.sealed()
    if s is None:
        raise PoolError(
            "SEAL_INVALID", "no valid seal (missing, or its digest does not match)"
        )
    ev = log.root / "evidence"
    names = (
        sorted(p.name for p in ev.iterdir() if p.name.startswith("go-shard-"))
        if ev.is_dir()
        else []
    )
    if names != sorted(s["evidence_files"]):
        raise PoolError("SEAL_INVALID", "the evidence files are not the sealed ones")
    for name, d in s["evidence_files"].items():
        if file_digest(ev / name) != d:
            raise PoolError("SEAL_INVALID", f"{name} changed after the seal")
    if (
        s.get("cidag_bundle_digest")
        and file_digest(ev / "cidag-bundle.json") != s["cidag_bundle_digest"]
    ):
        raise PoolError("SEAL_INVALID", "the cidag bundle changed after the seal")
    if s["verdict_digest"] != digest(s["verdict"]):
        raise PoolError("SEAL_INVALID", "the verdict does not match its digest")
    reports = [(n, g.read_json(ev / n, "report")) for n in names]
    try:
        counts = g.verify(plan, reports)
    except g.ShardError as exc:
        if s["verdict"]["verify_error"] != exc.code:
            raise PoolError("SEAL_INVALID", f"verify now says {exc.code}") from exc
        return s
    if counts != s["verdict"]["counts"]:
        raise PoolError(
            "SEAL_INVALID", "the evidence counts differ from the sealed ones"
        )
    return s


def audit(log: Log, taskset: dict) -> list[dict]:
    """Every record that arrived after the seal becomes one audit event (written once); the seal is not touched.

    A late result of a task is compared with the sealed one: a CONFLICT is an audit event of its own kind
    (POST_SEAL_CONFLICT), never a change of the sealed verdict.
    """
    s = log.sealed()
    if s is None:
        raise PoolError("NOT_SEALED", "nothing is sealed yet")
    events = []
    for t in taskset["tasks"]:
        tid = plain(t["task_id"])
        sealed_epoch = s["tasks"][t["task_id"]]["epoch"]
        acc = (
            log.one(f"results/{tid}/{epoch_name(sealed_epoch)}")
            if s["tasks"][t["task_id"]]["state"] == "DONE"
            else None
        )
        for kind in ("claims", "results"):
            for name, rec in log.records(f"{kind}/{tid}").items():
                if rec["at"] <= s["at"]:
                    continue
                ev = {
                    "kind": "audit",
                    "audit_schema": AUDIT_SCHEMA,
                    "event": f"POST_SEAL_{kind[:-1].upper()}",
                    "task_id": t["task_id"],
                    "epoch": rec.get("epoch"),
                    "record_digest": rec["digest"],
                    "seal_digest": s["digest"],
                }
                if kind == "results" and acc and isinstance(rec.get("mutants"), list):
                    cmp_ = compare_maps(
                        {m["id"]: m["status"] for m in acc["mutants"]},
                        {m["id"]: m["status"] for m in rec["mutants"]},
                    )
                    if cmp_["conflict"]:
                        ev["event"] = "POST_SEAL_CONFLICT"
                        ev["conflict"] = cmp_["conflict"][:20]
                log.write_once(f"audit/{plain(rec['digest'])}.json", ev)
                events.append(ev)
    return events


# --------------------------------------------------------------------------- the coordinator


def cmd_tasks(a: argparse.Namespace) -> int:
    """`tasks`: write the task view of a plan at a commit."""
    plan = g.load_plan(a.plan)
    policy = load_policy(a.policy)
    ref = Path(a.checkout).resolve()
    commit = git(ref, "rev-parse", "HEAD").strip()
    ts = task_view(
        plan,
        g.load_costs(a.costs),
        g.load_budget(a.budget),
        commit,
        tree_blobs(ref, commit),
        (lambda pkg: go_closure(ref, pkg)) if not a.no_closure else (lambda pkg: []),
        policy["env_set"],
        policy.get("isolation", "process"),
    )
    g.write_json(a.out, ts)
    print(
        f"{len(ts['tasks'])} tasks of plan {plan['digest']} at {commit[:12]}, task set {ts['digest']}"
    )
    return 0


def open_log(a: argparse.Namespace) -> Log:
    """The log of a command: the directory --log, or with --log-remote the git refs refs/<--log-namespace>/ of that
    remote (scripts/pool_gitref.py), held in the local clone --log, for workers on several machines.
    """
    if not getattr(a, "log_remote", None):
        return Log(a.log)
    import pool_gitref  # noqa: PLC0415  (only the shared-log commands need git)

    log = pool_gitref.GitRefLog(a.log, a.log_remote, a.log_namespace)
    log.refresh()
    return log


def cmd_worker(a: argparse.Namespace) -> int:
    """`worker`: one long-lived worker on a log."""
    plan = g.load_plan(a.plan)
    ts = load_taskset(a.tasks, plan)
    return worker_loop(
        open_log(a),
        Path(a.repo).resolve(),
        Path(a.plan).resolve(),
        ts,
        load_policy(a.policy),
        a.id,
        Path(a.state).resolve(),
    )


def cmd_run(a: argparse.Namespace) -> int:
    """`run`: W workers on the plan; when every task is final, seal. Restartable: the log is the only state."""
    plan = g.load_plan(a.plan)
    policy = load_policy(a.policy)
    check_cpu(policy, cpu_quota())
    ts = load_taskset(a.tasks, plan)
    log = open_log(a)
    started = time.monotonic()
    procs = []
    for i in range(policy["workers"]):
        wid = f"{a.prefix}{i}"
        cmd = [
            sys.executable,
            str(Path(__file__).resolve()),
            "worker",
            "--plan",
            a.plan,
            "--tasks",
            a.tasks,
            "--policy",
            a.policy,
            "--log",
            a.log,
            "--repo",
            a.repo,
            "--state",
            a.state,
            "--id",
            wid,
        ]
        if a.log_remote:  # the workers share the log the run was given
            cmd += ["--log-remote", a.log_remote, "--log-namespace", a.log_namespace]
        procs.append((wid, subprocess.Popen(cmd)))
    codes = {wid: p.wait() for wid, p in procs}
    print(f"workers done in {time.monotonic() - started:.0f} s: {codes}")
    log.refresh()  # the workers wrote to the log; a shared log is read again
    states = fold(log, ts, policy, log.clock())
    if not all_final(states):
        print("not every task is final (every worker stopped); run again to continue")
        return 1
    s = seal(log, plan, Path(a.plan), ts, policy, a.baseline, a.cidag)
    v = s["verdict"]
    print(
        f"sealed {s['digest']}: pass={v['pass']} verify_error={v['verify_error']} "
        f"conflicts={v['measurement_conflicts']} ci_root={s['ci_root']}"
    )
    for line in v["judge"]:
        print("  " + line)
    return 0 if v["pass"] else 1


def cmd_seal(a: argparse.Namespace) -> int:
    """`seal`: seal a finished log."""
    plan = g.load_plan(a.plan)
    s = seal(
        open_log(a),
        plan,
        Path(a.plan),
        load_taskset(a.tasks, plan),
        load_policy(a.policy),
        a.baseline,
        a.cidag,
    )
    print(f"sealed {s['digest']}: pass={s['verdict']['pass']}")
    return 0 if s["verdict"]["pass"] else 1


def cmd_check_seal(a: argparse.Namespace) -> int:
    """`check-seal`: recompute the sealed package."""
    s = check_seal(open_log(a), g.load_plan(a.plan))
    print(f"seal intact {s['digest']}: pass={s['verdict']['pass']}")
    return 0


def cmd_audit(a: argparse.Namespace) -> int:
    """`audit`: write the events after the seal."""
    plan = g.load_plan(a.plan)
    events = audit(open_log(a), load_taskset(a.tasks, plan))
    print(
        f"{len(events)} audit events: "
        + ", ".join(sorted({e["event"] for e in events}))
    )
    return 0


def verdict_map(plan: dict, source: str) -> dict[str, str]:
    """The verdicts of a complete source: a directory of shard reports, or a pool log (its sealed evidence)."""
    d = Path(source)
    if (d / "seal.json").is_file():
        d = d / "evidence"
    reports = [
        (f.name, g.read_json(f, "report")) for f in sorted(d.glob("go-shard-*.json"))
    ]
    g.verify(plan, reports)  # only a source proven complete is compared
    return {m["id"]: m["status"] for _, r in reports for m in r["mutants"]}


def cmd_compare(a: argparse.Namespace) -> int:
    """`compare`: mutant-level comparison of two complete sources; exit 1 on any CONFLICT."""
    plan = g.load_plan(a.plan)
    res = compare_maps(verdict_map(plan, a.a), verdict_map(plan, a.b))
    doc = {
        "schema": COMPARE_SCHEMA,
        "plan_digest": plan["digest"],
        "a": a.a,
        "b": a.b,
        **res,
    }
    g.write_json(a.out, doc)
    print(
        f"{res['mutants']} mutants: {res['same']} same, {len(res['detected_split'])} KILLED<->TIMED OUT, "
        f"{len(res['conflict'])} conflicts"
    )
    return 1 if res["conflict"] else 0


def remeasure_set(cmp_: dict) -> set[str]:
    """The mutants a comparison leaves to a serial measurement: every KILLED <-> TIMED OUT split, and every conflict
    with TIMED OUT on one side (a timeout can stand in for any verdict on an overloaded machine). A conflict between
    two run verdicts (KILLED vs LIVED, ...) is never remeasured: it stays a conflict."""
    out = {r["id"] for r in cmp_.get("detected_split", [])}
    out |= {
        r["id"] for r in cmp_.get("conflict", []) if "TIMED OUT" in (r["a"], r["b"])
    }
    return out


def measure_path_b(
    repo: Path, commit: str, plan_path: Path, task: dict, policy: dict, base: Path
) -> dict:
    """Path B: the unit measured like a shard job measures it (the plain environment, GOFLAGS of the job)."""
    ws = make_workspace(repo, commit, base)
    try:
        tf = ws["base"] / "task.json"
        tf.write_text(json.dumps(task), encoding="utf-8")
        env = {
            **os.environ,
            "GOFLAGS": policy["env_set"].get("GOFLAGS", ""),
            "GOCACHE": str(ws["tmp"] / "gocache"),
        }
        r = subprocess.run(
            [
                sys.executable,
                "-I",
                str(Path(__file__).resolve()),
                "exec-unit",
                "--plan",
                str(plan_path),
                "--task",
                str(tf),
                "--workers",
                "1",
                "--out",
                str(ws["base"] / "out.json"),
            ],
            cwd=ws["wt"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0:
            return {"mutants": None, "error": r.stdout[-300:]}
        return json.loads((ws["base"] / "out.json").read_text(encoding="utf-8"))
    finally:
        teardown(repo, ws, commit)


def measure_path_c(
    repo: Path, commit: str, plan_path: Path, task: dict, policy: dict, base: Path
) -> dict:
    """Path C: the unit measured by the pool's exec-unit with the task environment."""
    ws = make_workspace(repo, commit, base)
    try:
        modcache = os.environ.get("GOMODCACHE") or str(
            Path.home() / "go" / "pkg" / "mod"
        )
        env = task_env(policy, ws, ws["tmp"] / "gocache", modcache)
        return exec_unit(ws, plan_path, task, env, 1, policy["task_timeout_seconds"])
    finally:
        teardown(repo, ws, commit)


def cmd_remeasure(a: argparse.Namespace) -> int:
    """`remeasure`: every unit holding a mutant of remeasure_set, measured with one gremlins worker on both paths.

    Path B (shard-job environment) and path C (pool task environment) of one unit run side by side, so both see the
    same light load. A mutant whose serial B and C verdicts differ is a deterministic difference (exit 1): the noise
    floor never excuses it. A mutant on which they agree had its first difference from the load. A unit whose path
    fails twice is unresolved and counts as a difference (fail-closed). Each unit measured on both paths is kept in
    STATE/units, so a rerun after a crash measures only what is missing.
    """
    plan = g.load_plan(a.plan)
    load_policy(a.policy)  # refused early if it is not a policy
    ts = load_taskset(a.tasks, plan)
    cmp_ = g.read_json(a.compare, "comparison")
    todo = remeasure_set(cmp_)
    first = {
        r["id"]: r for r in cmp_.get("detected_split", []) + cmp_.get("conflict", [])
    }
    repo, state, plan_path = (
        Path(a.repo).resolve(),
        Path(a.state).resolve(),
        Path(a.plan).resolve(),
    )
    rows, units = [], [t for t in ts["tasks"] if todo & set(t["expected"])]
    done_dir = state / "units"
    done_dir.mkdir(parents=True, exist_ok=True)
    for t in units:
        tag = plain(t["task_id"])[:16]
        done = done_dir / f"{tag}.json"
        if (
            done.is_file()
        ):  # resumable: a unit measured before a crash is not measured again
            rows += json.loads(done.read_text(encoding="utf-8"))
            continue
        started = time.monotonic()
        got: dict[str, dict] = {}
        problems: list[str] = []
        for attempt in (
            1,
            2,
        ):  # one retry of a path that failed: a killed process is not a verdict
            paths = [
                (n, f)
                for n, f in (("b", measure_path_b), ("c", measure_path_c))
                if n not in got
            ]
            # each path in a process of its own: a teardown sees only its own process tree (two paths in one
            # process would see each other as left-over processes, and the first to finish would kill the other)
            procs: dict[str, tuple[subprocess.Popen, Path]] = {}
            logs: dict[str, Any] = {}
            for n, _ in paths:
                base = state / f"{n}-{tag}-{attempt}"
                base.parent.mkdir(parents=True, exist_ok=True)
                tf, out = (
                    state / f"{n}-{tag}-{attempt}.task.json",
                    state / f"{n}-{tag}-{attempt}.out.json",
                )
                tf.write_text(json.dumps(t), encoding="utf-8")
                logs[n] = (state / f"{n}-{tag}-{attempt}.log").open("wb")
                procs[n] = (
                    subprocess.Popen(
                        [
                            sys.executable,
                            str(Path(__file__).resolve()),
                            "measure-path",
                            "--path",
                            n,
                            "--plan",
                            str(plan_path),
                            "--task",
                            str(tf),
                            "--policy",
                            str(a.policy),
                            "--repo",
                            str(repo),
                            "--commit",
                            ts["commit"],
                            "--base",
                            str(base),
                            "--out",
                            str(out),
                        ],
                        stdout=logs[n],
                        stderr=subprocess.STDOUT,
                    ),
                    out,
                )
            for n, (proc, out) in procs.items():
                proc.wait()
                logs[n].close()
                doc = (
                    json.loads(out.read_text(encoding="utf-8"))
                    if out.is_file()
                    else {"mutants": None}
                )
                if proc.returncode == 0 and doc.get("mutants") is not None:
                    got[n] = doc
                else:
                    # the path's own output is kept, so a failure can be diagnosed afterwards
                    log = Path(logs[n].name).read_text(
                        encoding="utf-8", errors="replace"
                    )
                    tail = doc.get("error") or log
                    problems.append(
                        f"{n} attempt {attempt}: exit {proc.returncode}: {str(tail)[-200:]}"
                    )
            if len(got) == 2:
                break
        bm = {m["id"]: m["status"] for m in got.get("b", {}).get("mutants") or []}
        cm = {m["id"]: m["status"] for m in got.get("c", {}).get("mutants") or []}
        unit_rows = []
        for mid in sorted(todo & set(t["expected"])):
            unresolved = mid not in bm or mid not in cm
            unit_rows.append(
                {
                    "id": mid,
                    "first_a": first[mid]["a"],
                    "first_b": first[mid]["b"],
                    "b_serial": bm.get(mid),
                    "c_serial": cm.get(mid),
                    "unresolved": unresolved,
                    "deterministic": unresolved or bm[mid] != cm[mid],
                    "problems": problems,
                }
            )
        if len(got) == 2:
            done.write_text(json.dumps(unit_rows), encoding="utf-8")
        rows += unit_rows
        print(
            f"{t['unit']['pkg']} {t['unit']['files']}: {time.monotonic() - started:.0f} s"
            + (f"; {problems}" if problems else ""),
            flush=True,
        )
    bad = [r for r in rows if r["deterministic"]]
    g.write_json(
        a.out,
        {
            "schema": REMEASURE_SCHEMA,
            "plan_digest": plan["digest"],
            "compare": a.compare,
            "rows": rows,
            "deterministic": len(bad),
        },
    )
    print(
        f"{len(rows)} mutants measured serially on both paths: {len(bad)} deterministic differences"
    )
    return 1 if bad else 0


def cmd_measure_path(a: argparse.Namespace) -> int:
    """`measure-path` (internal): one unit on path b or c, in this process; writes {mutants, error, timings}."""
    set_subreaper()
    task = json.loads(Path(a.task).read_text(encoding="utf-8"))
    fn = measure_path_b if a.path == "b" else measure_path_c
    try:
        doc = fn(
            Path(a.repo),
            a.commit,
            Path(a.plan),
            task,
            load_policy(a.policy),
            Path(a.base),
        )
    except PoolError as exc:
        doc = {"mutants": None, "error": str(exc)}
    Path(a.out).write_text(json.dumps(doc), encoding="utf-8")
    return 0 if doc.get("mutants") is not None else 1


def main(argv: list[str] | None = None) -> int:
    """Command line entry; a refusal prints its code and exits 2."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser, *names: str) -> None:
        """The shared options; a command with --log can also hold it on git refs (--log-remote, --log-namespace)."""
        for n in names:
            p.add_argument(f"--{n}", required=True)
        if "log" in names:
            p.add_argument(
                "--log-remote", help="a git remote: the log is refs/<namespace>/ there"
            )
            p.add_argument("--log-namespace", default="pool/local")

    p = sub.add_parser("tasks")
    common(p, "plan", "policy", "checkout", "out")
    p.add_argument("--costs", default="scripts/mutation-costs.json")
    p.add_argument("--budget", default="scripts/shard_budget.json")
    p.add_argument(
        "--no-closure", action="store_true", help="the package directory only (tests)"
    )
    p.set_defaults(fn=cmd_tasks)
    p = sub.add_parser("worker")
    common(p, "plan", "tasks", "policy", "log", "repo", "state", "id")
    p.set_defaults(fn=cmd_worker)
    p = sub.add_parser("run")
    common(p, "plan", "tasks", "policy", "log", "repo", "state")
    p.add_argument("--baseline", default=g.DEFAULT_BASELINE)
    p.add_argument("--cidag")
    p.add_argument("--prefix", default="w")
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("seal")
    common(p, "plan", "tasks", "policy", "log")
    p.add_argument("--baseline", default=g.DEFAULT_BASELINE)
    p.add_argument("--cidag")
    p.set_defaults(fn=cmd_seal)
    p = sub.add_parser("check-seal")
    common(p, "plan", "log")
    p.set_defaults(fn=cmd_check_seal)
    p = sub.add_parser("audit")
    common(p, "plan", "tasks", "log")
    p.set_defaults(fn=cmd_audit)
    p = sub.add_parser("compare")
    common(p, "plan", "a", "b", "out")
    p.set_defaults(fn=cmd_compare)
    p = sub.add_parser("remeasure")
    common(p, "plan", "tasks", "policy", "compare", "repo", "state", "out")
    p.set_defaults(fn=cmd_remeasure)
    p = sub.add_parser("measure-path")
    common(p, "path", "plan", "task", "policy", "repo", "commit", "base", "out")
    p.set_defaults(fn=cmd_measure_path)
    p = sub.add_parser("exec-unit")
    common(p, "plan", "task", "out")
    p.add_argument("--workers", type=int, required=True)
    p.set_defaults(fn=cmd_exec_unit)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (PoolError, g.ShardError) as exc:
        print(f"REFUSED {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
