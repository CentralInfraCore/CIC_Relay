#!/usr/bin/env python3
"""CIR-01: the isolation of one mutation unit, shared by the static shards and the dynamic worker pool.

A unit (one package, or a file subset of one, as go_shards plans it) is measured in a life cycle of its own: a fresh
worktree at the commit under test with its .git link hidden, a task sandbox (scripts/task_sandbox.py: a user of
its own, PID/mount/network/IPC/UTS namespaces, a transient cgroup, the build cache as a per-unit overlay over a
read-only lower layer), go_shards.run_unit inside it, and a teardown that proves the worktree unchanged, kills and
reports whatever outlived the unit, and removes everything. Whatever is not proven is a problem; a problem refuses
the unit's result.

    unit_isolation.py exec-unit --plan P --task T --out O --workers N     (inside the worktree / the sandbox)

Callers: scripts/shard_isolated.py (the static shards: the planned units of a shard, one after the other) and the
CIR-01 worker pool (scripts/mutation_pool.py, #334: the unit a worker claims). Neither has an implementation of its
own.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess  # nosec B404 - git, go, sudo: argv lists
import sys
import threading
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import go_shards as g  # noqa: E402  the unit measurement, unchanged
import task_sandbox as sb  # noqa: E402  the task sandbox

PR_SET_CHILD_SUBREAPER = 36


class IsolationError(Exception):
    """A refusal of the isolation of a unit; carries a machine-readable code like go_shards.ShardError."""

    def __init__(self, code: str, detail: str):
        """Keep the code and the sentence."""
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def git(repo: str | Path, *args: str, check: bool = True) -> str:
    """Run git in repo and return its standard output; a failure is a IsolationError (GIT_FAILED)."""
    r = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=False
    )
    if check and r.returncode != 0:
        raise IsolationError(
            "GIT_FAILED", f"git {' '.join(args)}: {r.stderr.strip()[-300:]}"
        )
    return r.stdout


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
        raise IsolationError("WORKSPACE", f"worktree add: {r.stderr.strip()[-300:]}")
    if git(ws["wt"], "rev-parse", "HEAD").strip() != commit:
        raise IsolationError("WORKSPACE", "the worktree is not at the plan commit")
    if workspace_status(ws["wt"]):
        raise IsolationError("WORKSPACE", "a fresh worktree is not clean")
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
        except IsolationError as exc:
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
    # Below the overlay a copy of the job's build cache, owned by the task user: overlay takes a directory's owner and
    # mode from the layer below, so a cache owned by the runner lets the task create nothing in its existing
    # directories, and go's module index then fails as "package ... is not in std" (#337 run 51658574189). The
    # job's own cache is never handed over; the copy lies under the state directory (hidden in the sandbox) and
    # is never written through the overlay.
    t_copy = time.monotonic()
    own = state_dir / "lower" / worker
    if own.exists():
        sb.release(str(own), os.getuid(), os.getgid(), str(state_dir / "lower"))
        shutil.rmtree(own)
    own.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(lower, own, symlinks=True)
    sb.own_paths([str(own)], uid, gid, str(state_dir / "lower"))
    facts["task_lower"] = str(own)
    facts["lower_copy_seconds"] = round(time.monotonic() - t_copy, 3)
    lower = own
    base = state_dir / "probe" / worker
    shutil.rmtree(base, ignore_errors=True)
    (base / "io").mkdir(parents=True)
    sb.own_paths([str(base / "io")], uid, gid, str(base))
    s = sb.spec(
        argv=[
            sys.executable,
            "-I",
            "-B",
            str(Path(sb.__file__).resolve()),
            "probe-inside",
            "--out",
            str(base / "io" / "probe.json"),
            "--root",
            "/",
            "--gocache",
            str(base / "gocache"),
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
    sb.release(str(base), os.getuid(), os.getgid(), str(state_dir / "probe"))
    try:
        probe = json.loads((base / "io" / "probe.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        probe = {}
        problems.append("the probe wrote no report")
        try:  # where it was when it stopped
            facts["probe_progress"] = json.loads(
                (base / "io" / "probe.json.progress").read_text(encoding="utf-8")
            )
            problems.append(f"the probe stopped at {facts['probe_progress']}")
        except (OSError, ValueError):
            problems.append("the probe left no progress record either")
    problems += sb.probe_verdict(probe, token_sha)
    if facts["lower_cache"]["files"] and not probe.get("gocache_dirs_tried"):
        problems.append("the probe tried no directory of the build cache: unproven")
    facts["probe"] = {
        k: probe.get(k)
        for k in (
            "uid",
            "visible_pids",
            "network",
            "writable_system_dirs",
            "files_scanned",
            "files_listed",
            "files_unchanged_since_boot",
            "read_since",
            "walk_truncated",
            "walk_seconds",
            "scan_seconds",
            "gocache_dirs_tried",
            "gocache_unwritable",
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
    sb.own_paths(
        [str(ws["wt"]), str(ws["home"]), str(ws["tmp"]), str(io)],
        uid,
        gid,
        str(ws["base"]),
    )
    gocache = ws["base"] / "gocache"
    env = {**env, "GOCACHE": str(gocache), "EXEC_LOG": str(io / "exec.log")}
    s = sb.spec(
        argv=[
            "/bin/sh",
            "-c",
            'exec "$0" "$@" >"$EXEC_LOG" 2>&1',
            sys.executable,
            "-I",
            "-B",  # no bytecode written into the worktree under measurement: teardown proves it unchanged
            str(ws["wt"] / "scripts" / "unit_isolation.py"),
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
    try:
        sb.release(str(ws["base"]), os.getuid(), os.getgid(), str(ws["base"].parent))
    except RuntimeError as exc:  # the teardown then finds what could not be taken back
        rep["release_error"] = str(exc)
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


DRAIN_MARGIN = 5.0  # seconds past the longest test timeout a process of the unit may take to end by itself
DRAIN_CAP = 600.0
_TEST_TIMEOUT = re.compile(r"-test\.timeout=([0-9.]+)(ms|s|m)\b")
_NOT_ORPHANS = {"gremlins", "go", "git"}  # what go_shards itself runs as our children


def _children(pid: int) -> list[tuple[int, str]]:
    """(pid, command line) of the live direct children of pid; read only (nothing reaped)."""
    out = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            st = (d / "stat").read_text()
            fields = st[st.rindex(")") + 2 :].split()
            if fields[0] == "Z" or int(fields[1]) != pid:
                continue
            raw = (d / "cmdline").read_bytes()
        except (OSError, ValueError, IndexError):
            continue
        out.append((int(d.name), raw.replace(b"\0", b" ").decode(errors="replace")))
    return out


def test_timeout_seconds(cmd: str) -> float | None:
    """The -test.timeout of a Go test binary's command line, in seconds."""
    m = _TEST_TIMEOUT.search(cmd)
    if not m:
        return None
    return float(m.group(1)) * {"ms": 0.001, "s": 1.0, "m": 60.0}[m.group(2)]


class OrphanWatch:
    """While the unit runs: the processes orphaned to this subreaper that go_shards did not start itself (gremlins
    kills only `go test` at a mutant's deadline, the test binary lives on until its own -test.timeout). Read only:
    reaping here would take the exit status of go_shards' own subprocesses."""

    def __init__(self, interval: float = 0.25):
        self.interval = interval
        self.seen: dict[int, dict] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        """The sampling loop (a daemon thread) until the watch is left."""
        me = os.getpid()
        while not self._stop.is_set():
            now = time.monotonic()
            for pid, cmd in _children(me):
                name = os.path.basename(cmd.split(" ", 1)[0])
                if name in _NOT_ORPHANS:
                    continue
                rec = self.seen.setdefault(pid, {"cmd": cmd[:160], "first": now})
                rec["last"] = now
            self._stop.wait(self.interval)

    def __enter__(self) -> "OrphanWatch":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join()

    def summary(self) -> dict:
        """How many orphans the unit had, and for how long they ran beside it (sampled)."""
        return {
            "orphans_seen": len(self.seen),
            "orphan_seconds": round(
                sum(r["last"] - r["first"] for r in self.seen.values()), 2
            ),
            "examples": [r["cmd"] for r in list(self.seen.values())[:3]],
        }


def drain(cap: float = DRAIN_CAP, margin: float = DRAIN_MARGIN) -> dict:
    """After the unit: wait, without killing anything, until every descendant has ended by itself, for at most the
    longest -test.timeout among them plus margin (margin alone if none carries one). What is still alive then is
    left for PID 1 to list as a leftover: the unit is refused (K9). Every process waited for is recorded.
    """
    t0 = time.monotonic()
    me = os.getpid()
    waited: dict[int, dict] = {}
    deadline = t0 + margin
    while True:
        live = descendants(me)  # reaps the ended ones first
        now = time.monotonic()
        for pid in live:
            if pid not in waited:
                try:  # the whole command line: the shortened record can cut the timeout's unit off
                    full = (
                        Path(f"/proc/{pid}/cmdline")
                        .read_bytes()
                        .replace(b"\0", b" ")
                        .decode(errors="replace")
                    )
                except OSError:
                    full = ""
                waited[pid] = {
                    "cmd": cmdline(pid),
                    "test_timeout": test_timeout_seconds(full),
                }
                tt = waited[pid]["test_timeout"]
                if tt is not None:
                    deadline = max(deadline, min(t0 + tt + margin, t0 + cap))
        for pid, rec in waited.items():
            if pid not in live and "ended_after" not in rec:
                rec["ended_after"] = round(now - t0, 3)
        if not live or now >= deadline:
            break
        time.sleep(0.05)
    return {
        "waited_seconds": round(time.monotonic() - t0, 3),
        "processes": list(waited.values())[:20],
        "alive_at_bound": [cmdline(p) for p in live],
    }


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
    set_subreaper()  # orphaned test binaries stay ours: watched while the unit runs, waited for after it
    with OrphanWatch() as watch:
        try:
            muts = g.run_unit(plan, task["shard"], task["unit"], a.workers)
            doc: dict[str, Any] = {
                "mutants": [{"id": m["id"], "status": m["status"]} for m in muts],
                "error": None,
            }
        except g.ShardError as exc:
            doc = {"mutants": None, "error": str(exc)}
    doc["timings"] = timings
    doc["orphans"] = watch.summary()
    doc["drain"] = drain()
    Path(a.out).write_text(json.dumps(doc), encoding="utf-8")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI: exec-unit."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("exec-unit")
    for n in ("plan", "task", "out"):
        p.add_argument(f"--{n}", required=True)
    p.add_argument("--workers", type=int, required=True)
    p.set_defaults(fn=cmd_exec_unit)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (IsolationError, g.ShardError) as exc:
        print(f"REFUSED {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
