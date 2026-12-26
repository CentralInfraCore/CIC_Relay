#!/usr/bin/env python3
"""The prepared executor session of an object-queue worker, inside the task sandbox of #337.

The object queue (scripts/object_queue.py) prepares ONE executor session per worker (tools/objmutexec for Go,
scripts/objmutexec_rust.py for Rust) and feeds it one request per task over JSON lines. Here that whole session runs
in the task sandbox, with the isolation component of #337 used as it is (scripts/task_sandbox.py, scripts/unit_isolation.py;
no second sandbox):

  before    unit_isolation.sandbox_init: the worker's task user, a copy of the build cache it may reuse (read-only
            below a per-session overlay), and the probe: a sandbox exactly like the session's that must find no token
            (POOL_TOKEN_SHA256), no remote, no foreign process and no writable system directory, else nothing is claimed
  session   unit_isolation.make_workspace: a fresh worktree at the commit under test, its .git link hidden;
            task_sandbox.run: a user of its own, PID/mount/network/IPC/UTS namespaces, a transient cgroup, every
            inherited mount read-only, only the session's own paths writable. The executor's stdin and stdout are two
            FIFOs of the session's I/O directory (the sandbox gives a task /dev/null), so the protocol is unchanged
  per task  after every answer, before the worker records the result: no process of the task user but the executor
            itself (a test binary or daemon left behind refuses the task), and the worktree unchanged
            (`git status --ignored --untracked-files=all` empty, HEAD the commit). A refused task is never recorded;
            its lease runs out and the queue gives it to another worker
  after     the sandbox report (task_sandbox.problems: leftovers, cgroup, namespaces) and unit_isolation.teardown (the
            worktree proven unchanged and removed). Its problems are the session record the worker writes to the log;
            finalize refuses a sandboxed task set whose results come from a worker without a clean session record

The coordination token never enters the session: object_queue.take_git_auth removed it from the worker's environment
before this starts, the session's environment is an allowlist, and the probe checks it from inside.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404 - git only, argv lists
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))

import mutation_pool as mp  # noqa: E402  PoolError
import task_sandbox as sb  # noqa: E402  the sandbox of #337, unchanged
import unit_isolation as ui  # noqa: E402  the workspace, teardown and probe of #337, unchanged

SESSION_SCHEMA = "object-queue-session/1"
OPEN_SECONDS = 1800.0  # the executor prepares before it opens nothing more: its FIFOs are opened at the start
SETTLE_SECONDS = 5.0  # a test binary's exit may lag its answer by a moment; a process still there after this is left


def _open_in_thread(path: Path, flags: int) -> dict[str, Any]:
    """Open a FIFO in a daemon thread (the open blocks until the other end opens); the holder of the result."""
    box: dict[str, Any] = {}

    def run() -> None:
        try:
            box["fd"] = os.open(str(path), flags)
        except OSError as exc:
            box["error"] = exc

    t = threading.Thread(target=run, daemon=True)
    t.start()
    box["thread"] = t
    return box


class _Proc:
    """What object_queue.Executor uses of a Popen: stdin, stdout and wait(), over the session's FIFOs."""

    def __init__(self, session: "SandboxSession", stdin: Any, stdout: Any):
        """Hold the two text streams and the session whose sandbox report is the exit status."""
        self.session, self.stdin, self.stdout = session, stdin, stdout

    def wait(self, timeout: float | None = None) -> int | None:
        """The executor's exit as PID 1 of the sandbox reported it (None while the sandbox has not ended)."""
        self.session.thread.join(timeout)
        rep = self.session.report or {}
        return rep.get("exit")


class SandboxSession:
    """One executor session of a worker inside the task sandbox; `proc` stands for object_queue.Executor's Popen."""

    def __init__(
        self,
        *,
        worker: str,
        repo: Path,
        commit: str,
        state_dir: Path,
        argv: list[str],
        env: dict[str, str],
        ro: list[str],
        lower: Path,
        modcache: str,
        cache_env: str,
        timeout: float,
        home_copies: list[tuple[str, str]] | None = None,
        init: Callable[..., tuple[dict, list[str]]] = ui.sandbox_init,
    ):
        """Probe, make the workspace, start the sandbox and connect its FIFOs; a PoolError if any of it fails."""
        self.worker, self.repo, self.commit = worker, repo, commit
        self.report: dict | None = None
        self.facts, problems = init(worker, state_dir, lower, modcache)
        if problems:
            raise mp.PoolError(
                "ISOLATION", f"{worker}: the sandbox probe: {problems[:5]}"
            )
        self.uid, self.gid = self.facts["uid"], self.facts["gid"]
        self.ws = ui.make_workspace(repo, commit, state_dir / "session" / worker)
        base = self.ws["base"]
        self.gitdir = (
            self.ws["gitlink"].read_text(encoding="utf-8").split(":", 1)[1].strip()
        )
        # the pipes stay the worker's (handing them to the task user locked the worker out of its own end: run
        # 51857892863); the task user may only read the requests and write the answers and its stderr
        io = base / "io"
        io.mkdir()
        io.chmod(0o755)
        self.req, self.resp, self.log = io / "req", io / "resp", io / "exec.log"
        os.mkfifo(self.req)
        os.mkfifo(self.resp)
        self.log.touch()
        for f, mode in ((self.req, 0o644), (self.resp, 0o622), (self.log, 0o622)):
            f.chmod(mode)
        # copies the session may write, made by the worker before it starts (cargo's registry: its crates are
        # checked against Cargo.lock; the session has no network to fetch one)
        for rel, src in home_copies or []:
            dst = self.ws["home"] / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src, dst, symlinks=True)
        sb.own_paths(
            [str(self.ws["wt"]), str(self.ws["home"]), str(self.ws["tmp"])],
            self.uid,
            self.gid,
            str(base),
        )
        cache = base / "cache"
        full_env = {
            **env,
            cache_env: str(cache),
            "HOME": str(self.ws["home"]),
            "TMPDIR": str(self.ws["tmp"]),
            "GIT_CEILING_DIRECTORIES": str(self.ws["wt"]),
            "OBJQ_REQ": str(self.req),
            "OBJQ_RESP": str(self.resp),
            "OBJQ_LOG": str(self.log),
        }
        spec = sb.spec(
            argv=[
                "/bin/sh",
                "-c",
                'exec "$0" "$@" <"$OBJQ_REQ" >"$OBJQ_RESP" 2>>"$OBJQ_LOG"',
                *argv,
            ],
            env=full_env,
            cwd=str(self.ws["wt"]),
            rw=[str(self.ws["wt"]), str(self.ws["home"]), str(self.ws["tmp"]), str(io)],
            ro=sorted(set(ro)),
            overlay={
                "lower": self.facts["task_lower"],
                "upper": str(base / "ov" / "upper"),
                "work": str(base / "ov" / "work"),
                "target": str(cache),
            },
            report=str(base / "report.json"),
            uid=self.uid,
            gid=self.gid,
        )
        unit = f"cirq-{sb.task_user(worker)}"

        def run() -> None:
            self.report = sb.run(spec, unit, base / "spec.json", timeout)

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        # the shell opens stdin, then stdout: the writer end of req first, then the reader end of resp
        wfd = self._wait_open(_open_in_thread(self.req, os.O_WRONLY), "its stdin")
        rfd = self._wait_open(_open_in_thread(self.resp, os.O_RDONLY), "its stdout")
        self.proc = _Proc(
            self,
            os.fdopen(wfd, "w", buffering=1, encoding="utf-8"),
            os.fdopen(rfd, "r", encoding="utf-8"),
        )
        self.allowed: set[str] | None = None
        self.zombies: set[str] = (
            set()
        )  # exited orphans seen (not leftovers; counted in the session record)

    def _wait_open(self, box: dict, what: str) -> int:
        """The fd once the executor opened the other end; a refusal if the sandbox ended first."""
        deadline = time.monotonic() + OPEN_SECONDS
        while box["thread"].is_alive():
            if not self.thread.is_alive() or time.monotonic() > deadline:
                self._unblock()
                raise mp.PoolError(
                    "ISOLATION",
                    f"{self.worker}: the sandboxed executor never opened {what}: "
                    f"{(self.report or {}).get('setup_error') or self._log_tail()}",
                )
            box["thread"].join(0.2)
        if "error" in box:
            raise mp.PoolError("ISOLATION", f"{self.worker}: {what}: {box['error']}")
        fd: int = box["fd"]
        return fd

    def _unblock(self) -> None:
        """Release a helper thread still blocked in open() (it then holds an fd nobody reads)."""
        for p, flags in ((self.req, os.O_RDONLY), (self.resp, os.O_WRONLY)):
            try:
                os.close(os.open(str(p), flags | os.O_NONBLOCK))
            except OSError:
                pass

    def _log_tail(self) -> str:
        """The end of the executor's stderr (a file of the worker the task user may append to)."""
        try:
            return self.log.read_text(encoding="utf-8", errors="replace")[-1200:]
        except OSError:
            return "(no log)"

    def _git(self, *args: str) -> subprocess.CompletedProcess:
        """git on the session's worktree from outside (the link the task cannot see; the task user owns the files)."""
        return subprocess.run(
            [
                "git",
                "-c",
                "safe.directory=*",
                f"--git-dir={self.gitdir}",
                f"--work-tree={self.ws['wt']}",
                *args,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def pids(self) -> set[str]:
        """The pids of the task user's processes."""
        return {p.split(":", 1)[0] for p in sb.processes_of(self.uid)}

    def ready(self) -> None:
        """At its prepared line, before any test of it ran: the executor's own processes are the only ones a task
        may leave running. Recorded once: a process the covering map's controls left is not added later.
        """
        if self.allowed is None:
            self.allowed = self.pids()

    def live(self, entry: str) -> bool:
        """A process of the task user that still runs: not a zombie. The rule of #337 (task_sandbox._alive_others
        skips zombies): a zombie has exited and holds nothing but its pid. In a session the sandbox's PID 1 waits
        only for the executor, so a test's orphans that exited stay zombies until the session ends (fork run
        51861254381: 24 of them, no command line, counted as leftovers and quarantining the session).
        """
        pid = entry.split(":", 1)[0]
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            return False  # gone
        if stat[stat.rindex(")") + 2] == "Z":
            self.zombies.add(pid)
            return False
        return True

    def check(self) -> list[str]:
        """What the last task left: processes of the task user beyond the executor's, or a changed worktree."""
        problems = []
        deadline = time.monotonic() + SETTLE_SECONDS
        while True:
            extra = [
                p
                for p in sb.processes_of(self.uid)
                if p.split(":", 1)[0] not in (self.allowed or set()) and self.live(p)
            ]
            if not extra or time.monotonic() > deadline:
                break
            time.sleep(0.2)
        if extra:
            problems.append(
                f"PROCESS_LEFTOVER: {len(extra)} processes outlived the task: {extra[:5]}"
            )
        st = self._git("status", "--porcelain=v1", "--ignored", "--untracked-files=all")
        if st.returncode:
            problems.append(f"WORKSPACE_UNREADABLE: {st.stderr.strip()[-200:]}")
        elif st.stdout.strip():
            problems.append(
                "WORKSPACE_DIRTY: " + "; ".join(st.stdout.strip().splitlines()[:5])
            )
        head = self._git("rev-parse", "HEAD").stdout.strip()
        if head != self.commit:
            problems.append(f"WORKSPACE_DIRTY: HEAD is {head[:12]}")
        return problems

    def close(self) -> list[str]:
        """End the session: the sandbox report and the teardown; every problem they show (none = clean)."""
        for s in (self.proc.stdin, self.proc.stdout):
            try:
                s.close()
            except OSError:
                pass
        self.thread.join()
        rep = self.report or {"report_missing": True}
        problems = sb.problems(rep)
        base = self.ws["base"]
        try:
            sb.release(str(base), os.getuid(), os.getgid(), str(base.parent))
        except RuntimeError as exc:
            problems.append(f"ISOLATION_UNPROVEN: release: {exc}")
        self.log_text = self._log_tail()
        problems += ui.teardown(self.repo, self.ws, self.commit)
        shutil.rmtree(base, ignore_errors=True)
        return problems

    def record(self, problems: list[str]) -> dict[str, Any]:
        """The session record of the log: who, where, and what is not proven."""
        rep = self.report or {}
        return {
            "kind": "session",
            "schema": SESSION_SCHEMA,
            "worker": self.worker,
            "isolation": "sandbox",
            "commit": self.commit,
            "problems": problems,
            "sandbox": {
                k: rep.get(k)
                for k in (
                    "pidns",
                    "netns",
                    "mntns",
                    "cgroup",
                    "exit",
                    "seconds",
                    "reaped_orphans",
                )
            },
            "zombies_seen": len(self.zombies),
            "probe": self.facts.get("probe"),
        }
