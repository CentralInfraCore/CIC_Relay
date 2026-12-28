#!/usr/bin/env python3
"""The life-cycle isolation of one pool task (CIR-01 P2; used by scripts/mutation_pool.py, not by any gate).

A worker is initialised once; every task it takes runs in a sandbox of its own, and its result counts only if the
sandbox proves, afterwards, that nothing of the task is left and nothing outside the task changed:

  cgroup      `systemd-run --scope`: a transient unit of its own; afterwards its cgroup has to be gone or empty
  namespaces  `unshare`: PID (the task cannot see or signal the worker, and nothing it starts outlives the namespace),
              mount (a private view of the file system), network (loopback only: no remote, no token leaves),
              IPC and UTS
  user        the task runs as a user of its own (one per worker, see task_user: no sudo, no_new_privs), so it can neither read what the
              worker holds (/proc/<worker>/environ, files of the runner user) nor write anything but its own paths
  file system /home, /root, /tmp, /var/tmp, /dev/shm, /run and /mnt are empty tmpfs inside the namespace; only the
              paths of the task are put back: its worktree, its home, its I/O directory (read-write), the module cache
              and the tools (read-only), and the build cache as an overlay - read-only below, a writable layer per
              task above, thrown away with the task
  init        PID 1 of the namespace is this script (`inner`): it starts the task, waits for it, and when the task's
              command ends it lists every process still alive in the namespace - what the task left behind. That list
              is the evidence for the leftover rule (K9) as it stands: one leftover process and the result is refused.
              Then PID 1 exits and the kernel kills the rest; that kill is cleanup, not evidence.

`run` returns a report; `problems(report)` says what in it is not proven. The worker (mutation_pool.py) refuses the
result of a task with any problem, and quarantines itself.

The coordination token (contents: write, for the git refs of the log) is in the environment of the worker process
only - the checkout does not persist it - and never in the environment, the file system view or the process view of a
task. `probe` checks that from inside a sandbox, once per worker, before the worker claims anything.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import ctypes
import hashlib
import json
import os
import re
import signal
import socket
import stat
import subprocess  # nosec B404 - sudo, systemd-run, unshare, mount, ip: argv lists
import sys
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = "pool-sandbox-report/1"
PROBE_SCHEMA = "pool-sandbox-probe/1"
TASK_USER_PREFIX = (
    "cirt-"  # one task user per worker: `processes_of` then sees one task only
)
HIDDEN = ("/home", "/root", "/tmp", "/var/tmp", "/dev/shm", "/run", "/mnt")
PR_SET_NO_NEW_PRIVS = 38
# token shapes of GitHub (installation / user / OAuth / refresh / server-to-server) and of the runner's JWTs
TOKEN_RE = re.compile(rb"gh[opsur]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255}")


# --------------------------------------------------------------------------- spec (built by the worker, read by inner)


def spec(
    *,
    argv: list[str],
    env: dict[str, str],
    cwd: str,
    rw: list[str],
    ro: list[str],
    overlay: dict[str, str] | None,
    report: str,
    uid: int,
    gid: int,
) -> dict[str, Any]:
    """What `inner` does: hide HIDDEN, put rw/ro back at the same paths, mount the overlay, run argv as uid:gid."""
    for p in [cwd, report, *rw, *ro] + ([overlay["target"]] if overlay else []):
        if not os.path.isabs(p):
            raise ValueError(f"not an absolute path: {p}")
    if uid == 0 or gid == 0:
        raise ValueError("a task never runs as root")
    return {
        "schema": "pool-sandbox-spec/1",
        "argv": argv,
        "env": env,
        "cwd": cwd,
        "rw": rw,
        "ro": ro,
        "overlay": overlay,
        "report": report,
        "uid": uid,
        "gid": gid,
    }


# --------------------------------------------------------------------------- inner: PID 1 of the task's namespaces


def _run(*argv: str) -> None:
    """Run a fixed tool (mount, ip, sudo); a failure is a RuntimeError with its message."""
    r = subprocess.run(
        argv, capture_output=True, text=True, check=False
    )  # nosec B603 - fixed tools, argv
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)}: {r.stderr.strip()[-300:]}")


MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = (
    1,
    2,
    4,
    8,
    32,
    4096,
    16384,
    1 << 18,
)


def _mount(
    src: str | None,
    target: str,
    fstype: str | None,
    flags: int,
    data: str | None = None,
) -> None:
    """mount(2) itself. Not the mount(8) tool: it canonicalises a source path, and /proc/self/fd/N would become the
    path string the descriptor once had - which, under the tmpfs, names the empty directory, not the one bound.
    """
    libc = ctypes.CDLL(None, use_errno=True)

    def enc(v: str | None) -> bytes | None:
        return v.encode() if v is not None else None

    if (
        libc.mount(enc(src), enc(target), enc(fstype), ctypes.c_ulong(flags), enc(data))
        != 0
    ):
        err = ctypes.get_errno()
        raise RuntimeError(
            f"mount {src} -> {target} ({fstype}, {flags:#x}): {os.strerror(err)}"
        )


def _all_read_only() -> None:
    """Every mount the namespace inherited, read-only (its nosuid/nodev/noexec kept): nothing outside the task's
    own paths and the tmpfs above stays writable, whatever the modes of the runner image's directories (on GitHub's
    runners /opt is writable by any user). /proc of the namespace stays as mounted."""
    points = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mp = line.split()[4].encode().decode("unicode_escape")
        if mp == "/proc" or mp.startswith("/proc/"):
            continue
        points.append(mp)
    for mp in points:
        try:
            keep = os.statvfs(mp).f_flag & (MS_NOSUID | MS_NODEV | MS_NOEXEC)
        except OSError:
            continue  # covered by a later mount: not reachable
        _mount(None, mp, None, MS_REMOUNT | MS_BIND | MS_RDONLY | keep)


def _mounts(s: dict) -> None:
    """The file system view of the task (root, inside the new mount namespace; nothing of it reaches the host).

    The overlay is mounted first, on the real paths (its layers live on disk: gremlins builds every mutant, a tmpfs
    would fill). Then every path to put back is opened, HIDDEN is covered with empty tmpfs, and the paths are bound
    back from the open descriptors (/proc/self/fd/N reaches the directory under the tmpfs).
    """
    _mount(None, "/", None, MS_REC | MS_PRIVATE)
    ov = s["overlay"]
    if ov:
        for d in (ov["upper"], ov["work"], ov["target"]):
            os.makedirs(d, exist_ok=True)
        _mount(
            "overlay",
            ov["target"],
            "overlay",
            0,
            f"lowerdir={ov['lower']},upperdir={ov['upper']},workdir={ov['work']}",
        )
        os.chown(ov["target"], s["uid"], s["gid"])
    back = s["rw"] + s["ro"] + ([ov["target"]] if ov else [])
    fds = {p: os.open(p, os.O_PATH | os.O_DIRECTORY) for p in back}
    _all_read_only()
    for h in HIDDEN:
        if os.path.isdir(h):
            _mount("tmpfs", h, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755")
    # parents before their children: a path bound later covers whatever was bound below it before
    for p in sorted(back, key=lambda x: Path(x).parts):
        os.makedirs(p, exist_ok=True)
        _mount(f"/proc/self/fd/{fds[p]}", p, None, MS_BIND | MS_REC)
        # a bind copies the read-only flag of its source mount: set each path's own mode explicitly
        ro = MS_RDONLY if p in s["ro"] else 0
        _mount(None, p, None, MS_REMOUNT | MS_BIND | ro | MS_NOSUID | MS_NODEV)
    for fd in fds.values():
        os.close(fd)
    os.chmod("/tmp", 0o1777)


def _alive_others() -> list[str]:
    """The processes of this PID namespace other than PID 1, zombies reaped first: what the task left behind."""
    while True:
        try:
            if os.waitpid(-1, os.WNOHANG) == (0, 0):
                break
        except ChildProcessError:
            break
    out = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit() or d.name == "1":
            continue
        try:
            stat = (d / "stat").read_text()
            if stat[stat.rindex(")") + 2] == "Z":
                continue
            cmd = (
                (d / "cmdline")
                .read_bytes()
                .replace(b"\0", b" ")
                .decode(errors="replace")
                .strip()
            )
        except (OSError, ValueError):
            continue
        out.append(f"{d.name}: {cmd[:160]}")
    return sorted(out)


def _reap_killed(seconds: float) -> None:
    """After kill(-1, SIGKILL): reap until PID 1 has no child left, for at most seconds. A killed process is
    still in /proc, without a command line and not yet a zombie, for a moment after the signal (smoke 51658600153,
    L12 t3); listed then it would look like a survivor. Whatever is still alive after seconds is one.
    """
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            time.sleep(0.02)


def _wait_task(child: int, limit: float | None, started: float, rep: dict) -> int:
    """PID 1's wait for the task: the task's wait status. Every other child that ends meanwhile is reaped at once:
    a process orphaned inside the namespace is reparented to PID 1, and once it exited it would stay a zombie until
    the end (a long session of an object queue: 100,233 zombies over 20 Go sessions, fork run 51862762285), holding
    a pid of the unit's TasksMax. A zombie has exited, so reaping it changes no leftover: whatever still lives is
    listed after the task, as before. The time limit is PID 1's, as before."""
    reaped = 0
    # woken by SIGCHLD rather than polling, so a zombie lives for microseconds, not up to a polling interval: a
    # task that orphans quickly still fits a small TasksMax. Blocked here, in PID 1 only, after the fork: the task
    # never inherits the mask.
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGCHLD})
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except (
            ChildProcessError
        ):  # cannot happen before the task is reaped; kept fail-closed
            raise RuntimeError("PID 1 lost its task") from None
        if pid == child:
            break
        if pid:
            reaped += 1
            continue  # drain every ended child before sleeping
        if limit is not None and time.time() - started > limit:
            rep["task_timeout"] = True
            rep["alive_at_timeout"] = _alive_others()
            os.kill(-1, signal.SIGKILL)
            _, status = os.waitpid(child, 0)
            _reap_killed(10.0)
            break
        signal.sigtimedwait({signal.SIGCHLD}, 0.05)
    rep["reaped_orphans"] = reaped
    return status


def inner(spec_path: str) -> int:
    """PID 1: mount, bring loopback up, start the task as its user, wait, list the leftovers, write the report."""
    s = json.loads(Path(spec_path).read_text(encoding="utf-8"))
    rep: dict[str, Any] = {"schema": SCHEMA, "pid": os.getpid()}
    # The report leaves through stdout, a pipe to the worker, not through a file: a file open for writing would
    # keep its mount from becoming read-only (EBUSY), and its directory is hidden from here on anyway.
    out = os.dup(1)
    os.set_inheritable(out, False)

    def write() -> None:
        os.write(out, json.dumps(rep).encode())
        os.close(out)

    try:
        rep["pidns"] = os.readlink("/proc/self/ns/pid")
        rep["netns"] = os.readlink("/proc/self/ns/net")
        rep["mntns"] = os.readlink("/proc/self/ns/mnt")
        rep["cgroup"] = Path("/proc/self/cgroup").read_text().strip()
        t_setup = time.monotonic()
        _mounts(s)
        _run("ip", "link", "set", "lo", "up")
        rep["setup_seconds"] = round(time.monotonic() - t_setup, 3)
    except (OSError, RuntimeError) as exc:
        rep["setup_error"] = str(exc)
        write()
        return 125
    started = time.time()
    child = os.fork()
    if child == 0:  # the task
        try:
            os.setgroups([])
            os.setresgid(s["gid"], s["gid"], s["gid"])
            os.setresuid(s["uid"], s["uid"], s["uid"])
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                os._exit(126)
            null = os.open("/dev/null", os.O_RDWR)
            os.dup2(null, 0)
            os.dup2(null, 1)  # never the report's pipe
            os.chdir(s["cwd"])
            os.execve(s["argv"][0], s["argv"], s["env"])
        except OSError:
            os._exit(127)
    # PID 1 holds the time limit, so that a task over its time still gets a report: at the deadline every other
    # process of the namespace is listed and killed (kill(-1) from PID 1 reaches its namespace only)
    status = _wait_task(child, s.get("timeout"), started, rep)
    rep["exit"] = os.waitstatus_to_exitcode(status)
    rep["seconds"] = round(time.time() - started, 3)
    rep["leftovers"] = (
        _alive_others()
    )  # K9: listed while they live, before the namespace goes
    write()
    return 0


# --------------------------------------------------------------------------- outer: the worker's side


def task_user(worker: str) -> str:
    """The name of the task user of a worker (a valid user name: lower case, at most 32 characters)."""
    name = TASK_USER_PREFIX + re.sub(r"[^a-z0-9-]", "-", worker.lower())
    return name[:32]


def task_ids(user: str) -> tuple[int, int]:
    """The uid and gid of a task user (created by `prepare`)."""
    import pwd

    p = pwd.getpwnam(user)
    return p.pw_uid, p.pw_gid


def prepare(user: str) -> dict:
    """Once per worker: its task user (no sudo rights, no login, no home), and the tools the sandbox needs."""
    facts: dict[str, Any] = {"user": user}
    try:
        task_ids(user)
    except KeyError:
        _run(
            "sudo",
            "-n",
            "useradd",
            "--system",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            user,
        )
    uid, gid = task_ids(user)
    facts["uid"], facts["gid"] = uid, gid
    r = subprocess.run(  # nosec B603 B607
        ["sudo", "-n", "-l", "-U", user], capture_output=True, text=True, check=False
    )
    facts["task_user_sudo"] = "may run" in r.stdout
    for tool in ("systemd-run", "unshare", "mount", "ip", "systemctl"):
        facts[f"has_{tool}"] = (
            subprocess.run(  # nosec B603 B607
                ["sh", "-c", f"command -v {tool}"], capture_output=True, check=False
            ).returncode
            == 0
        )
    return facts


def confine(path: str, root: str) -> str:
    """The path, if a recursive change of owner or mode on it stays inside root; else a RuntimeError.

    It must be absolute, strictly below root, not a symbolic link and equal to its real path (no link on the way),
    and no mount point may lie at or below it (on this host the sandbox's mounts lived in its own namespace).
    """
    if not os.path.isabs(path) or not os.path.isabs(root):
        raise RuntimeError(f"not absolute: {path} / {root}")
    real, top = os.path.realpath(path), os.path.realpath(root)
    if os.path.islink(path) or real != os.path.normpath(path):
        raise RuntimeError(f"{path}: a symbolic link on the way ({real})")
    if not real.startswith(top + os.sep):
        raise RuntimeError(f"{path}: not strictly below {root}")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mp = line.split()[4].encode().decode("unicode_escape")
        if mp == real or mp.startswith(real + os.sep):
            raise RuntimeError(f"{path}: a mount point at or below it ({mp})")
    return real


def own_paths(paths: list[str], uid: int, gid: int, root: str) -> None:
    """Hand the task's writable paths (each confined to root) to the task user. -P -h: no symbolic link is
    followed, a link itself changes owner (chown by root also clears set-id bits)."""
    safe = [confine(p, root) for p in paths]
    _run("sudo", "-n", "chown", "-R", "-P", "-h", f"{uid}:{gid}", "--", *safe)


def release(path: str, uid: int, gid: int, root: str) -> None:
    """Hand a task's whole directory (confined to root) back to the worker: owner, and owner access to every entry
    (overlayfs leaves its work/work directory root-owned with mode 000). chmod -R skips symbolic links.
    """
    safe = confine(path, root)
    _run("sudo", "-n", "chown", "-R", "-P", "-h", f"{uid}:{gid}", "--", safe)
    _run("sudo", "-n", "chmod", "-R", "u+rwX", "--", safe)


def unreadable_by_others(d: Path, limit: int = 200000) -> list[str]:
    """Entries of a tree another user cannot read (directories: r and x for others; files: r) - at most 5."""
    bad = []
    for n, (root, dirs, files) in enumerate(os.walk(d)):
        for name in [*dirs, *files]:
            p = os.path.join(root, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            need = 0o005 if stat.S_ISDIR(st.st_mode) else 0o004
            if st.st_mode & need != need:
                bad.append(p)
                if len(bad) >= 5:
                    return bad
        if n > limit:
            break
    return bad


def processes_of(uid: int) -> list[str]:
    """Every process of uid on this machine (a task's user runs nothing else)."""
    out = []
    for d in Path("/proc").iterdir():
        if not d.name.isdigit():
            continue
        try:
            if d.stat().st_uid != uid:
                continue
            cmd = (
                (d / "cmdline")
                .read_bytes()
                .replace(b"\0", b" ")
                .decode(errors="replace")
            )
        except OSError:
            continue
        out.append(f"{d.name}: {cmd.strip()[:160]}")
    return out


def cgroup_left(cgroup_line: str) -> list[str] | None:
    """The pids still in the task's cgroup (None: the cgroup is gone, which is what a finished scope leaves)."""
    path = cgroup_line.split("::", 1)[-1].strip() if "::" in cgroup_line else ""
    if not path:
        return ["the cgroup of the task is unknown"]
    procs = Path("/sys/fs/cgroup") / path.lstrip("/") / "cgroup.procs"
    try:
        return procs.read_text().split()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return [f"cgroup unreadable: {exc}"]


def run(s: dict, unit: str, spec_path: Path, timeout: float) -> dict:
    """Run a task in its sandbox; the report of `inner`, and what the worker proved afterwards."""
    s = {
        **s,
        "timeout": timeout,
    }  # PID 1 enforces it; the outer limit below is only the fallback
    spec_path.write_text(json.dumps(s), encoding="utf-8")
    cmd = [
        "sudo",
        "-n",
        "systemd-run",
        "--quiet",
        "--scope",
        "--collect",
        *([f"--property=TasksMax={int(s['tasks_max'])}"] if s.get("tasks_max") else []),
        f"--unit={unit}",
        "unshare",
        "--pid",
        "--fork",
        "--kill-child",
        "--mount",
        "--net",
        "--ipc",
        "--uts",
        "--mount-proc",
        sys.executable,
        "-I",
        str(Path(__file__).resolve()),
        "inner",
        "--spec",
        str(spec_path),
    ]
    started = time.monotonic()
    timed_out = False
    proc = subprocess.Popen(
        cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )  # nosec B603
    report = b""
    try:
        report, err = proc.communicate(timeout=timeout + 60)
    except subprocess.TimeoutExpired:
        timed_out = True
        subprocess.run(  # nosec B603 B607
            ["sudo", "-n", "systemctl", "kill", "--signal=SIGKILL", f"{unit}.scope"],
            check=False,
        )
        report, err = proc.communicate()
    Path(s["report"]).write_bytes(report)  # kept as written by PID 1, next to the spec
    try:
        rep = json.loads(report.decode())
    except (UnicodeDecodeError, ValueError):
        rep = {"schema": SCHEMA, "report_missing": True}
    rep["unit"] = unit
    rep["outer_exit"] = proc.returncode
    rep["outer_stderr"] = err.decode(errors="replace").strip()[-400:]
    rep["timed_out"] = timed_out
    rep["outer_seconds"] = round(time.monotonic() - started, 3)
    if not rep.get(
        "cgroup"
    ):  # no report (killed PID 1): the scope's cgroup is known from its unit name
        rep["cgroup_from_unit"] = True
        rep["cgroup"] = f"0::/system.slice/{unit}.scope"
    deadline = time.monotonic() + 10
    while (
        True
    ):  # the scope ends when its last process does; give the kernel a moment to finish the kill
        rep["cgroup_left"] = cgroup_left(rep.get("cgroup", ""))
        rep["uid_processes"] = processes_of(s["uid"])
        if (
            not rep["cgroup_left"] and not rep["uid_processes"]
        ) or time.monotonic() > deadline:
            break
        time.sleep(0.2)
    return rep


def problems(rep: dict) -> list[str]:
    """What the report does not prove. Empty = the task ran isolated and left nothing behind."""
    out = []
    if rep.get("report_missing"):
        out.append(
            f"ISOLATION_UNPROVEN: no report from the sandbox (exit {rep.get('outer_exit')}: "
            f"{rep.get('outer_stderr', '')})"
        )
        if rep.get("timed_out"):
            out.append("TASK_TIMEOUT: the scope was killed")
        if rep.get("cgroup_left"):
            out.append(
                f"ISOLATION_UNPROVEN: the task's cgroup still holds {rep['cgroup_left'][:5]}"
            )
        if rep.get("uid_processes"):
            out.append(
                f"ISOLATION_UNPROVEN: processes of the task user remain: {rep['uid_processes'][:5]}"
            )
        return out
    if rep.get("setup_error"):
        out.append(f"ISOLATION_UNPROVEN: sandbox setup: {rep['setup_error']}")
    if rep.get("task_timeout"):
        out.append(
            f"TASK_TIMEOUT: over its time; killed then: {rep.get('alive_at_timeout', [])[:5]}"
        )
    if rep.get("timed_out"):
        out.append("TASK_TIMEOUT: the scope was killed")
    if rep.get("leftovers"):
        out.append(
            f"PROCESS_LEFTOVER: {len(rep['leftovers'])} processes outlived the task: "
            + "; ".join(rep["leftovers"][:5])
        )
    if rep.get("cgroup_left"):
        out.append(
            f"ISOLATION_UNPROVEN: the task's cgroup still holds {rep['cgroup_left'][:5]}"
        )
    if rep.get("uid_processes"):
        out.append(
            f"ISOLATION_UNPROVEN: processes of the task user remain: {rep['uid_processes'][:5]}"
        )
    for k in ("pidns", "netns", "mntns"):
        if not rep.get(k):
            out.append(f"ISOLATION_UNPROVEN: no {k} recorded")
    return out


# --------------------------------------------------------------------------- probe: the sandbox seen from inside


PROBE_WALK_LIMIT = (
    2_000_000  # files listed at most; a probe that reaches it says so and is unproven
)
PROBE_READERS = 32  # the scan waits on the disk (smoke 51652881740: 30 s CPU in 600 s), so it reads in parallel


class ProbeProgress:
    """Where the probe is, written beside its report every `interval` seconds while it runs: a probe killed at its
    deadline then still tells what it was doing (smoke 51665915151, worker r0: TASK_TIMEOUT, no report, while the
    probe took 32-39 s on the other workers)."""

    def __init__(self, path: str | None, interval: float = 2.0):
        self.path = path
        self.interval = interval
        self.phase = "start"
        self.counts: dict[str, int] = {}
        self.current = ""
        self._inflight: dict[str, float] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._t0 = time.monotonic()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def set(self, phase: str) -> None:
        """Enter a phase."""
        self.phase = phase

    def start(self, f: str) -> None:
        """A file read begins."""
        with self._lock:
            self._inflight[f] = time.monotonic()

    def done(self, f: str) -> None:
        """A file read ended."""
        with self._lock:
            self._inflight.pop(f, None)
            self.counts["scanned"] = self.counts.get("scanned", 0) + 1

    def snapshot(self) -> dict:
        """The state now: phase, counts, current directory, the reads in flight longest first."""
        now = time.monotonic()
        with self._lock:
            slow = sorted(self._inflight.items(), key=lambda kv: kv[1])[:5]
        return {
            "phase": self.phase,
            "seconds": round(now - self._t0, 1),
            "counts": dict(self.counts),
            "current": self.current,
            "reads_in_flight": [[f, round(now - s, 1)] for f, s in slow],
        }

    def write(self) -> None:
        """Replace the progress file atomically (nothing if there is no path)."""
        if not self.path:
            return
        tmp = self.path + ".tmp"
        try:
            Path(tmp).write_text(json.dumps(self.snapshot()), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def _run(self) -> None:
        """The writer loop (a daemon thread) until stopped."""
        while not self._stop.wait(self.interval):
            self.write()

    def __enter__(self) -> "ProbeProgress":
        self.write()
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        self._thread.join()
        self.write()


def _walk_files(
    roots: list[str], limit: int, progress: "ProbeProgress | None" = None
) -> tuple[list[str], bool]:
    """Up to limit files under roots, without following directory links or entering pseudo file systems; and
    whether the limit cut the walk short."""
    out: list[str] = []
    for r in roots:
        for root, dirs, files in os.walk(r):
            if progress is not None:
                progress.current = root
                progress.counts["listed"] = len(out)
            dirs[:] = [
                d
                for d in dirs
                if not os.path.islink(os.path.join(root, d))
                and os.path.join(root, d)
                not in ("/proc", "/sys", "/dev", "/usr", "/snap")
            ]
            for f in files:
                if len(out) >= limit:
                    return out, True
                out.append(os.path.join(root, f))
    return out, False


PROBE_CTIME_MARGIN = 3600  # seconds before boot still read: a clock stepped after boot cannot hide a file


def boot_time() -> float | None:
    """The kernel's boot time (/proc/stat btime), or None."""
    try:
        for line in Path("/proc/stat").read_text(encoding="ascii").splitlines():
            if line.startswith("btime "):
                return float(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def _scan_file(f: str, since: float | None = None) -> tuple[str, set[str]]:
    """("read" | "old" | "skip", sha256 of every token candidate) of one file: regular files only, opened without
    blocking (a FIFO or a device would hold the probe forever), at most 1 MiB outside /proc. A file whose inode
    has not changed since `since` ("old") is not read: the job's token exists only after boot, and ctime is set by
    the kernel on every change of content or metadata and cannot be set back from user space.
    """
    try:
        st = os.lstat(f)
        if not stat.S_ISREG(st.st_mode):
            return "skip", set()
        if since is not None and st.st_ctime < since and not f.startswith("/proc/"):
            return "old", set()
        if st.st_size > 1 << 20 and not f.startswith("/proc/"):
            return "skip", set()
        fd = os.open(f, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(4 << 20)
    except OSError:
        return "skip", set()
    return "read", {
        hashlib.sha256(m.group(0)).hexdigest() for m in TOKEN_RE.finditer(data)
    }


def probe_inside(
    out_path: str,
    roots: list[str],
    gocache: str | None = None,
    since: float | None = -1.0,
) -> int:
    """Run as a task: report what the sandbox lets a task see and do. Token candidates only as sha256."""
    rep: dict[str, Any] = {
        "schema": PROBE_SCHEMA,
        "uid": os.getuid(),
        "euid": os.geteuid(),
    }
    with ProbeProgress(out_path + ".progress") as progress:
        return _probe(out_path, roots, gocache, since, rep, progress)


def _probe(
    out_path: str,
    roots: list[str],
    gocache: str | None,
    since: float | None,
    rep: dict[str, Any],
    progress: ProbeProgress,
) -> int:
    """The body of probe_inside, phase by phase under its progress record."""
    progress.set("processes")
    rep["visible_pids"] = sorted(int(d) for d in os.listdir("/proc") if d.isdigit())
    progress.set("network")
    try:
        socket.create_connection(("140.82.112.3", 443), timeout=3).close()
        rep["network"] = "reached github.com:443"
    except OSError as exc:
        rep["network"] = f"refused: {exc.__class__.__name__}"
    writable = []
    for p in (
        "/",
        "/etc",
        "/usr",
        "/usr/local",
        "/opt",
        "/var",
        "/var/lib",
        "/var/log",
        "/home",
        "/root",
        "/srv",
    ):
        if os.path.isdir(p) and os.access(p, os.W_OK):
            writable.append(p)
    rep["writable_system_dirs"] = writable
    progress.set("walk")
    t0 = time.monotonic()
    files, truncated = _walk_files(roots, PROBE_WALK_LIMIT, progress)
    t1 = time.monotonic()
    progress.counts["listed"] = len(files)
    files += [f"/proc/{p}/environ" for p in rep["visible_pids"]]
    files += [f"/proc/{p}/cmdline" for p in rep["visible_pids"]]
    # files unchanged since well before boot cannot hold the job's token; without a boot time everything is read
    if since == -1.0:
        bt = boot_time()
        since = None if bt is None else bt - PROBE_CTIME_MARGIN
    rep["read_since"] = since
    hashes: set[str] = set()
    scanned = old_files = 0
    progress.set("scan")

    def scan(f: str) -> tuple[str, set[str]]:
        progress.start(f)
        try:
            return _scan_file(f, since)
        finally:
            progress.done(f)

    with concurrent.futures.ThreadPoolExecutor(PROBE_READERS) as pool:
        for what, found in pool.map(scan, files, chunksize=256):
            scanned += what == "read"
            old_files += what == "old"
            hashes |= found
    rep["files_unchanged_since_boot"] = old_files
    progress.set("gocache")
    if gocache:
        # the build cache as the task gets it: a task must be able to add entries to the directories that are
        # already there (overlay keeps the lower layer's owner and mode), or go fails in misleading ways
        tried, unwritable = 0, []
        for d in sorted(Path(gocache).iterdir())[:32] if Path(gocache).is_dir() else []:
            if not d.is_dir() or d.is_symlink():
                continue
            tried += 1
            try:
                f = d / ".cir-probe-write"
                f.write_bytes(b"x")
                f.unlink()
            except OSError as exc:
                unwritable.append(f"{d.name}: {exc.__class__.__name__}")
        rep["gocache_dirs_tried"] = tried
        rep["gocache_unwritable"] = unwritable
    rep["files_listed"] = len(files)
    rep["walk_truncated"] = truncated
    rep["walk_seconds"] = round(t1 - t0, 3)
    rep["scan_seconds"] = round(time.monotonic() - t1, 3)
    rep["files_scanned"] = scanned
    rep["token_candidate_sha256"] = sorted(hashes)
    rep["env_keys"] = sorted(os.environ)
    progress.set("report")
    Path(out_path).write_text(json.dumps(rep), encoding="utf-8")
    progress.set("done")
    return 0


def probe_verdict(rep: dict, token_sha256: str | None) -> list[str]:
    """What a probe found that a task must not have."""
    out = []
    if rep.get("uid") == 0 or rep.get("euid") == 0:
        out.append("the task runs as root")
    if (
        len(rep.get("visible_pids", [])) > 3
    ):  # PID 1 (inner), the probe, at most one helper
        out.append(
            f"the task sees {len(rep['visible_pids'])} processes: no PID namespace of its own"
        )
    if not str(rep.get("network", "")).startswith("refused"):
        out.append(f"the task has network: {rep.get('network')}")
    if rep.get("writable_system_dirs"):
        out.append(f"the task can write {rep['writable_system_dirs']}")
    if token_sha256 and token_sha256 in rep.get("token_candidate_sha256", []):
        out.append("the task can read the coordination token")
    if any(
        k.startswith(("GITHUB_", "ACTIONS_", "GIT_CONFIG", "GH_"))
        for k in rep.get("env_keys", [])
    ):
        out.append(
            "the task's environment carries runner or git configuration variables"
        )
    if rep.get("gocache_unwritable"):
        out.append(
            f"the task cannot add to its build cache: {rep['gocache_unwritable'][:5]}"
        )
    if rep.get("walk_truncated") is not False:
        out.append(
            f"the token scan listed {rep.get('files_listed')} files and stopped at its limit (or did not say): unproven"
        )
    if rep.get("files_scanned", 0) < 100:
        out.append(
            f"the token scan read only {rep.get('files_scanned')} files: unproven"
        )
    return out


def main(argv: list[str] | None = None) -> int:
    """`inner --spec` (PID 1 of a task's namespaces) and `probe-inside --out --root ... [--gocache]` (run as a task)."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("inner")
    p.add_argument("--spec", required=True)
    p = sub.add_parser("probe-inside")
    p.add_argument("--out", required=True)
    p.add_argument("--root", action="append", default=[])
    p.add_argument("--gocache")
    a = ap.parse_args(argv)
    if a.cmd == "inner":
        return inner(a.spec)
    return probe_inside(a.out, a.root or ["/"], a.gocache)


if __name__ == "__main__":
    sys.exit(main())
