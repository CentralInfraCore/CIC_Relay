"""scripts/task_sandbox.py: what a sandbox report must prove, what a probe must not find, and the shape of a spec.

The sandbox itself needs root (sudo, systemd-run, unshare): it is exercised on a runner by the sandbox self-test of
.github/workflows/mutation-pool-measure.yml, with positive and negative controls. Here: the decisions on its reports.
"""

import hashlib
import json
import os
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import task_sandbox as sb  # noqa: E402

GOOD = {
    "schema": sb.SCHEMA,
    "pidns": "pid:[4026532001]",
    "netns": "net:[4026532002]",
    "mntns": "mnt:[4026532003]",
    "cgroup": "0::/system.slice/cirpool-x.scope",
    "exit": 0,
    "leftovers": [],
    "cgroup_left": None,
    "uid_processes": [],
    "timed_out": False,
}


def test_a_clean_report_proves_the_isolation():
    assert sb.problems(GOOD) == []


@pytest.mark.parametrize(
    "over, code",
    [
        (
            {"leftovers": ["7: sleep 30"]},
            "PROCESS_LEFTOVER",
        ),  # K9 as it stands: one process left, refused
        ({"cgroup_left": ["4242"]}, "ISOLATION_UNPROVEN"),
        ({"uid_processes": ["4242: sleep 30"]}, "ISOLATION_UNPROVEN"),
        ({"pidns": None}, "ISOLATION_UNPROVEN"),
        ({"netns": ""}, "ISOLATION_UNPROVEN"),
        ({"setup_error": "mount: denied"}, "ISOLATION_UNPROVEN"),
        ({"timed_out": True}, "TASK_TIMEOUT"),
    ],
)
def test_anything_unproven_or_left_is_a_problem(over, code):
    out = sb.problems({**GOOD, **over})
    assert out and any(p.startswith(code) for p in out), out


def test_a_missing_report_proves_nothing():
    out = sb.problems(
        {
            "report_missing": True,
            "outer_exit": 1,
            "outer_stderr": "sudo: a password is required",
        }
    )
    assert (
        len(out) == 1 and out[0].startswith("ISOLATION_UNPROVEN") and "sudo" in out[0]
    )


def test_a_killed_leftover_is_still_a_leftover():
    """The kernel kills what is left when PID 1 exits; the report lists it first, and the list decides."""
    rep = {
        **GOOD,
        "leftovers": ["9: sh /tmp/engine"],
        "cgroup_left": None,
        "uid_processes": [],
    }
    assert any(p.startswith("PROCESS_LEFTOVER") for p in sb.problems(rep))


PROBE_OK = {
    "uid": 990,
    "euid": 990,
    "visible_pids": [1, 2],
    "network": "refused: OSError",
    "writable_system_dirs": [],
    "files_scanned": 5000,
    "files_listed": 5200,
    "walk_truncated": False,
    "token_candidate_sha256": ["aa"],
    "env_keys": ["HOME", "LANG", "PATH"],
}


def test_a_clean_probe_passes():
    assert sb.probe_verdict(PROBE_OK, "bb") == []


@pytest.mark.parametrize(
    "over, token, word",
    [
        ({"uid": 0}, "bb", "root"),
        ({"visible_pids": [1, 2, 3, 4, 5]}, "bb", "PID namespace"),
        ({"network": "reached github.com:443"}, "bb", "network"),
        ({"writable_system_dirs": ["/etc"]}, "bb", "write"),
        ({}, "aa", "token"),  # the token's digest is among what the task could read
        ({"env_keys": ["PATH", "GITHUB_TOKEN"]}, "bb", "environment"),
        ({"env_keys": ["PATH", "GIT_CONFIG_COUNT"]}, "bb", "environment"),
        ({"files_scanned": 3}, "bb", "unproven"),
        ({"walk_truncated": True}, "bb", "stopped at its limit"),
        ({"gocache_unwritable": ["ab: PermissionError"]}, "bb", "build cache"),
        ({"walk_truncated": None}, "bb", "did not say"),
    ],
)
def test_a_probe_that_finds_what_a_task_must_not_have_fails(over, token, word):
    out = sb.probe_verdict({**PROBE_OK, **over}, token)
    assert out and any(word in p for p in out), out


def test_the_token_pattern_matches_github_tokens_only():
    text = b"x ghs_" + b"A" * 36 + b" y github_pat_" + b"B" * 60 + b" ghx_" + b"C" * 36
    found = [m.group(0)[:4] for m in sb.TOKEN_RE.finditer(text)]
    assert found == [b"ghs_", b"gith"]


def test_a_spec_refuses_root_and_relative_paths():
    kw = dict(
        argv=["/bin/true"],
        env={},
        cwd="/w",
        rw=["/w"],
        ro=[],
        overlay=None,
        report="/r",
        uid=990,
        gid=990,
    )
    assert sb.spec(**kw)["uid"] == 990
    with pytest.raises(ValueError):
        sb.spec(**{**kw, "uid": 0})
    with pytest.raises(ValueError):
        sb.spec(**{**kw, "rw": ["w"]})


def test_task_users_are_per_worker_and_valid_names():
    assert sb.task_user("r12") == "cirt-r12"
    assert sb.task_user("Worker_7/x") == "cirt-worker-7-x"
    assert len(sb.task_user("w" * 80)) == 32


def test_a_gone_cgroup_is_none_and_an_unknown_one_is_a_problem():
    assert sb.cgroup_left("0::/system.slice/does-not-exist-cir01.scope") is None
    assert sb.cgroup_left("") == ["the cgroup of the task is unknown"]


def test_processes_of_sees_the_own_user():
    assert any(p.startswith(f"{os.getpid()}:") for p in sb.processes_of(os.getuid()))


def test_a_task_over_its_time_in_pid_1_is_a_timeout_with_what_was_killed():
    rep = {
        "pidns": "pid:[1]",
        "netns": "net:[2]",
        "mntns": "mnt:[3]",
        "exit": -9,
        "task_timeout": True,
    }
    rep["alive_at_timeout"] = ["7 sleep 120"]
    pr = sb.problems(rep)
    assert pr == ["TASK_TIMEOUT: over its time; killed then: ['7 sleep 120']"]


def test_a_missing_report_still_carries_the_outer_evidence():
    rep = {
        "report_missing": True,
        "outer_exit": -9,
        "timed_out": True,
        "cgroup_left": ["9"],
        "uid_processes": [],
    }
    pr = sb.problems(rep)
    assert pr[0].startswith("ISOLATION_UNPROVEN: no report")
    assert "TASK_TIMEOUT: the scope was killed" in pr
    assert any("cgroup still holds" in p for p in pr)


def test_the_probe_reads_regular_files_and_never_waits_on_a_fifo(tmp_path):
    os.mkfifo(tmp_path / "pipe")  # open() for reading would block until a writer comes
    (tmp_path / "t").write_text("x ghs_" + "Q" * 36 + " y")
    out = tmp_path / "out.json"
    assert sb.probe_inside(str(out), [str(tmp_path)]) == 0
    rep = json.loads(out.read_text())
    assert (
        hashlib.sha256(("ghs_" + "Q" * 36).encode()).hexdigest()
        in rep["token_candidate_sha256"]
    )


def test_release_gives_back_owner_and_owner_access_confined(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sb, "_run", lambda *argv: calls.append(argv))
    base = tmp_path / "ws" / "task"
    base.mkdir(parents=True)
    sb.release(str(base), 1001, 1002, str(tmp_path / "ws"))
    assert calls == [
        ("sudo", "-n", "chown", "-R", "-P", "-h", "1001:1002", "--", str(base)),
        ("sudo", "-n", "chmod", "-R", "u+rwX", "--", str(base)),
    ]


def test_confine_refuses_links_roots_and_paths_outside(tmp_path):
    root = tmp_path / "ws"
    (root / "task" / "io").mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", root / "link")
    assert sb.confine(str(root / "task" / "io"), str(root)) == str(root / "task" / "io")
    for bad, top in [
        (root / "link", root),  # a symbolic link
        (root, root),  # the root itself
        (tmp_path / "elsewhere", root),  # outside
        (root / "task" / ".." / ".." / "elsewhere", root),  # out by ..
    ]:
        with pytest.raises(RuntimeError):
            sb.confine(str(bad), str(top))
    with pytest.raises(RuntimeError):
        sb.confine("relative/path", str(root))


def test_a_cache_others_cannot_read_is_reported(tmp_path):
    (tmp_path / "ok").write_text("x")
    (tmp_path / "secret").write_text("x")
    (tmp_path / "secret").chmod(0o600)
    assert sb.unreadable_by_others(tmp_path) == [str(tmp_path / "secret")]


def test_the_walk_says_when_its_limit_cut_it_short(tmp_path):
    for i in range(5):
        (tmp_path / f"f{i}").write_text("x", encoding="utf-8")
    files, cut = sb._walk_files([str(tmp_path)], 5)
    assert len(files) == 5 and cut is False
    files, cut = sb._walk_files([str(tmp_path)], 4)
    assert len(files) == 4 and cut is True


def test_the_parallel_scan_finds_a_planted_token_and_reads_regular_files_only(tmp_path):
    token = b"ghs_" + b"Z" * 36
    (tmp_path / "a").write_bytes(b"nothing")
    (tmp_path / "b").write_bytes(b"x " + token + b" y")
    (tmp_path / "big").write_bytes(
        token + b"\0" * (1 << 20)
    )  # over 1 MiB: not read, as before
    os.mkfifo(tmp_path / "fifo")
    os.symlink(tmp_path / "b", tmp_path / "link")
    out = tmp_path / "out" / "probe.json"
    out.parent.mkdir()
    assert sb.probe_inside(str(out), [str(tmp_path)]) == 0
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["token_candidate_sha256"] == [hashlib.sha256(token).hexdigest()]
    assert rep["walk_truncated"] is False
    assert rep["files_listed"] >= 5
    assert rep["walk_seconds"] >= 0 and rep["scan_seconds"] >= 0


def test_killed_processes_are_reaped_before_anything_is_listed():
    """L12 t3 (smoke 51658600153): processes killed at the deadline must be gone, not listed as survivors."""
    import signal
    import time

    kids = []
    for _ in range(3):
        pid = os.fork()
        if pid == 0:
            time.sleep(60)
            os._exit(0)
        kids.append(pid)
    for pid in kids:
        os.kill(pid, signal.SIGKILL)
    t0 = time.monotonic()
    sb._reap_killed(10.0)
    assert time.monotonic() - t0 < 5
    for pid in kids:
        with pytest.raises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)


def test_a_child_that_does_not_die_is_left_after_the_bound():
    import signal
    import time

    pid = os.fork()
    if pid == 0:
        time.sleep(60)
        os._exit(0)
    try:
        t0 = time.monotonic()
        sb._reap_killed(0.3)  # nothing killed it: still a child after the bound
        assert time.monotonic() - t0 >= 0.3
        assert os.waitpid(pid, os.WNOHANG) == (0, 0)
    finally:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)


def test_the_probe_finds_build_cache_directories_the_task_cannot_add_to(tmp_path):
    """#337 run 51658574189: cache directories owned by the runner below the overlay; go then failed as
    "package ... is not in std". The probe tries every existing directory of the cache it is given.
    """
    cache = tmp_path / "gocache"
    (cache / "aa").mkdir(parents=True)
    (cache / "bb").mkdir()
    (cache / "bb" / "entry").write_bytes(b"x")
    (cache / "README").write_text("not a directory", encoding="utf-8")
    os.chmod(cache / "bb", 0o555)
    out = tmp_path / "probe.json"
    try:
        assert sb.probe_inside(str(out), [str(tmp_path / "none")], str(cache)) == 0
    finally:
        os.chmod(cache / "bb", 0o755)
    rep = json.loads(out.read_text(encoding="utf-8"))
    assert rep["gocache_dirs_tried"] == 2
    assert rep["gocache_unwritable"] == ["bb: PermissionError"]
    assert sorted(p.name for p in (cache / "aa").iterdir()) == []  # nothing left behind
    assert any("build cache" in p for p in sb.probe_verdict(rep, None))


def test_the_probe_reads_what_changed_since_boot_and_counts_the_rest(tmp_path):
    """The token exists only after boot: a file whose inode is older is counted, not read. Without a boot time
    (since=None) everything is read, as before."""
    import time

    token = b"ghs_" + b"Q" * 36
    (tmp_path / "t").write_bytes(token)
    (tmp_path / "u").write_bytes(b"plain")
    out = tmp_path / "o.json"
    want = [hashlib.sha256(token).hexdigest()]

    def probe(since):
        sb.probe_inside(str(out), [str(tmp_path)], None, since)
        return json.loads(out.read_text(encoding="utf-8"))

    rep = probe(-1.0)  # the default: the kernel's boot time less the margin
    assert rep["token_candidate_sha256"] == want
    assert rep["read_since"] == sb.boot_time() - sb.PROBE_CTIME_MARGIN
    rep = probe(None)
    assert (
        rep["token_candidate_sha256"] == want and rep["files_unchanged_since_boot"] == 0
    )
    rep = probe(time.time() + 3600)  # everything older than since: counted, not read
    assert rep["token_candidate_sha256"] == []
    assert rep["files_unchanged_since_boot"] >= 2


def test_the_boot_time_is_read_from_the_kernel():
    bt = sb.boot_time()
    assert bt is not None and 0 < bt < __import__("time").time()


def test_a_finished_probe_leaves_its_last_progress_beside_the_report(tmp_path):
    (tmp_path / "f").write_bytes(b"x")
    out = tmp_path / "probe.json"
    assert sb.probe_inside(str(out), [str(tmp_path)]) == 0
    prog = json.loads((tmp_path / "probe.json.progress").read_text(encoding="utf-8"))
    assert prog["phase"] == "done" and prog["counts"]["listed"] >= 1
    assert prog["reads_in_flight"] == []


def test_a_stuck_probe_says_where_it_is_stuck(tmp_path, monkeypatch):
    """Smoke 51665915151, worker r0: the probe hit its deadline and left nothing. A read that does not return
    shows up in the progress record with its age."""
    import threading
    import time

    (tmp_path / "stuck").write_bytes(b"x")
    release = threading.Event()
    real = sb._scan_file

    def slow(f, since=None):
        if f.endswith("/stuck"):
            release.wait(10)
        return real(f, since)

    monkeypatch.setattr(sb, "_scan_file", slow)
    out = tmp_path / "out" / "probe.json"
    out.parent.mkdir()
    th = threading.Thread(target=sb.probe_inside, args=(str(out), [str(tmp_path)]))
    th.start()
    prog: dict = {}
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                prog = json.loads(
                    (out.parent / "probe.json.progress").read_text(encoding="utf-8")
                )
            except (OSError, ValueError):
                prog = {}
            if prog.get("reads_in_flight"):
                break
            time.sleep(0.05)
    finally:
        release.set()
        th.join()
    assert prog["phase"] == "scan"
    assert prog["reads_in_flight"][0][0].endswith("/stuck")


# PID 1's reaping (sandbox `inner`), without root: a subreaper stands in for PID 1 of the namespace, so the orphans
# of its task are reparented to it, and RLIMIT_NPROC stands in for the unit's TasksMax (a zombie holds its pid).
PID1 = r"""
import ctypes, json, os, resource, sys, time
sys.path.insert(0, sys.argv[1])
import task_sandbox as sb
n, live, headroom = int(sys.argv[2]), sys.argv[3] == "live", int(sys.argv[4])
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
def threads():
    t = 0
    for d in os.listdir("/proc"):
        try:
            if d.isdigit() and os.stat("/proc/" + d).st_uid == os.getuid():
                t += len(os.listdir("/proc/%s/task" % d))
        except OSError:
            pass
    return t
mine = threads()  # RLIMIT_NPROC counts the user's threads
if headroom:
    resource.setrlimit(resource.RLIMIT_NPROC, (mine + headroom, resource.getrlimit(resource.RLIMIT_NPROC)[1]))
r, w = os.pipe()
child = os.fork()
if child == 0:  # the task: n short-lived orphans (double fork), optionally one that lives on
    os.close(r)
    try:
        for _ in range(n):
            mid = os.fork()
            if mid == 0:
                if os.fork() == 0:
                    os._exit(0)  # the orphan: exits at once, reparented to the subreaper
                os._exit(0)
            os.waitpid(mid, 0)
        if live:
            pid = os.fork()
            if pid == 0:
                os.setsid(); time.sleep(30); os._exit(0)
            os.write(w, str(pid).encode())
        time.sleep(0.5)  # the task still runs while its last orphans exit
    except OSError as exc:
        os.write(w, ("fork failed: " + str(exc)).encode()); os._exit(3)
    os._exit(0)
os.close(w)
rep = {}
status = sb._wait_task(child, None, time.time(), rep)
msg = os.read(r, 200).decode()
zombies = [d for d in os.listdir("/proc") if d.isdigit() and
           open("/proc/%s/stat" % d).read().split(") ")[1].split()[:2] == ["Z", str(os.getpid())]]
out = {"exit": os.waitstatus_to_exitcode(status), "reaped": rep["reaped_orphans"], "msg": msg, "zombies": len(zombies)}
if live and msg.isdigit():
    out["live_alive"] = os.path.exists("/proc/" + msg) and open("/proc/%s/stat" % msg).read().split(") ")[1][0] != "Z"
    os.kill(int(msg), 9); os.waitpid(int(msg), 0)
print(json.dumps(out))
"""


def pid1(n, live=False, headroom=0):
    """Run the stand-in PID 1 over a task with n exited orphans; its summary."""
    import subprocess

    r = subprocess.run(
        [
            sys.executable,
            "-c",
            PID1,
            os.path.join(REPO, "scripts"),
            str(n),
            "live" if live else "-",
            str(headroom),
        ],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_pid1_reaps_every_exited_orphan_while_the_task_runs():
    """Positive: 500 orphans exit while the task runs; none is left a zombie, every one is counted."""
    out = pid1(500)
    assert out == {"exit": 0, "reaped": 500, "msg": "", "zombies": 0}


def test_pid1_does_not_touch_an_orphan_that_still_lives():
    """Negative: an orphan alive at the end of the task is not reaped or stopped: it is a leftover, as before."""
    out = pid1(20, live=True)
    assert out["exit"] == 0 and out["reaped"] == 20 and out["live_alive"] is True


def test_pid1_keeps_a_long_task_inside_a_small_pid_budget():
    """Load under a limit: 5000 orphans with only 40 pids of headroom. Without the reaping the zombies would take
    the budget and the task's fork would fail (the counter-control of this test)."""
    out = pid1(5000, headroom=40)
    assert out == {"exit": 0, "reaped": 5000, "msg": "", "zombies": 0}
