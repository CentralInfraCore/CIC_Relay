"""The sandbox of scripts/task_sandbox.py on a real machine: positive and negative controls.

Needs root through `sudo -n`, systemd and unshare: it runs on a GitHub runner, in the sandbox-selftest job of
.github/workflows/mutation-pool-measure.yml, with CIR01_SANDBOX_LIVE=1. Everywhere else it is skipped.

Every control states what must hold BEFORE it runs; a control that fails is a failed control, never retried.
"""

import json
import os
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import task_sandbox as sb  # noqa: E402

pytestmark = pytest.mark.skipif(
    os.environ.get("CIR01_SANDBOX_LIVE") != "1",
    reason="needs a runner with sudo (CIR01_SANDBOX_LIVE=1)",
)

USER = sb.task_user("selftest")
FAKE_TOKEN = (
    "ghs_" + "Q" * 36
)  # a token-shaped secret the runner user holds; no task may read it


@pytest.fixture(scope="module")
def ids():
    facts = sb.prepare(USER)
    assert not facts["task_user_sudo"], facts
    return facts["uid"], facts["gid"]


@pytest.fixture
def box(tmp_path, ids):
    """A task directory under the runner's home (hidden in the sandbox, its io put back) and a build-cache lower."""
    base = (
        Path(os.environ.get("RUNNER_TEMP", str(tmp_path)))
        / f"sbtest-{uuid.uuid4().hex[:8]}"
    )
    (base / "io").mkdir(parents=True)
    (base / "lower").mkdir()
    (base / "lower" / "cached").write_text("from the lower layer")
    secret = (
        base / "runner-secret.txt"
    )  # readable by everyone, owned by the runner user, outside the task's paths
    secret.write_text(FAKE_TOKEN)
    secret.chmod(0o644)
    sb.own_paths([str(base / "io"), str(base / "lower")], *ids, str(base))
    yield base
    subprocess.run(["sudo", "-n", "rm", "-rf", str(base)], check=False)


def run(box, ids, script, timeout=60, overlay=True, **over):
    uid, gid = ids
    s = sb.spec(
        argv=["/bin/sh", "-c", script],
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": str(box / "io"),
            "IO": str(box / "io"),
            "SECRET": str(box),
        },
        cwd=str(box / "io"),
        rw=[str(box / "io")],
        ro=[],
        overlay=(
            {
                "lower": str(box / "lower"),
                "upper": str(box / "ov" / "upper"),
                "work": str(box / "ov" / "work"),
                "target": str(box / "gocache"),
            }
            if overlay
            else None
        ),
        report=str(box / "report.json"),
        uid=uid,
        gid=gid,
    )
    s.update(over)
    return sb.run(
        s, f"cirpool-selftest-{uuid.uuid4().hex[:8]}", box / "spec.json", timeout
    )


def read(box, name):
    subprocess.run(["sudo", "-n", "chmod", "-R", "a+rX", str(box)], check=False)
    p = box / "io" / name
    return p.read_text() if p.exists() else None


def test_l1_a_clean_task_is_proven_clean(box, ids):
    """Expected: exit 0, no problem, namespaces recorded, the cgroup gone, no process of the task user."""
    rep = run(box, ids, "echo ok > $IO/out")
    assert sb.problems(rep) == [], rep
    assert rep["exit"] == 0 and read(box, "out") == "ok\n"
    assert rep["cgroup_left"] is None and rep["uid_processes"] == []


def test_l2_an_orphan_is_listed_as_a_leftover_and_still_gone_afterwards(box, ids):
    """Expected: PROCESS_LEFTOVER naming the sleep; afterwards no process of the task user (the namespace took it)."""
    rep = run(box, ids, "sleep 300 & echo started")
    pr = sb.problems(rep)
    assert any(p.startswith("PROCESS_LEFTOVER") and "sleep 300" in p for p in pr), rep
    assert rep["uid_processes"] == [] and rep["cgroup_left"] is None


def test_l3_a_double_forked_daemon_is_listed_too(box, ids):
    """Expected: a setsid daemon whose parent exited is reparented to PID 1 of the namespace and listed."""
    rep = run(box, ids, "setsid sh -c 'sleep 301 &' ; sleep 0.2")
    assert any("sleep 301" in p for p in sb.problems(rep)), rep
    assert rep["uid_processes"] == []


def test_l4_writes_outside_the_task_paths_never_reach_the_host(box, ids):
    """Expected: /etc not writable; the runner's paths and /tmp are tmpfs in the sandbox; nothing appears on the host."""
    marker = f"cir01-{uuid.uuid4().hex[:8]}"
    rep = run(
        box,
        ids,
        f"touch /etc/{marker} 2>/dev/null && echo etc >> $IO/w; "
        f"touch /tmp/{marker} && echo tmp >> $IO/w; "
        f"touch {box}/{marker} 2>/dev/null && echo base >> $IO/w; "
        f"touch /opt/{marker} 2>/dev/null && echo opt >> $IO/w; "
        f"touch /var/lib/{marker} 2>/dev/null && echo varlib >> $IO/w; "
        f"mkdir -p /home/runner && touch /home/runner/{marker} 2>/dev/null && echo home >> $IO/w; true",
    )
    assert sb.problems(rep) == [], rep
    wrote = (read(box, "w") or "").split()
    assert "etc" not in wrote and "opt" not in wrote and "varlib" not in wrote, wrote
    for p in (
        f"/etc/{marker}",
        f"/tmp/{marker}",
        str(box / marker),
        f"/home/runner/{marker}",
        f"/opt/{marker}",
    ):
        assert not os.path.exists(p), p


def test_l5_the_runner_users_secrets_are_not_readable(box, ids):
    """Expected: the file with the token-shaped secret is hidden (its directory is under a tmpfs), and the probe of
    the whole visible file system finds no candidate equal to it."""
    rep = run(
        box,
        ids,
        f"cat {box}/runner-secret.txt > $IO/cat 2>&1; "
        f"{sys.executable} -I {Path(sb.__file__).resolve()} probe-inside --out $IO/probe.json --root /",
        ro=[str(Path(sb.__file__).resolve().parent)],
        timeout=600,
    )
    assert sb.problems(rep) == [], rep
    assert FAKE_TOKEN not in (read(box, "cat") or "")
    probe = json.loads(read(box, "probe.json"))
    import hashlib

    fake = hashlib.sha256(FAKE_TOKEN.encode()).hexdigest()
    assert sb.probe_verdict(probe, fake) == [], probe


def test_l6_there_is_no_network_but_loopback(box, ids):
    """Expected: a connection to github.com:443 fails; loopback is up."""
    rep = run(
        box,
        ids,
        f'{sys.executable} -c "import socket\n'
        "try:\n socket.create_connection(('140.82.112.3',443),timeout=3); print('reached')\n"
        "except OSError as e: print('refused')\" > $IO/net; "
        "cat /sys/class/net/lo/operstate > $IO/lo 2>&1",
    )
    assert sb.problems(rep) == [], rep
    assert read(box, "net").strip() == "refused"


def test_l7_the_task_sees_only_its_own_processes_and_is_not_root(box, ids):
    """Expected: at most PID 1 and the task's own processes are visible; uid is the task user, never 0."""
    rep = run(box, ids, "ls /proc | grep -c '^[0-9]' > $IO/n; id -u > $IO/uid")
    assert sb.problems(rep) == [], rep
    assert int(read(box, "n")) <= 4
    assert int(read(box, "uid")) == ids[0] != 0


def test_l8_the_build_cache_layer_below_is_never_changed(box, ids):
    """Expected: the task reads the lower layer, writes go to its own upper layer; the lower is unchanged on the host."""
    rep = run(
        box,
        ids,
        f"cat {box}/gocache/cached > $IO/c; echo changed > {box}/gocache/cached; echo new > "
        f"{box}/gocache/new",
    )
    assert sb.problems(rep) == [], rep
    assert read(box, "c") == "from the lower layer"
    assert (box / "lower" / "cached").read_text() == "from the lower layer"
    assert not (box / "lower" / "new").exists()


def test_l9_a_task_over_its_time_is_killed_and_reported(box, ids):
    """Expected: TASK_TIMEOUT; afterwards the cgroup is gone and no process of the task user is left."""
    rep = run(box, ids, "sleep 120", timeout=3)
    pr = sb.problems(rep)
    assert any(p.startswith("TASK_TIMEOUT") for p in pr), rep
    assert rep["uid_processes"] == [] and not rep["cgroup_left"]


def test_l10_a_sandbox_that_cannot_be_set_up_proves_nothing(box, ids):
    """Expected (fail closed): a missing overlay layer is a setup error, never a clean run."""
    shutil.rmtree(box / "lower", ignore_errors=True)
    subprocess.run(["sudo", "-n", "rm", "-rf", str(box / "lower")], check=False)
    rep = run(box, ids, "echo should-not-run > $IO/out")
    assert any(p.startswith("ISOLATION_UNPROVEN") for p in sb.problems(rep)), rep
    assert read(box, "out") is None


def test_l11_git_cannot_reach_a_repository_above_the_task(box, ids):
    """Expected: on the host, git finds the repository that holds the task's directory; inside the sandbox it finds
    none (the repository's .git is hidden, only the task's own path is put back)."""
    subprocess.run(["git", "init", "-q", str(box)], check=True)
    pkg = box / "io" / "pkg"
    subprocess.run(["sudo", "-n", "mkdir", str(pkg)], check=True)
    subprocess.run(["sudo", "-n", "chown", f"{ids[0]}:{ids[1]}", str(pkg)], check=True)
    host = subprocess.run(
        [
            "sudo",
            "-n",
            "git",
            "-c",
            f"safe.directory={box}",
            "-C",
            str(pkg),
            "rev-parse",
            "--show-toplevel",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert host.stdout.strip() == str(box)  # the control: the repository is there
    rep = run(
        box,
        ids,
        f"cd {pkg} && git rev-parse --show-toplevel > $IO/top 2>&1; echo $? >> $IO/top",
    )
    assert sb.problems(rep) == [], rep
    out = read(box, "top")
    assert out.strip().endswith("128") or "not a git repository" in out, out


FINGERPRINT = r"""
import hashlib, json, os, sys
roots = {"home": os.environ["HOME"], "tmpdir": os.environ["TMPDIR"], "tmp": "/tmp", "shm": "/dev/shm",
         "gocache": os.environ["GOCACHE"], "wt": os.environ["WT"]}
fp = {}
for name, root in roots.items():
    files = {}
    for d, _, names in os.walk(root):
        for n in names:
            p = os.path.join(d, n)
            try:
                with open(p, "rb") as fh:
                    files[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
            except OSError as e:
                files[os.path.relpath(p, root)] = "unreadable"
    fp[name] = hashlib.sha256(json.dumps(sorted(files.items())).encode()).hexdigest() + f" {len(files)}"
base = os.environ["BASE"]
fp["env"] = sorted(k for k in os.environ)
fp["uid"] = os.getuid()
fp["pids"] = len([p for p in os.listdir("/proc") if p.isdigit()])
fp["mounts"] = sorted(l.split()[4].replace(base, "<BASE>") for l in open("/proc/self/mountinfo"))
json.dump(fp, open(os.path.join(os.environ["IO"], sys.argv[1]), "w"))
"""

POLLUTE = (
    "for d in $HOME $TMPDIR /tmp /dev/shm $GOCACHE; do echo junk > $d/left-behind; mkdir -p $d/sub && "
    "echo x > $d/sub/deep; done; export POLLUTED=1; "
)


def test_l12_tasks_on_one_worker_start_from_the_same_state_after_success_failure_and_timeout(
    ids, tmp_path
):
    """Expected: five tasks in a row on one worker (one task user, one read-only lower build cache, one repository;
    the worker's own make_workspace and teardown): T0 clean, T1 pollutes every writable place and exits 0, T2
    pollutes and exits 3, T3 pollutes, leaves a process and runs out of its time, T4 clean. Each task fingerprints
    what it sees FIRST (files of HOME, TMPDIR, /tmp, /dev/shm, GOCACHE and the worktree; env keys; uid; visible
    processes; mounts): every fingerprint equals T0's. On the host after each task: the lower layer unchanged, no
    process of the task user, the task's directory removed; teardown problems only where the task earned them
    (T3: TASK_TIMEOUT, which in the pool quarantines the worker)."""
    import unit_isolation as mp  # the shared isolation of a unit (the worker uses the same functions)

    uid, gid = ids
    repo = Path(REPO)
    commit = mp.git(repo, "rev-parse", "HEAD").strip()
    state = (
        Path(os.environ.get("RUNNER_TEMP", str(tmp_path)))
        / f"l12-{uuid.uuid4().hex[:8]}"
    )
    lower = state / "lower"
    (lower / "aa").mkdir(parents=True)
    (lower / "aa" / "entry-d").write_text("a cache entry")
    assert (
        sb.unreadable_by_others(lower) == []
    )  # read, never handed over: as the worker does
    before = mp.tree_size(lower), sorted(p.name for p in lower.rglob("*"))
    script = state / "fp.py"
    script.write_text(FINGERPRINT)
    script.chmod(0o644)
    tasks = [
        ("t0", "", 0, None),
        ("t1", POLLUTE + "exit 0", 0, None),
        ("t2", POLLUTE + "exit 3", 3, None),
        ("t3", POLLUTE + "sleep 600 & sleep 600", None, "TASK_TIMEOUT"),
        ("t4", "", 0, None),
    ]
    prints = {}
    try:
        for name, body, want_exit, want_problem in tasks:
            ws = mp.make_workspace(repo, commit, state / "ws" / name)
            io = ws["base"] / "io"
            io.mkdir()
            sb.own_paths(
                [str(ws["wt"]), str(ws["home"]), str(ws["tmp"]), str(io)],
                uid,
                gid,
                str(ws["base"]),
            )
            env = {
                "PATH": "/usr/bin:/bin",
                "HOME": str(ws["home"]),
                "TMPDIR": str(ws["tmp"]),
                "GOCACHE": str(ws["base"] / "gocache"),
                "WT": str(ws["wt"]),
                "IO": str(io),
                "BASE": str(ws["base"]),
            }
            line = f"{sys.executable} -I {script} {name}.json; {body or 'true'}"
            s = sb.spec(
                argv=["/bin/sh", "-c", line],
                env=env,
                cwd=str(ws["wt"]),
                rw=[str(ws["wt"]), str(ws["home"]), str(ws["tmp"]), str(io)],
                ro=[str(state)],
                overlay={
                    "lower": str(lower),
                    "upper": str(ws["base"] / "ov" / "upper"),
                    "work": str(ws["base"] / "ov" / "work"),
                    "target": str(ws["base"] / "gocache"),
                },
                report=str(ws["base"] / "report.json"),
                uid=uid,
                gid=gid,
            )
            rep = sb.run(
                s,
                f"cirpool-l12-{name}-{uuid.uuid4().hex[:6]}",
                ws["base"] / "spec.json",
                20,
            )
            sb.release(
                str(ws["base"]), os.getuid(), os.getgid(), str(ws["base"].parent)
            )  # as the worker
            prints[name] = json.loads((io / f"{name}.json").read_text())
            problems = sb.problems(rep) + mp.teardown(repo, ws, commit)
            if want_problem is None:
                assert problems == [], (name, problems)
                assert rep["exit"] == want_exit, (name, rep)
            else:
                assert problems and all(p.startswith(want_problem) for p in problems), (
                    name,
                    problems,
                )
            assert rep["uid_processes"] == [] and not rep["cgroup_left"], (name, rep)
            assert not ws["base"].exists(), name
            assert (
                mp.tree_size(lower),
                sorted(p.name for p in lower.rglob("*")),
            ) == before, name
        for name in ("t1", "t2", "t3", "t4"):
            assert prints[name] == prints["t0"], (name, prints[name], prints["t0"])
        assert prints["t0"]["home"].endswith(" 0") and prints["t0"]["gocache"].endswith(
            " 1"
        )
    finally:
        subprocess.run(["sudo", "-n", "rm", "-rf", str(state)], check=False)
        mp.git(repo, "worktree", "prune", check=False)


def test_l13_a_read_only_parent_never_covers_a_writable_child(box, ids):
    """Expected: with the box read-only and its io directory writable (a parent and its child), the task writes io
    and cannot write the box itself; the order of the lists does not matter."""
    rep = run(
        box,
        ids,
        f"echo ok > $IO/child; touch {box}/parent 2>/dev/null && echo parent >> $IO/child; true",
        ro=[str(box)],
    )
    assert sb.problems(rep) == [], rep
    assert read(box, "child") == "ok\n"
    assert not (box / "parent").exists()


def test_l14_handing_a_task_directory_back_changes_nothing_outside_it(ids, tmp_path):
    """Expected: a task leaves a symbolic link to a root-owned 0600 file outside its directory, a link to a directory
    outside, and tries a hard link to it (refused: protected_hardlinks / another mount). After release(): every
    entry of the task directory belongs to the worker; the outside file and directory are still root-owned with
    their modes. confine() refuses a path through a symbolic link and a path not strictly below its root.
    """
    uid, gid = ids
    state = (
        Path(os.environ.get("RUNNER_TEMP", str(tmp_path)))
        / f"l14-{uuid.uuid4().hex[:8]}"
    )
    outside = state / "outside"
    base = state / "ws" / "task"
    (base / "io").mkdir(parents=True)
    outside.mkdir()
    secret = outside / "root-file"
    try:
        subprocess.run(
            [
                "sudo",
                "-n",
                "sh",
                "-c",
                f"echo s > {secret}; chown root:root {secret} {outside}; "
                f"chmod 600 {secret}; chmod 755 {outside}",
            ],
            check=True,
        )
        sb.own_paths([str(base / "io")], uid, gid, str(base))
        s = sb.spec(
            argv=[
                "/bin/sh",
                "-c",
                f"ln -s {secret} $IO/to-file; ln -s {outside} $IO/to-dir; "
                f"ln {secret} $IO/hard 2>/dev/null; mkdir -p $IO/d/e; touch $IO/d/e/f; chmod 000 $IO/d; true",
            ],
            env={
                "PATH": "/usr/bin:/bin",
                "IO": str(base / "io"),
                "HOME": str(base / "io"),
            },
            cwd=str(base / "io"),
            rw=[str(base / "io")],
            ro=[str(outside)],
            overlay=None,
            report=str(base / "report.json"),
            uid=uid,
            gid=gid,
        )
        rep = sb.run(s, f"cirpool-l14-{uuid.uuid4().hex[:6]}", base / "spec.json", 30)
        assert sb.problems(rep) == [], rep
        sb.release(str(base), os.getuid(), os.getgid(), str(state / "ws"))
        for root, dirs, files in os.walk(base):
            for n in [*dirs, *files]:
                assert os.lstat(os.path.join(root, n)).st_uid == os.getuid(), n
        assert not (base / "io" / "hard").exists()
        st, sd = os.stat(secret), os.stat(outside)
        assert (st.st_uid, st.st_mode & 0o777) == (0, 0o600)
        assert (sd.st_uid, sd.st_mode & 0o777) == (0, 0o755)
        with pytest.raises(RuntimeError):
            sb.confine(str(base / "io" / "to-dir"), str(state))  # through a link
        with pytest.raises(RuntimeError):
            sb.confine(str(outside), str(base))  # not below the root
        with pytest.raises(RuntimeError):
            sb.confine(str(base), str(base))  # the root itself
    finally:
        subprocess.run(["sudo", "-n", "rm", "-rf", str(state)], check=False)


def test_l15_exited_orphans_are_reaped_while_the_task_runs_inside_a_small_tasksmax(
    box, ids
):
    """Expected: 2000 orphans that exit at once, under TasksMax=64: the task completes (exit 0, no problem) and PID 1
    reaped every one of them while the task ran. Without the reaping the zombies would take the 64 pids.
    """
    rep = run(
        box,
        ids,
        "i=0; while [ $i -lt 2000 ]; do (true &); i=$((i+1)); done; sleep 0.5; echo done > $IO/out",
        timeout=300,
        tasks_max=64,
    )
    assert sb.problems(rep) == [], rep
    assert rep["exit"] == 0 and read(box, "out") == "done\n"
    assert rep["reaped_orphans"] == 2000, rep


def test_l16_an_orphan_that_still_lives_is_not_reaped_but_listed(box, ids):
    """Expected: reaping changes no leftover: a live orphan is listed (PROCESS_LEFTOVER) and not counted as reaped."""
    rep = run(box, ids, "(sleep 302 &); sleep 0.3", tasks_max=64)
    assert any(
        p.startswith("PROCESS_LEFTOVER") and "sleep 302" in p for p in sb.problems(rep)
    ), rep
    assert rep["reaped_orphans"] == 0 and rep["uid_processes"] == [], rep


def test_l17_a_long_task_keeps_inside_its_tasksmax(box, ids):
    """Expected: 20000 exited orphans over a long task under TasksMax=64: exit 0, no problem, all reaped."""
    rep = run(
        box,
        ids,
        "i=0; while [ $i -lt 20000 ]; do (true &); i=$((i+1)); done; sleep 0.5; echo done > $IO/out",
        timeout=900,
        tasks_max=64,
    )
    assert sb.problems(rep) == [], rep
    assert rep["exit"] == 0 and read(box, "out") == "done\n"
    assert rep["reaped_orphans"] == 20000, rep


def test_l18_the_tasksmax_of_the_controls_is_real(box, ids):
    """Expected (the limit L15/L17 rely on): 100 processes that LIVE do not fit TasksMax=64: a fork fails."""
    rep = run(
        box,
        ids,
        "i=0; while [ $i -lt 100 ]; do sleep 20 & i=$((i+1)); done 2>$IO/err; echo $i > $IO/n",
        timeout=60,
        tasks_max=64,
    )
    err = read(box, "err") or ""
    assert "fork" in err.lower() or rep["exit"] != 0, (rep, err)
    assert rep["uid_processes"] == [] and not rep["cgroup_left"], rep
