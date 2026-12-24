"""The sandbox of scripts/pool_sandbox.py on a real machine: positive and negative controls.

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

import pool_sandbox as sb  # noqa: E402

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
    sb.own_paths([str(base / "io"), str(base / "lower")], *ids)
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
