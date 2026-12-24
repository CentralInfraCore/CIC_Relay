"""The pool's log on git refs (scripts/pool_gitref.py), against a real bare remote and real clones.

The claim, the fold and the fencing are the pool's own (scripts/mutation_pool.py); these tests check that they keep
their guarantees when the log is git refs shared by two machines: a record is created once (the server refuses the
second create), the claim of an epoch has exactly one winner across clones, an expired lease is reclaimed under a newer
epoch, a result of the fenced epoch is never accepted, a record with a wrong digest is ignored, and the namespace of a
run is deleted without touching another.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

import mutation_pool as mp  # noqa: E402
import pool_gitref as pg  # noqa: E402
from test_tools.test_mutation_pool import (  # noqa: E402, F401  (world is a fixture)
    POOL,
    Clock,
    only,
    policy,
    put_result,
    reference,
    state,
    world,
    write_policy,
)


def git(*args: str, cwd: Path | None = None) -> str:
    """git, checked."""
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout


@pytest.fixture
def remote(tmp_path):
    """A bare remote and a first clone (runner a) that holds one commit."""
    bare = tmp_path / "remote.git"
    git("init", "-q", "--bare", str(bare))
    work = tmp_path / "a"
    git("init", "-q", str(work))
    (work / "f").write_text("x\n")
    git("add", ".", cwd=work)
    git(
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "--no-verify",
        "-m",
        "x",
        cwd=work,
    )
    git("remote", "add", "origin", str(bare), cwd=work)
    return work


def other_clone(remote: Path, name: str) -> Path:
    """A second repository on the same remote, as another runner."""
    c = remote.parent / name
    git("init", "-q", str(c))
    git("remote", "add", "origin", str(remote.parent / "remote.git"), cwd=c)
    return c


def test_a_record_is_created_once_and_read_back_from_another_clone(remote):
    a = pg.GitRefLog(remote, "origin", "pool/run1")
    b = pg.GitRefLog(other_clone(remote, "b"), "origin", "pool/run1")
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
    log = pg.GitRefLog(remote, "origin", "pool/run2")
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
        f"{blob}:refs/pool/run2/claims/t/000001.json",
        cwd=remote,
    )
    log.refresh()
    assert log.one("claims/t/000001.json") is None
    assert log.corrupt == ["claims/t/000001.json"]


def test_delete_all_removes_the_namespace_only(remote):
    log = pg.GitRefLog(remote, "origin", "pool/run3")
    keep = pg.GitRefLog(remote, "origin", "pool/other")
    log.write_once("a.json", {"kind": "x"})
    log.write_once("b/c.json", {"kind": "x"})
    keep.write_once("a.json", {"kind": "x"})
    assert log.delete_all() == 2
    listing = git("ls-remote", "origin", cwd=remote)
    assert "refs/pool/other/a.json" in listing
    assert "run3" not in listing


def test_the_pool_claim_has_one_winner_across_clones_and_fences_the_older_epoch(
    world, remote  # noqa: F811  (the imported fixture)
):
    """mutation_pool.claim on two machines: one winner per epoch, reclaim after the lease, the late result dead."""
    clock = Clock()
    a = pg.GitRefLog(remote, "origin", "pool/run4", clock=clock)
    b = pg.GitRefLog(other_clone(remote, "b"), "origin", "pool/run4", clock=clock)
    pol = policy(lease_seconds=10)
    t = world["ts"]["tasks"][0]
    one = only(world["ts"], pol, t)
    assert mp.claim(a, one, pol, "A") == (t, 1)
    assert (
        mp.claim(b, one, pol, "B") is None
    )  # b refreshes inside claim: the task is RUNNING
    clock.t += 11  # no beat for longer than the lease
    assert mp.claim(b, one, pol, "B") == (t, 2)
    put_result(a, world["ts"], t, 1, worker="A")  # A was only slow
    b.refresh()
    st = state(b, world["ts"], t, pol)
    assert (st["state"], st["epoch"]) == ("RUNNING", 2)
    put_result(b, world["ts"], t, 2, worker="B")
    a.refresh()
    st = state(a, world["ts"], t, pol)
    assert (st["state"], st["epoch"], st["result"]["worker"]) == ("DONE", 2, "B")


def test_a_command_takes_the_git_ref_log_only_when_asked(remote, tmp_path):
    """--log alone is the local directory log; --log-remote makes it the git refs of that remote."""
    ap = mp.argparse.Namespace(
        log=str(tmp_path / "dir"), log_remote=None, log_namespace="x"
    )
    assert type(mp.open_log(ap)) is mp.Log
    ap = mp.argparse.Namespace(
        log=str(remote), log_remote="origin", log_namespace="pool/run5"
    )
    log = mp.open_log(ap)
    assert isinstance(log, pg.GitRefLog)
    assert log.ref("a.json") == "refs/pool/run5/a.json"
    assert json.loads(json.dumps(log.snapshot)) == {}


def test_a_run_on_the_git_ref_log_seals_the_verdicts_of_the_reference(
    world,  # noqa: F811  (the imported fixture)
):
    """`run --log-remote`: its workers share the git-ref log, the seal is a ref, the verdicts are the reference's."""
    bare = world["tmp"] / "pool.git"
    git("init", "-q", "--bare", str(bare))
    git("remote", "add", "pool", str(bare), cwd=world["repo"])
    pol_path, _ = write_policy(world, workers=2)
    r = subprocess.run(
        [
            sys.executable,
            POOL,
            "run",
            "--plan",
            str(world["plan_path"]),
            "--tasks",
            str(world["tasks_path"]),
            "--policy",
            str(pol_path),
            "--log",
            str(world["repo"]),
            "--log-remote",
            "pool",
            "--log-namespace",
            "pool/run6",
            "--repo",
            str(world["repo"]),
            "--state",
            str(world["tmp"] / "state"),
            "--baseline",
            str(world["baseline"]),
        ],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    log = pg.GitRefLog(world["repo"], "pool", "pool/run6")
    log.refresh()
    seal = log.sealed()
    assert seal is not None and seal["verdict"]["pass"]
    assert {c["worker"] for c in log.snapshot.values() if c.get("kind") == "claim"} <= {
        "w0",
        "w1",
    }
    assert "refs/pool/run6/seal.json" in git("ls-remote", "pool", cwd=world["repo"])
    # the evidence files of the seal are written next to the log (the clone); the seal itself is a ref
    assert mp.verdict_map(world["plan"], str(world["repo"] / "evidence")) == reference(
        world
    )


def test_save_and_delete_keeps_every_record_then_removes_the_run(remote, tmp_path):
    log = pg.GitRefLog(remote, "origin", "pool/run7")
    log.write_once("claims/t/000001.json", {"kind": "claim", "worker": "a"})
    log.write_once("seal.json", {"kind": "seal"})
    out = tmp_path / "log.json"
    assert (
        pg.main(
            [
                "save-and-delete",
                "--repo",
                str(remote),
                "--remote",
                "origin",
                "--namespace",
                "pool/run7",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    doc = json.loads(out.read_text())
    assert doc["schema"] == "pool-gitref-log/1"
    assert sorted(doc["records"]) == ["claims/t/000001.json", "seal.json"]
    assert doc["records"]["claims/t/000001.json"]["worker"] == "a"
    assert "run7" not in git("ls-remote", "origin", cwd=remote)


def test_a_write_whose_answer_was_lost_is_ours_on_the_retry(remote):
    """The ref already names this very blob (an earlier attempt reached the server): the write succeeded."""
    a = pg.GitRefLog(remote, "origin", "pool/run8", clock=lambda: 5.0)
    assert a.write_once("beats/t/000001/000001.json", {"kind": "beat"})
    again = pg.GitRefLog(remote, "origin", "pool/run8", clock=lambda: 5.0)
    assert again.write_once(
        "beats/t/000001/000001.json", {"kind": "beat"}
    )  # "=", same bytes
    other = pg.GitRefLog(remote, "origin", "pool/run8", clock=lambda: 6.0)
    assert not other.write_once(
        "beats/t/000001/000001.json", {"kind": "beat"}
    )  # another record: refused


def test_a_heartbeat_survives_a_beat_that_could_not_be_written():
    """A lost beat costs at most the lease; the thread keeps beating."""

    class Flaky:
        def __init__(self):
            self.calls = 0

        def write_once(self, rel, body):
            self.calls += 1
            if self.calls == 1:
                raise mp.PoolError("LOG_IO", "push failed")
            return True

    log = Flaky()
    hb = mp.Heartbeat(log, "sha256:t", 1, "w", 0.01)
    hb.start()
    deadline = time.monotonic() + 5
    while log.calls < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    hb.stop()
    assert log.calls >= 3 and not hb.is_alive()


def test_a_task_cannot_reach_the_measured_repository_through_git(tmp_path):
    """git-ceiling-at-the-worktree: git run in a package directory of the worktree finds no repository."""
    ws = {"wt": tmp_path / "wt", "home": tmp_path / "h", "tmp": tmp_path / "t"}
    env = mp.task_env(policy(), ws, tmp_path / "gc", str(tmp_path / "mc"))
    assert env["GIT_CEILING_DIRECTORIES"] == str(ws["wt"])
    assert "git-ceiling-at-the-worktree" in mp.RULES  # part of the input hash
    git("init", "-q", str(ws["wt"]))
    pkg = ws["wt"] / "core" / "p"
    pkg.mkdir(parents=True)
    r = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=pkg,
        env={**env, "PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
    )
    assert r.returncode != 0 and "not a git repository" in r.stderr


def test_the_measurement_workflow_fails_a_step_whose_piped_command_fails():
    """A sealed pass=False once turned green through `| tee`: every step must run with pipefail."""
    import yaml

    wf = (
        Path(__file__).resolve().parents[2]
        / ".github/workflows/mutation-pool-measure.yml"
    )
    doc = yaml.safe_load(wf.read_text())
    assert doc["defaults"]["run"]["shell"] == "bash"  # GitHub's bash: -eo pipefail
    for job in doc["jobs"].values():
        for step in job["steps"]:
            assert "shell" not in step or step["shell"] == "bash"
