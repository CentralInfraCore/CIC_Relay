"""CIR-01 P1A worker pool (scripts/mutation_pool.py): the positive and negative controls of P0 section 7.1.

A stand-in `gremlins` and `go` (scripts on PATH) serve a fixed inventory the way test_go_shards.py does, and inject
the faults a control needs: a file left in the worktree, a daemon that outlives its task, a slow unit, a wrong tool
version, a verdict that only one path gives. The pool itself runs for real: worker processes, the write-once log,
disposable git worktrees, the unchanged go_shards.verify and judge. Races are run with real concurrent processes;
the lease transitions are also run against an injected clock, so their order is exact rather than lucky.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import go_shards as g  # noqa: E402
import mutation_pool as mp  # noqa: E402

POOL = str(SCRIPTS / "mutation_pool.py")

FAKE_GREMLINS = r"""#!/usr/bin/env python3
import json, os, re, sys, time
a = sys.argv[2:]
dry = "-d" in a
out = a[a.index("-o") + 1]
ex = [a[i + 1] for i, x in enumerate(a) if x == "-E"]
pkg = a[-1]
mode = os.environ.get("FAKE_MODE", "")

def once(tag):
    mark = os.environ.get("FAKE_MARK")
    if not mark:
        return True
    try:
        os.close(os.open(os.path.join(mark, tag), os.O_CREAT | os.O_EXCL))
        return True
    except FileExistsError:
        return False

if not dry:
    if os.environ.get("FAKE_CRASH"):
        sys.exit(3)
    if os.environ.get("FAKE_ENVLOG"):
        with open(os.environ["FAKE_ENVLOG"], "a") as fh:
            fh.write(json.dumps(sorted(os.environ)) + "\n")
    time.sleep(float(os.environ.get("FAKE_SLEEP", "0")))
    if "stray" in mode and once("stray"):
        open("stray.txt", "w").write("x")
    if "ignored" in mode and once("ignored"):
        os.makedirs("output", exist_ok=True)
        open("output/left.txt", "w").write("x")
    if "modify" in mode and once("modify"):
        open("go.mod", "a").write("// changed\n")
    if "daemon" in mode and once("daemon"):
        if os.fork() == 0:
            os.setsid()
            if os.fork() == 0:
                for fd in (0, 1, 2):
                    os.close(fd)
                time.sleep(60)
                os._exit(0)
            os._exit(0)
        os.wait()
inv = json.load(open(os.environ["FAKE_INV"]))
files = []
for name, muts in sorted(inv.get(pkg, {}).items()):
    if any(re.search(p, name) for p in ex):
        continue
    ms = []
    for t, line, col, status in muts:
        st = ("NOT COVERED" if status == "NOT COVERED" else "RUNNABLE") if dry else status
        if not dry and st == "KILLED" and os.environ.get("FAKE_TIMEOUT_ALL"):
            st = "TIMED OUT"
        ms.append({"type": t, "status": st, "line": line, "column": col})
    files.append({"file_name": name, "mutations": ms})
if not files:
    print("No results to report.")
    sys.exit(0)
json.dump({"go_module": "m", "files": files}, open(out, "w"))
"""

FAKE_GO = r"""#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
if a == ["version"]:
    print("go version " + os.environ.get("FAKE_GO_VERSION", "go1.26.12") + " linux/amd64")
elif a[:2] == ["version", "-m"]:
    print(a[2] + ": go1.26.12")
    print("\tpath\tgithub.com/go-gremlins/gremlins/cmd/gremlins")
    print("\tmod\tgithub.com/go-gremlins/gremlins\tv0.6.0\th1:3G2ROO0I3q4bb5bxElQIUITTuEbl1iOfVYFqunGwrJI=")
elif a[:1] in (["mod"], ["list"]):
    pass
elif a[:2] == ["clean", "-cache"]:
    import shutil
    shutil.rmtree(os.environ["GOCACHE"])
    os.makedirs(os.environ["GOCACHE"])
else:
    sys.exit(1)
"""


def k(n):
    """n KILLED mutants on consecutive lines."""
    return [["ARITHMETIC_BASE", i + 1, 2, "KILLED"] for i in range(n)]


INV = {
    "./a": {"a.go": k(10)},
    "./big": {"x.go": k(4), "y.go": k(4), "z.go": k(4)},
    "./c": {"c.go": k(3)},
}
BUDGET = {
    "schema": "shard-budget/1",
    "target_seconds": 10,
    "max_shards": 4,
    "default_seconds_per_mutant": 1,
    "default_setup_seconds": 1,
}
COSTS = {"schema": "mutation-costs/1", "packages": {}}
ENV_PASS = ["PATH", "FAKE_INV", "FAKE_MODE", "FAKE_MARK", "FAKE_ENVLOG", "FAKE_SLEEP"]


def policy(**over):
    """A fast test policy."""
    p = {
        "schema": "pool-policy/1",
        "workers": 2,
        "gremlins_workers": 1,
        "lease_seconds": 3,
        "heartbeat_seconds": 0.5,
        "task_timeout_seconds": 60,
        "max_attempts": 3,
        "priority": "longest-first",
        "affinity": True,
        "env_pass": ENV_PASS,
        "env_set": {"GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local"},
    }
    p.update(over)
    return p


class Clock:
    """An injected monotonic clock."""

    def __init__(self, t=1000.0):
        """Start at t."""
        self.t = t

    def __call__(self):
        """The current time."""
        return self.t


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A committed repo, the stand-in tools on PATH, a sealed plan and its task set."""
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name, body in (("gremlins", FAKE_GREMLINS), ("go", FAKE_GO)):
        (bin_ / name).write_text(body)
        (bin_ / name).chmod(0o755)
    inv_file = tmp_path / "inv.json"
    inv_file.write_text(json.dumps(INV))
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_INV", str(inv_file))
    for v in (
        "FAKE_MODE",
        "FAKE_MARK",
        "FAKE_ENVLOG",
        "FAKE_SLEEP",
        "FAKE_TIMEOUT_ALL",
        "FAKE_GO_VERSION",
    ):
        monkeypatch.delenv(v, raising=False)
    repo = tmp_path / "repo"
    for rel, text in {
        "go.mod": "module m\n",
        "go.sum": "",
        ".gremlins.yaml": "unleash: {}\n",
        ".gitignore": "output/\n",
        "a/a.go": "package a\n",
        "big/x.go": "package big\n",
        "big/y.go": "package big\n",
        "big/z.go": "package big\n",
        "c/c.go": "package c\n",
    }.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    shutil.copy(
        SCRIPTS.parent / ".measurement-tools.json", repo / ".measurement-tools.json"
    )
    gitc = [
        "git",
        "-C",
        str(repo),
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "-c",
        "commit.gpgsign=false",
    ]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(gitc + ["add", "-A"], check=True)
    subprocess.run(gitc + ["commit", "-qm", "init", "--no-verify"], check=True)
    commit = mp.git(repo, "rev-parse", "HEAD").strip()
    plan = g.build_plan(g.inventory(list(INV)), COSTS, BUDGET, {"planner": "test"})
    plan_path = tmp_path / "plan.json"
    g.write_json(str(plan_path), plan)
    pol = policy()
    ts = mp.task_view(
        plan,
        COSTS,
        BUDGET,
        commit,
        mp.tree_blobs(repo, commit),
        lambda p: [],
        pol["env_set"],
    )
    tasks_path = tmp_path / "tasks.json"
    g.write_json(str(tasks_path), ts)
    baseline = tmp_path / "baseline.json"
    baseline.write_text('{"packages": {}}')
    return {
        "tmp": tmp_path,
        "repo": repo,
        "commit": commit,
        "plan": plan,
        "plan_path": plan_path,
        "ts": ts,
        "tasks_path": tasks_path,
        "baseline": baseline,
        "inv": inv_file,
    }


def write_policy(w, **over):
    """A policy file in the world."""
    p = policy(**over)
    path = w["tmp"] / f"policy-{len(list(w['tmp'].glob('policy-*')))}.json"
    path.write_text(json.dumps(p))
    return path, p


def run_pool(w, log, pol_path, env=None, prefix="w", wait=True):
    """`mutation_pool.py run` as its own process (its workers are its children)."""
    cmd = [
        sys.executable,
        POOL,
        "run",
        "--plan",
        str(w["plan_path"]),
        "--tasks",
        str(w["tasks_path"]),
        "--policy",
        str(pol_path),
        "--log",
        str(log),
        "--repo",
        str(w["repo"]),
        "--state",
        str(w["tmp"] / "state"),
        "--baseline",
        str(w["baseline"]),
        "--prefix",
        prefix,
    ]
    e = {**os.environ, **(env or {})}
    if not wait:
        return subprocess.Popen(
            cmd,
            env=e,
            start_new_session=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    return subprocess.run(cmd, env=e, capture_output=True, text=True, timeout=180)


def reference(w):
    """The B path: go_shards.run_shard for every shard, the verdicts the pool has to reproduce."""
    out = {}
    for sh in w["plan"]["shards"]:
        rep = g.run_shard(w["plan"], sh["index"], 1)
        assert rep["error"] is None
        out.update({m["id"]: m["status"] for m in rep["mutants"]})
    return out


def sealed(log):
    """The seal of a log directory."""
    return mp.Log(log).sealed()


def results_of(log, ts, task):
    """{epoch: record} of the results of a task."""
    return mp.Log(log).records(f"results/{mp.plain(task['task_id'])}")


# --------------------------------------------------------------------------- the task view (I1, 6.1)


def test_task_view_partitions_the_plan_and_binds_identities(world):
    """I1: one task per unit, the planned mutants exactly once; task_id from the plan, the input hash from the code."""
    ts, plan = world["ts"], world["plan"]
    assert len(ts["tasks"]) == sum(len(s["units"]) for s in plan["shards"]) == 5
    assert sorted(m for t in ts["tasks"] for m in t["expected"]) == plan["ids"]
    again = mp.task_view(
        plan,
        COSTS,
        BUDGET,
        world["commit"],
        mp.tree_blobs(world["repo"], world["commit"]),
        lambda p: [],
        {"GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local"},
    )
    assert again == ts  # derived, deterministic


def test_input_hash_ignores_scheduling_but_not_what_is_measured(world):
    """6.1: workers, policy and order do not enter the input hash; a source blob, the pins and GOFLAGS do."""
    t = world["ts"]["tasks"][0]
    blobs = mp.tree_blobs(world["repo"], world["commit"])
    env = {"GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local"}
    base = mp.input_hash(t["unit"], t["expected"], blobs, [], env)
    assert base == t["input_merkle_hash"]
    assert (
        mp.input_hash(t["unit"], t["expected"], blobs, [], {**env, "FAKE_MODE": "x"})
        == base
    )
    pkg_dir = t["unit"]["pkg"][2:]
    own = next(p for p in blobs if p.startswith(pkg_dir + "/"))
    assert (
        mp.input_hash(t["unit"], t["expected"], {**blobs, own: "0" * 40}, [], env)
        != base
    )
    assert (
        mp.input_hash(t["unit"], t["expected"], {**blobs, "go.sum": "1" * 40}, [], env)
        != base
    )
    assert (
        mp.input_hash(t["unit"], t["expected"], blobs, [], {**env, "GOFLAGS": "-race"})
        != base
    )
    with pytest.raises(mp.PoolError, match="INPUT_UNTRACKED"):
        mp.input_hash(t["unit"], t["expected"], blobs, ["gen/generated.go"], env)


def test_task_view_refuses_a_cost_table_the_plan_was_not_cut_with(world):
    """Invariant 6 (approval): the cost table may cut a plan, but a fixed plan is bound to the table it was cut with."""
    with pytest.raises(mp.PoolError, match="COSTS_STALE"):
        mp.task_view(
            world["plan"],
            {
                "schema": "mutation-costs/1",
                "packages": {"./a": {"seconds_per_mutant": 2}},
            },
            BUDGET,
            world["commit"],
            {},
            lambda p: [],
            {},
        )


def test_a_different_cost_table_changes_the_cut_but_never_the_mutants(world):
    """Invariant 6: another cost table may change the units; the mandatory mutant set and the gate stay the same."""
    inv = g.inventory(list(INV))
    other = g.build_plan(
        inv,
        {
            "schema": "mutation-costs/1",
            "packages": {"./big": {"seconds_per_mutant": 0.1}},
        },
        BUDGET,
        {"planner": "test"},
    )
    assert other["ids"] == world["plan"]["ids"]
    assert [u for s in other["shards"] for u in s["units"]] != [
        u for s in world["plan"]["shards"] for u in s["units"]
    ]


# --------------------------------------------------------------------------- the log (K12)


def test_write_once_never_replaces_and_hides_a_torn_write(tmp_path):
    """K12: the second writer of a name loses; a temporary file is no record; a damaged record is ignored."""
    log = mp.Log(tmp_path)
    assert log.write_once("x/1.json", {"kind": "a"})
    assert not log.write_once("x/1.json", {"kind": "b"})
    assert log.one("x/1.json")["kind"] == "a"
    (tmp_path / "x" / ".tmp-1-torn").write_bytes(b'{"kind":')
    (tmp_path / "x" / "2.json").write_bytes(b'{"kind":"forged","digest":"sha256:00"}')
    assert list(log.records("x")) == ["1.json"]
    assert len(log.corrupt) == 1


# --------------------------------------------------------------------------- lease transitions (approval point 2)


def mk_log(tmp_path):
    """A log with an injected clock."""
    c = Clock()
    return mp.Log(tmp_path / "log", clock=c), c


def put_result(log, ts, task, epoch, statuses=None, ok=True, worker="w", over=None):
    """A result and its teardown record for (task, epoch)."""
    tid = mp.plain(task["task_id"])
    muts = [
        {"id": m, "status": (statuses or {}).get(m, "KILLED")} for m in task["expected"]
    ]
    body = {
        "kind": "result",
        "task_id": task["task_id"],
        "epoch": epoch,
        "worker": worker,
        "plan_digest": ts["plan_digest"],
        "input_merkle_hash": task["input_merkle_hash"],
        "mutants": muts,
        "error": None,
    }
    body.update(over or {})
    log.write_once(f"results/{tid}/{mp.epoch_name(epoch)}", body)
    log.write_once(
        f"cleanup/{tid}/{mp.epoch_name(epoch)}",
        {
            "kind": "cleanup",
            "task_id": task["task_id"],
            "epoch": epoch,
            "ok": ok,
            "problems": [] if ok else ["WORKSPACE_DIRTY: x"],
        },
    )


def state(log, ts, task, pol, now=None):
    """The folded state of one task."""
    return mp.task_state(
        log, task, ts["plan_digest"], pol, log.clock() if now is None else now
    )


def only(ts, pol, task):
    """A task set reduced to one task (so claim has no other choice)."""
    return {**ts, "tasks": [task]}


def test_claim_heartbeat_expiry_reclaim(world, tmp_path):
    """A claim lives while it beats; without a record for lease_seconds it expires and the next epoch is claimable."""
    log, clock = mk_log(tmp_path)
    pol = policy(lease_seconds=10)
    t = world["ts"]["tasks"][0]
    one = only(world["ts"], pol, t)
    assert mp.claim(log, one, pol, "A") == (t, 1)
    assert mp.claim(log, one, pol, "B") is None
    clock.t += 9.9
    log.write_once(
        f"beats/{mp.plain(t['task_id'])}/000001/000001.json", {"kind": "beat"}
    )
    clock.t += 9.9  # 19.8 after the claim, 9.9 after the beat: alive
    assert state(log, world["ts"], t, pol)["state"] == "RUNNING"
    assert mp.claim(log, one, pol, "B") is None
    clock.t += 0.2  # 10.1 after the last beat: expired
    assert state(log, world["ts"], t, pol)["state"] == "READY"
    assert mp.claim(log, one, pol, "B") == (t, 2)


def test_a_result_of_a_fenced_epoch_is_never_accepted(world, tmp_path):
    """Fencing: once epoch 2 is claimed, epoch 1 is dead whatever it writes later (result, teardown, heartbeat)."""
    log, clock = mk_log(tmp_path)
    pol = policy(lease_seconds=10)
    t = world["ts"]["tasks"][0]
    one = only(world["ts"], pol, t)
    mp.claim(log, one, pol, "A")
    clock.t += 11
    assert mp.claim(log, one, pol, "B") == (t, 2)
    clock.t += 1
    log.write_once(
        f"beats/{mp.plain(t['task_id'])}/000001/000009.json", {"kind": "beat"}
    )
    put_result(
        log, world["ts"], t, 1, worker="A"
    )  # A was only slow: valid content, clean teardown
    st = state(log, world["ts"], t, pol)
    assert (st["state"], st["epoch"]) == ("RUNNING", 2)
    put_result(log, world["ts"], t, 2, worker="B")
    st = state(log, world["ts"], t, pol)
    assert (st["state"], st["epoch"], st["result"]["worker"]) == ("DONE", 2, "B")


def test_a_result_is_accepted_only_after_a_clean_teardown(world, tmp_path):
    """Approval point 4: a result without a teardown record is not accepted; a failed teardown makes it dead."""
    log, clock = mk_log(tmp_path)
    pol = policy(lease_seconds=10)
    t = world["ts"]["tasks"][0]
    one = only(world["ts"], pol, t)
    mp.claim(log, one, pol, "A")
    tid = mp.plain(t["task_id"])
    body = {
        "kind": "result",
        "task_id": t["task_id"],
        "epoch": 1,
        "plan_digest": world["ts"]["plan_digest"],
        "input_merkle_hash": t["input_merkle_hash"],
        "error": None,
        "mutants": [{"id": m, "status": "KILLED"} for m in t["expected"]],
    }
    log.write_once(f"results/{tid}/000001.json", body)
    assert (
        state(log, world["ts"], t, pol)["state"] == "RUNNING"
    )  # the worker still has to prove the teardown
    clock.t += 11  # it died before the teardown: the lease runs out, the result stays unaccepted
    assert state(log, world["ts"], t, pol)["state"] == "READY"
    assert mp.claim(log, one, pol, "B") == (t, 2)
    put_result(log, world["ts"], t, 2, ok=False)
    st = state(log, world["ts"], t, pol)
    assert st["state"] == "READY" and st["reason"].startswith("ISOLATION")


def test_a_sandboxed_result_needs_a_proven_sandbox(world, tmp_path):
    """Policy isolation = sandbox: a clean teardown without a proven sandbox is not enough; with one it is."""
    log, clock = mk_log(tmp_path)
    pol = policy(lease_seconds=10, isolation="sandbox")
    t = world["ts"]["tasks"][0]
    one = only(world["ts"], pol, t)
    mp.claim(log, one, pol, "A")
    put_result(log, world["ts"], t, 1)  # a clean teardown, but no sandbox attestation
    st = state(log, world["ts"], t, pol)
    assert st["state"] == "READY" and "sandbox" in st["reason"]
    assert mp.claim(log, one, pol, "B") == (t, 2)
    tid = mp.plain(t["task_id"])
    log.write_once(
        f"results/{tid}/{mp.epoch_name(2)}",
        {
            "kind": "result",
            "task_id": t["task_id"],
            "epoch": 2,
            "plan_digest": world["ts"]["plan_digest"],
            "input_merkle_hash": t["input_merkle_hash"],
            "error": None,
            "mutants": [{"id": m, "status": "KILLED"} for m in t["expected"]],
        },
    )
    log.write_once(
        f"cleanup/{tid}/{mp.epoch_name(2)}",
        {
            "kind": "cleanup",
            "task_id": t["task_id"],
            "epoch": 2,
            "ok": True,
            "problems": [],
            "sandbox": {"proven": True},
        },
    )
    assert state(log, world["ts"], t, pol)["state"] == "DONE"


def test_the_isolation_enters_the_input_hash_and_the_policy_shape(world, tmp_path):
    u = world["ts"]["tasks"][0]["unit"]
    args = (u, ["m"], {"go.mod": "x"}, [], {"GOFLAGS": "-mod=readonly"})
    assert mp.input_hash(*args) == mp.input_hash(*args, "process")
    assert mp.input_hash(*args) != mp.input_hash(*args, "sandbox")
    path, _ = write_policy(world, isolation="container")
    with pytest.raises(mp.PoolError, match="isolation"):
        mp.load_policy(path)


def test_attempts_are_bounded(world, tmp_path):
    """After max_attempts dead epochs the task is FAILED for good, and nothing claims it again."""
    log, clock = mk_log(tmp_path)
    pol = policy(lease_seconds=1, max_attempts=2)
    t = world["ts"]["tasks"][0]
    one = only(world["ts"], pol, t)
    for _ in range(2):
        mp.claim(log, one, pol, "A")
        clock.t += 2
    assert state(log, world["ts"], t, pol)["state"] == "FAILED"
    assert mp.claim(log, one, pol, "A") is None


@pytest.mark.parametrize(
    "over, why",
    [
        ({"plan_digest": "sha256:" + "0" * 64}, "another plan"),
        ({"input_merkle_hash": "sha256:" + "0" * 64}, "another input"),
        ({"epoch": 7}, "another task or epoch"),
        ({"error": "TOOL_FAILED: x"}, "TOOL_FAILED"),
    ],
)
def test_k6_a_result_bound_to_something_else_is_refused(world, tmp_path, over, why):
    """K6: another plan, another input hash, another epoch, or a reported error: never accepted."""
    log, _ = mk_log(tmp_path)
    pol = policy()
    t = world["ts"]["tasks"][0]
    mp.claim(log, only(world["ts"], pol, t), pol, "A")
    put_result(log, world["ts"], t, 1, over=over)
    st = state(log, world["ts"], t, pol)
    assert st["state"] == "READY" and why in st["reason"]


def test_k5_k11_a_foreign_missing_or_partial_mutant_list_is_refused(world, tmp_path):
    """K5, K11: exactly the planned mutants of the task, nothing more, nothing less, no unknown status."""
    pol = policy()
    t = world["ts"]["tasks"][0]
    other = world["ts"]["tasks"][1]
    cases = [
        [{"id": m, "status": "KILLED"} for m in t["expected"][:-1]],
        [{"id": m, "status": "KILLED"} for m in t["expected"] + other["expected"][:1]],
        [{"id": m, "status": "KILLED"} for m in t["expected"]]
        + [{"id": t["expected"][0], "status": "KILLED"}],
        [{"id": m, "status": "MAYBE"} for m in t["expected"]],
    ]
    for i, muts in enumerate(cases):
        log = mp.Log(tmp_path / f"l{i}", clock=Clock())
        mp.claim(log, only(world["ts"], pol, t), pol, "A")
        put_result(log, world["ts"], t, 1, over={"mutants": muts})
        assert state(log, world["ts"], t, pol)["reason"].startswith("RESULT_INVALID")


CLAIMER = textwrap.dedent("""
    import json, os, sys, time
    sys.path.insert(0, sys.argv[1])
    import mutation_pool as mp
    ts = json.load(open(sys.argv[3])); pol = json.load(open(sys.argv[4]))
    while not os.path.exists(sys.argv[5]):
        time.sleep(0.001)
    got = mp.claim(mp.Log(sys.argv[2]), ts, pol, sys.argv[6])
    print(json.dumps(None if got is None else got[1]))
    """)


def race_claims(tmp_path, ts, pol, n, tag):
    """n processes claim at the same instant; the epochs they won."""
    script = tmp_path / "claimer.py"
    script.write_text(CLAIMER)
    tsf, pf, go = (
        tmp_path / f"ts-{tag}.json",
        tmp_path / f"p-{tag}.json",
        tmp_path / f"go-{tag}",
    )
    tsf.write_text(json.dumps(ts))
    pf.write_text(json.dumps(pol))
    procs = [
        subprocess.Popen(
            [
                sys.executable,
                str(script),
                str(SCRIPTS),
                str(tmp_path / "log"),
                str(tsf),
                str(pf),
                str(go),
                f"w{i}",
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        for i in range(n)
    ]
    time.sleep(0.5)
    go.write_text("")
    return [json.loads(p.communicate(timeout=60)[0]) for p in procs]


def test_k1_concurrent_claims_have_exactly_one_winner(world, tmp_path):
    """K1: 16 processes claim the one READY task at once; exactly one wins (I2)."""
    pol = policy()
    one = only(world["ts"], pol, world["ts"]["tasks"][0])
    won = race_claims(tmp_path, one, pol, 16, "a")
    assert sorted(x for x in won if x is not None) == [1]


def test_concurrent_reclaims_of_an_expired_lease_have_exactly_one_winner(
    world, tmp_path
):
    """Reclaim race: when epoch 1 has expired, 16 processes compete for epoch 2; one wins, none makes epoch 3."""
    pol = policy(lease_seconds=0.2, heartbeat_seconds=0.1)
    one = only(world["ts"], pol, world["ts"]["tasks"][0])
    mp.claim(mp.Log(tmp_path / "log"), one, pol, "first")
    time.sleep(0.4)
    won = race_claims(tmp_path, one, pol, 16, "b")
    assert sorted(x for x in won if x is not None) == [2]


STRESS = textwrap.dedent("""
    import json, os, random, sys, time
    sys.path.insert(0, sys.argv[1])
    import mutation_pool as mp
    log = mp.Log(sys.argv[2]); ts = json.load(open(sys.argv[3])); pol = json.load(open(sys.argv[4]))
    rnd = random.Random(int(sys.argv[5]))
    while True:
        got = mp.claim(log, ts, pol, sys.argv[5])
        if got is None:
            if mp.all_final(mp.fold(log, ts, pol, log.clock())):
                break
            time.sleep(0.01)
            continue
        t, e = got
        tid = mp.plain(t["task_id"])
        time.sleep(rnd.random() * 0.05)
        r = rnd.random()
        if r < 0.25:
            continue  # the worker dies holding the lease
        body = {"kind": "result", "task_id": t["task_id"], "epoch": e, "worker": sys.argv[5],
                "plan_digest": ts["plan_digest"], "input_merkle_hash": t["input_merkle_hash"], "error": None,
                "mutants": [{"id": m, "status": "KILLED"} for m in t["expected"]]}
        log.write_once(f"results/{tid}/{e:06d}.json", body)
        if r < 0.35:
            continue  # it dies after the result, before the teardown
        time.sleep(rnd.random() * 0.05)
        log.write_once(f"cleanup/{tid}/{e:06d}.json",
                       {"kind": "cleanup", "task_id": t["task_id"], "epoch": e, "ok": r > 0.45, "problems": []})
    """)


def test_stress_crashing_workers_leave_exactly_one_accepted_result_per_task(
    world, tmp_path
):
    """8 processes, random deaths before the result, before the teardown, failed teardowns; leases expire and are
    reclaimed. At the end every task is DONE in its highest epoch, and the rebuilt reports pass the unchanged verify.
    """
    pol = policy(lease_seconds=0.3, heartbeat_seconds=0.1, max_attempts=50)
    script = tmp_path / "stress.py"
    script.write_text(STRESS)
    tsf, pf = tmp_path / "ts.json", tmp_path / "p.json"
    tsf.write_text(json.dumps(world["ts"]))
    pf.write_text(json.dumps(pol))
    procs = [
        subprocess.Popen(
            [
                sys.executable,
                str(script),
                str(SCRIPTS),
                str(tmp_path / "log"),
                str(tsf),
                str(pf),
                str(i),
            ]
        )
        for i in range(8)
    ]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    log = mp.Log(tmp_path / "log")
    states = mp.fold(log, world["ts"], pol, log.clock())
    for t in world["ts"]["tasks"]:
        st = states[t["task_id"]]
        claims = log.records(f"claims/{mp.plain(t['task_id'])}")
        assert st["state"] == "DONE" and st["epoch"] == len(
            claims
        )  # epochs 1..n, the highest decides
    counts = g.verify(
        world["plan"], mp.adapter_reports(world["plan"], world["ts"], states)
    )
    assert sum(sum(r) for r in counts.values()) == world["plan"]["count"]


# --------------------------------------------------------------------------- the adapter (N5) and the seal


def finished_log(world, tmp_path, statuses=None):
    """A log in which every task has one accepted result (epoch 1)."""
    log, clock = mk_log(tmp_path)
    pol = policy()
    for t in world["ts"]["tasks"]:
        tid = mp.plain(t["task_id"])
        log.write_once(
            f"claims/{tid}/000001.json",
            {"kind": "claim", "task_id": t["task_id"], "epoch": 1},
        )
        put_result(log, world["ts"], t, 1, statuses)
    return log, clock, pol


def do_seal(world, log, pol):
    """Seal with the world's plan and baseline."""
    return mp.seal(
        log, world["plan"], world["plan_path"], world["ts"], pol, str(world["baseline"])
    )


def test_seal_passes_the_unchanged_verify_and_judge(world, tmp_path):
    """Positive control: the rebuilt shard reports are exactly the planned set; verify and judge pass."""
    log, _, pol = finished_log(world, tmp_path)
    s = do_seal(world, log, pol)
    assert s["verdict"]["pass"] and s["verdict"]["verify_error"] is None
    assert len(s["evidence_files"]) == len(world["plan"]["shards"])
    assert mp.check_seal(log, world["plan"])["digest"] == s["digest"]


def test_k5b_an_adapter_that_misgroups_is_caught_by_the_unchanged_verify(
    world, tmp_path
):
    """K5b: a mutant moved into another shard's report -> MUTANT_FOREIGN from go_shards.verify itself."""
    log, _, pol = finished_log(world, tmp_path)
    states = mp.fold(log, world["ts"], pol, log.clock())
    reports = mp.adapter_reports(world["plan"], world["ts"], states)
    assert len(reports) >= 2
    reports[1][1]["mutants"].append(reports[0][1]["mutants"].pop())
    with pytest.raises(g.ShardError, match="MUTANT_FOREIGN"):
        g.verify(world["plan"], reports)


def test_k7_a_task_that_failed_for_good_fails_the_verdict(world, tmp_path):
    """K7: a task without an accepted result makes its shard report carry the error: SHARD_FAILED, no pass."""
    log, clock = mk_log(tmp_path)
    pol = policy(max_attempts=1, lease_seconds=1)
    for i, t in enumerate(world["ts"]["tasks"]):
        tid = mp.plain(t["task_id"])
        log.write_once(
            f"claims/{tid}/000001.json",
            {"kind": "claim", "task_id": t["task_id"], "epoch": 1},
        )
        if i:
            put_result(log, world["ts"], t, 1)
    clock.t += 5
    s = do_seal(world, log, pol)
    assert not s["verdict"]["pass"] and s["verdict"]["verify_error"] == "SHARD_FAILED"


def test_the_seal_refuses_an_unfinished_log(world, tmp_path):
    """No seal while a task is open."""
    log, _ = mk_log(tmp_path)
    with pytest.raises(mp.PoolError, match="NOT_FINAL"):
        do_seal(world, log, policy())


def stale_then_accepted(world, tmp_path, stale_statuses):
    """Task 0: epoch 1 is fenced by epoch 2, but epoch 1 still hands in a clean result with stale_statuses."""
    log, clock, pol = finished_log(world, tmp_path)
    t = world["ts"]["tasks"][0]
    tid = mp.plain(t["task_id"])
    shutil.rmtree(log.root / "results" / tid)
    shutil.rmtree(log.root / "cleanup" / tid)
    put_result(log, world["ts"], t, 1, stale_statuses)
    log.write_once(
        f"claims/{tid}/000002.json",
        {"kind": "claim", "task_id": t["task_id"], "epoch": 2},
    )
    put_result(log, world["ts"], t, 2)
    return log, pol, t


def test_k3_a_stale_result_is_kept_compared_and_never_accepted(world, tmp_path):
    """K3: the fenced epoch's identical result is listed as stale; the accepted one is the highest epoch."""
    log, pol, t = stale_then_accepted(world, tmp_path, None)
    s = do_seal(world, log, pol)
    assert s["verdict"]["pass"] and s["tasks"][t["task_id"]]["epoch"] == 2
    assert s["stale"] == [
        {
            "task_id": t["task_id"],
            "epoch": 1,
            "accepted_epoch": 2,
            "detected_split": 0,
            "conflict": 0,
        }
    ]


def test_k4_a_stale_result_with_another_verdict_is_a_measurement_conflict(
    world, tmp_path
):
    """K4: the two executions of one input disagree (LIVED vs KILLED): MEASUREMENT_CONFLICT, the verdict fails."""
    t0 = world["ts"]["tasks"][0]
    log, pol, t = stale_then_accepted(world, tmp_path, {t0["expected"][0]: "LIVED"})
    s = do_seal(world, log, pol)
    assert not s["verdict"]["pass"] and s["verdict"]["measurement_conflicts"] == 1


def test_a_killed_timed_out_split_is_load_not_a_conflict(world, tmp_path):
    """KILLED <-> TIMED OUT between two executions is recorded as a split, not a conflict (gremlins_gate's rule)."""
    t0 = world["ts"]["tasks"][0]
    log, pol, t = stale_then_accepted(world, tmp_path, {t0["expected"][0]: "TIMED OUT"})
    s = do_seal(world, log, pol)
    assert s["verdict"]["pass"] and s["stale"][0]["detected_split"] == 1


def test_point3_the_seal_is_immutable_and_late_records_become_audit_events(
    world, tmp_path
):
    """Approval point 3: a second seal is refused; a changed evidence file is found; a late conflicting result is an
    audit event of its own kind, and the seal stays byte for byte what it was."""
    log, clock, pol = finished_log(world, tmp_path)
    s = do_seal(world, log, pol)
    seal_bytes = (log.root / "seal.json").read_bytes()
    with pytest.raises(mp.PoolError, match="SEALED"):
        do_seal(world, log, pol)
    t = world["ts"]["tasks"][0]
    clock.t += 1
    tid = mp.plain(t["task_id"])
    log.write_once(
        f"claims/{tid}/000002.json",
        {"kind": "claim", "task_id": t["task_id"], "epoch": 2},
    )
    put_result(log, world["ts"], t, 2, {t["expected"][0]: "LIVED"})
    events = mp.audit(log, world["ts"])
    assert sorted(e["event"] for e in events) == [
        "POST_SEAL_CLAIM",
        "POST_SEAL_CONFLICT",
    ]
    assert (log.root / "seal.json").read_bytes() == seal_bytes
    assert mp.check_seal(log, world["plan"])["digest"] == s["digest"]
    victim = sorted((log.root / "evidence").glob("go-shard-*.json"))[0]
    victim.chmod(0o644)
    victim.write_bytes(victim.read_bytes().replace(b"KILLED", b"LIVED", 1))
    with pytest.raises(mp.PoolError, match="SEAL_INVALID"):
        mp.check_seal(log, world["plan"])


def test_point9_the_execute_step_takes_the_plan_and_config_and_yields_the_evidence(
    world, tmp_path
):
    """Approval point 9: in the cidag binding, execute's inputs are the plan and the fixed configuration; the accepted
    evidence (the reports' digest) is its result. The independent Python cidag builds and verifies the bundle.
    """
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import cidag_independent as ci  # type: ignore[import-not-found]

    pol = policy()
    defs = {k: "sha256:" + "1" * 64 for k in mp.STEP_IDS}
    doc = mp.cidag_evidence(
        world["plan"],
        world["plan_path"],
        pol,
        world["ts"],
        "sha256:" + "2" * 64,
        "sha256:" + "3" * 64,
        True,
        defs,
    )
    ex = doc["evidence"]["execute"]
    assert set(ex["inputs"]) == {"plan", "policy", "plan_file"}
    assert "sha256:" + "2" * 64 not in ex["inputs"].values()
    assert ex["result"]["digest"] == "sha256:" + "2" * 64
    built = ci.build(doc["template"], doc["evidence"])
    bundle = {
        "template": doc["template"],
        **{k: built[k] for k in ("objects", "step_roots", "ci_root")},
    }
    assert ci.verify(bundle)["ci_root"] == built["ci_root"]
    assert built["objects"]["execute"]["dependencies"] == [built["step_roots"]["plan"]]


# --------------------------------------------------------------------------- CPU quota (approval point 5)


def test_point5_the_cpu_quota_is_the_cgroup_limit_and_overcommit_is_refused(tmp_path):
    """The quota is the tightest cpu.max on the cgroup path, floored; workers x gremlins workers above it is refused."""
    root = tmp_path / "cg"
    (root / "a" / "b").mkdir(parents=True)
    (root / "a" / "cpu.max").write_text("250000 100000\n")
    (root / "a" / "b" / "cpu.max").write_text("max 100000\n")
    pc = tmp_path / "cgroup"
    pc.write_text("0::/a/b\n")
    assert mp.cgroup_cpu_limit(str(pc), str(root)) == 2.5
    assert mp.cpu_quota(str(pc), str(root)) == min(2, len(os.sched_getaffinity(0)))
    mp.check_cpu(policy(workers=2, gremlins_workers=1), 2)
    with pytest.raises(mp.PoolError, match="CPU_OVERCOMMIT"):
        mp.check_cpu(policy(workers=2, gremlins_workers=2), 3)


def test_policy_shape_is_checked(tmp_path):
    """A policy outside its shape is refused; the worker's own paths cannot be overridden."""
    for over in (
        {"heartbeat_seconds": 2, "lease_seconds": 3},
        {"workers": 0},
        {"env_set": {"HOME": "/"}},
        {"priority": "random"},
    ):
        f = tmp_path / "p.json"
        f.write_text(json.dumps(policy(**over)))
        with pytest.raises(mp.PoolError, match="POLICY_INVALID"):
            mp.load_policy(f)


# --------------------------------------------------------------------------- comparison and the noise floor


def test_compare_classifies_and_a_conflict_is_never_excused():
    """KILLED <-> TIMED OUT is a split; anything else is a conflict; a different mutant set is refused."""
    a = {"m1": "KILLED", "m2": "KILLED", "m3": "LIVED", "m4": "NOT COVERED"}
    b = {"m1": "KILLED", "m2": "TIMED OUT", "m3": "KILLED", "m4": "NOT COVERED"}
    r = mp.compare_maps(a, b)
    assert r["same"] == 2 and [x["id"] for x in r["detected_split"]] == ["m2"]
    assert [x["id"] for x in r["conflict"]] == ["m3"]
    with pytest.raises(mp.PoolError, match="COMPARE_SCOPE"):
        mp.compare_maps(a, {"m1": "KILLED"})


# --------------------------------------------------------------------------- end to end, real worker processes


def test_e2e_the_pool_reproduces_the_static_shards_mutant_by_mutant(world):
    """Positive control (K14 shape): three workers, the seal passes, and every mutant has the verdict B gives it."""
    pol_path, _ = write_policy(world, workers=3)
    log = world["tmp"] / "log"
    r = run_pool(world, log, pol_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert mp.verdict_map(world["plan"], str(log)) == reference(world)
    s = sealed(log)
    assert all(v["attempts"] == 1 for v in s["tasks"].values())
    inits = [mp.Log(log).one(f"workers/w{i}/init.json") for i in range(3)]
    assert all(i and i["ok"] for i in inits)  # each worker initialised exactly once
    assert not list(
        (world["tmp"] / "state" / "ws").rglob("wt")
    )  # every worktree removed
    assert "wt" not in mp.git(world["repo"], "worktree", "list")


def test_k13_another_policy_gives_the_same_task_set_and_verdict(world):
    """K13: one worker, no affinity, another lease: the same task set, the same accepted verdicts."""
    p1, _ = write_policy(world, workers=3)
    p2, _ = write_policy(world, workers=1, affinity=False, lease_seconds=5)
    assert run_pool(world, world["tmp"] / "l1", p1).returncode == 0
    assert run_pool(world, world["tmp"] / "l2", p2).returncode == 0
    s1, s2 = sealed(world["tmp"] / "l1"), sealed(world["tmp"] / "l2")
    assert (
        s1["task_set_digest"] == s2["task_set_digest"]
        and s1["policy_digest"] != s2["policy_digest"]
    )
    assert s1["verdict"]["counts"] == s2["verdict"]["counts"]
    assert mp.verdict_map(world["plan"], str(world["tmp"] / "l1")) == mp.verdict_map(
        world["plan"], str(world["tmp"] / "l2")
    )


@pytest.mark.parametrize(
    "mode, problem",
    [
        ("stray", "WORKSPACE_DIRTY"),
        ("ignored", "WORKSPACE_DIRTY"),
        ("modify", "WORKSPACE_DIRTY"),
        ("daemon", "PROCESS_LEFTOVER"),
    ],
)
def test_k9_what_a_task_leaves_behind_is_found_and_its_result_is_not_accepted(
    world, mode, problem
):
    """K9 (untracked, ignored, changed file), K9b (a daemon in its own session): the teardown finds it, the result
    of that epoch is not accepted, the worker is quarantined, another worker measures the task again.
    """
    mark = world["tmp"] / "mark"
    mark.mkdir()
    pol_path, _ = write_policy(world, workers=2)
    log = world["tmp"] / "log"
    r = run_pool(world, log, pol_path, env={"FAKE_MODE": mode, "FAKE_MARK": str(mark)})
    assert r.returncode == 0, r.stdout + r.stderr
    L = mp.Log(log)
    bad = [
        c
        for t in world["ts"]["tasks"]
        for c in L.records(f"cleanup/{mp.plain(t['task_id'])}").values()
        if not c["ok"]
    ]
    assert len(bad) == 1 and bad[0]["problems"][0].startswith(problem)
    quarantined = [q for i in range(2) if (q := L.one(f"workers/w{i}/quarantine.json"))]
    assert len(quarantined) == 1
    s = sealed(log)
    assert s["verdict"]["pass"] and s["tasks"][bad[0]["task_id"]]["epoch"] == 2
    assert mp.verdict_map(world["plan"], str(log)) == reference(world)
    assert not mp.descendants(os.getpid())


def test_k9c_a_task_sees_only_its_allowlisted_environment(world):
    """K9c: the environment of a task is the allowlist, the policy's settings and the worker's paths; a secret of the
    worker's environment never reaches it, and nothing a task sets reaches the next one.
    """
    envlog = world["tmp"] / "env.log"
    pol_path, pol = write_policy(world, workers=2)
    r = run_pool(
        world,
        world["tmp"] / "log",
        pol_path,
        env={"FAKE_ENVLOG": str(envlog), "SECRET_TOKEN": "x"},
    )
    assert r.returncode == 0, r.stdout + r.stderr
    allowed = (
        set(ENV_PASS)
        | set(pol["env_set"])
        | {
            "HOME",
            "TMPDIR",
            "GOTMPDIR",
            "GOCACHE",
            "GOMODCACHE",
            "GIT_CEILING_DIRECTORIES",
        }
    )
    seen = [set(json.loads(line)) for line in envlog.read_text().splitlines()]
    assert len(seen) == len(world["ts"]["tasks"])
    for keys in seen:
        assert keys <= allowed | {"LC_CTYPE"}, keys - allowed
        assert "SECRET_TOKEN" not in keys


def test_k10_a_worker_with_a_wrong_tool_claims_nothing(world):
    """K10: the unchanged check-tools refuses go1.25.0; no worker claims a task, nothing is sealed."""
    pol_path, _ = write_policy(world, workers=2)
    log = world["tmp"] / "log"
    r = run_pool(world, log, pol_path, env={"FAKE_GO_VERSION": "go1.25.0"})
    assert r.returncode == 1
    L = mp.Log(log)
    assert not (log / "claims").exists() and L.sealed() is None
    assert all(not L.one(f"workers/w{i}/init.json")["ok"] for i in range(2))


def wait_for(pred, timeout=60):
    """Poll pred until it is true."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        v = pred()
        if v:
            return v
        time.sleep(0.05)
    raise AssertionError("timed out")


def test_k2_a_worker_killed_mid_task_loses_its_lease_and_the_task_is_redone(world):
    """K2: SIGKILL a worker while it measures; its lease expires, another worker redoes the task; same verdicts."""
    pol_path, _ = write_policy(world, workers=2, lease_seconds=2)
    log = world["tmp"] / "log"
    p = run_pool(world, log, pol_path, env={"FAKE_SLEEP": "1.5"}, wait=False)
    L = mp.Log(log)
    init = wait_for(lambda: L.one("workers/w0/init.json"))
    wait_for(
        lambda: any(
            c.get("worker") == "w0"
            for t in world["ts"]["tasks"]
            for c in L.records(f"claims/{mp.plain(t['task_id'])}").values()
        )
    )
    os.kill(init["pid"], signal.SIGKILL)
    out, _ = p.communicate(timeout=120)
    assert p.returncode == 0, out
    s = sealed(log)
    assert any(v["attempts"] >= 2 for v in s["tasks"].values())
    assert mp.verdict_map(world["plan"], str(log)) == reference(world)


def test_k8_the_coordinator_restarts_from_the_log(world):
    """K8: kill the coordinator and all its workers mid-run; a new run continues from the log alone; nothing is lost
    and nothing is counted twice."""
    pol_path, _ = write_policy(world, workers=2, lease_seconds=2)
    log = world["tmp"] / "log"
    p = run_pool(world, log, pol_path, env={"FAKE_SLEEP": "1"}, wait=False)
    L = mp.Log(log)
    wait_for(
        lambda: any(
            L.records(f"results/{mp.plain(t['task_id'])}") for t in world["ts"]["tasks"]
        )
    )
    os.killpg(p.pid, signal.SIGKILL)
    p.communicate()
    assert L.sealed() is None
    r = run_pool(world, log, pol_path, prefix="r")
    assert r.returncode == 0, r.stdout + r.stderr
    assert mp.verdict_map(world["plan"], str(log)) == reference(world)


def test_remeasure_finds_a_deterministic_difference_the_noise_floor_cannot_hide(world):
    """Approval point 5: a C path that turns every KILLED into TIMED OUT looks like load (a split), but measured
    serially on both paths it stays different: a deterministic difference, exit 1. Without the fault: exit 0.
    """
    tmp = world["tmp"]
    bdir = tmp / "b"
    bdir.mkdir()
    for sh in world["plan"]["shards"]:
        g.write_json(
            str(bdir / f"go-shard-{sh['index']}.json"),
            g.run_shard(world["plan"], sh["index"], 1),
        )
    for fault, want in ((True, 1), (False, 0)):
        env_set = {"GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local"}
        if fault:
            env_set["FAKE_TIMEOUT_ALL"] = "1"
        pol_path, _ = write_policy(world, env_set=env_set)
        log = tmp / f"log-{fault}"
        assert run_pool(world, log, pol_path).returncode in (0, 1)
        cmp_path = tmp / f"cmp-{fault}.json"
        rc = mp.main(
            [
                "compare",
                "--plan",
                str(world["plan_path"]),
                "--a",
                str(bdir),
                "--b",
                str(log),
                "--out",
                str(cmp_path),
            ]
        )
        assert rc == 0  # KILLED vs TIMED OUT is never a conflict on its own
        splits = len(json.loads(cmp_path.read_text())["detected_split"])
        assert (splits > 0) == fault
        rc = mp.main(
            [
                "remeasure",
                "--plan",
                str(world["plan_path"]),
                "--tasks",
                str(world["tasks_path"]),
                "--policy",
                str(pol_path),
                "--compare",
                str(cmp_path),
                "--repo",
                str(world["repo"]),
                "--state",
                str(tmp / "state"),
                "--out",
                str(tmp / f"re-{fault}.json"),
            ]
        )
        assert rc == want


def test_the_build_cache_is_kept_under_its_cap(world, tmp_path):
    """A worker's GOCACHE above gocache_max_mb is cleaned between tasks; under it, it is kept (D7)."""
    cache = tmp_path / "gocache"
    cache.mkdir()
    (cache / "blob").write_bytes(b"x" * (3 * 2**20))
    assert mp.trim_cache(cache, 10, "") == {"mb": 3.0, "trimmed": False}
    r = mp.trim_cache(cache, 1, "")
    assert r["trimmed"] and r["after_mb"] == 0.0 and cache.is_dir()


def test_k12_a_log_that_cannot_be_written_is_refused_not_torn(tmp_path):
    """K12: a persistent I/O error is retried, then refused (LOG_IO); no partial record is left behind."""
    log = mp.Log(tmp_path / "log")
    d = tmp_path / "log" / "x"
    d.mkdir(parents=True)
    d.chmod(0o500)
    try:
        with pytest.raises(mp.PoolError, match="LOG_IO"):
            log.write_once("x/1.json", {"kind": "a"})
    finally:
        d.chmod(0o700)
    assert list(d.iterdir()) == []


def test_only_differences_with_a_timeout_on_one_side_are_remeasured():
    """A split and a TIMED OUT <-> LIVED conflict go to the serial measurement; KILLED <-> LIVED stays a conflict."""
    cmp_ = {
        "detected_split": [{"id": "s", "a": "KILLED", "b": "TIMED OUT"}],
        "conflict": [
            {"id": "t", "a": "TIMED OUT", "b": "LIVED"},
            {"id": "k", "a": "KILLED", "b": "LIVED"},
        ],
    }
    assert mp.remeasure_set(cmp_) == {"s", "t"}


def test_remeasure_is_fail_closed_on_a_dead_path_and_resumable(world):
    """A path that dies twice leaves its unit unresolved: a difference, exit 1. A unit measured on both paths is
    kept, so a rerun after a crash does not measure it again."""
    tmp = world["tmp"]
    t = world["ts"]["tasks"][0]
    cmp_path = tmp / "cmp.json"
    cmp_path.write_text(
        json.dumps(
            {
                "detected_split": [
                    {"id": t["expected"][0], "a": "TIMED OUT", "b": "KILLED"}
                ],
                "conflict": [],
            }
        )
    )

    def args(pol, state, out):
        """The remeasure command line."""
        return [
            "remeasure",
            "--plan",
            str(world["plan_path"]),
            "--tasks",
            str(world["tasks_path"]),
            "--policy",
            str(pol),
            "--compare",
            str(cmp_path),
            "--repo",
            str(world["repo"]),
            "--state",
            str(state),
            "--out",
            str(out),
        ]

    crash, _ = write_policy(
        world, env_set={"GOFLAGS": "-mod=readonly", "FAKE_CRASH": "1"}
    )
    assert mp.main(args(crash, tmp / "s1", tmp / "r1.json")) == 1
    row = json.loads((tmp / "r1.json").read_text())["rows"][0]
    assert row["unresolved"] and row["deterministic"] and len(row["problems"]) == 2
    envlog = tmp / "env.log"
    os.environ["FAKE_ENVLOG"] = str(envlog)
    try:
        ok, _ = write_policy(world, env_pass=ENV_PASS)
        assert mp.main(args(ok, tmp / "s2", tmp / "r2.json")) == 0
        n = len(envlog.read_text().splitlines())
        assert mp.main(args(ok, tmp / "s2", tmp / "r3.json")) == 0
        assert len(envlog.read_text().splitlines()) == n  # nothing measured again
    finally:
        del os.environ["FAKE_ENVLOG"]


def test_the_task_sees_no_git_and_the_teardown_puts_it_back(world, tmp_path):
    """git-hidden-from-the-task: no .git in the worktree while the task runs; a clean teardown restores and removes."""
    ws = mp.make_workspace(world["repo"], world["commit"], tmp_path / "ws")
    assert not os.path.lexists(ws["wt"] / ".git")
    r = subprocess.run(
        ["git", "rev-parse", "--git-dir"],
        cwd=ws["wt"] / "a",
        env={**os.environ, "GIT_CEILING_DIRECTORIES": str(tmp_path)},
        capture_output=True,
        text=True,
    )
    assert r.returncode != 0  # the measured tree is no repository while the task runs
    assert mp.teardown(world["repo"], ws, world["commit"]) == []
    assert not ws["base"].exists()


def test_a_task_that_creates_git_in_its_worktree_is_caught(world, tmp_path):
    ws = mp.make_workspace(world["repo"], world["commit"], tmp_path / "ws")
    (ws["wt"] / ".git").mkdir()
    problems = mp.teardown(world["repo"], ws, world["commit"])
    assert "WORKSPACE_DIRTY: the task created .git" in problems


def test_a_leftover_process_is_named_in_the_record(world, tmp_path):
    ws = mp.make_workspace(world["repo"], world["commit"], tmp_path / "ws")
    mp.set_subreaper()
    p = subprocess.Popen(["sleep", "30"])
    problems = mp.teardown(world["repo"], ws, world["commit"])
    p.wait(timeout=10)
    assert any(
        x.startswith("PROCESS_LEFTOVER: 1 processes") and "sleep 30" in x
        for x in problems
    )


def test_every_phase_of_a_worker_is_timed_and_adds_up(world):
    """Instrumentation: each cleanup record carries the task's phases and wall stamps; each worker's summary carries
    its init, its phase totals and the cost of its log calls. The phases of a task fit within its claimed..done.
    """
    pol_path, _ = write_policy(world, workers=2)
    log = world["tmp"] / "log"
    r = run_pool(world, log, pol_path)
    assert r.returncode == 0, r.stdout + r.stderr
    L = mp.Log(log)
    cleanups = [
        rec
        for d in sorted((log / "cleanup").iterdir())
        for rec in L.records(f"cleanup/{d.name}").values()
    ]
    assert cleanups
    for c in cleanups:
        ph = c["phases"]
        for k in (
            "wait",
            "claim_calls",
            "workspace",
            "execute",
            "result_log",
            "heartbeat_stop",
            "teardown",
        ):
            assert isinstance(ph[k], float) and ph[k] >= 0, (k, ph)
        inside = sum(
            ph[k]
            for k in (
                "workspace",
                "execute",
                "result_log",
                "heartbeat_stop",
                "teardown",
            )
        )
        assert inside <= c["wall_stamps"]["done"] - c["wall_stamps"]["claimed"] + 0.05
    summaries = [L.one(f"workers/w{i}/summary.json") for i in range(2)]
    assert sum(s["tasks"] for s in summaries) == len(cleanups)
    for s in summaries:
        assert s["exit"] == 0 and s["init_seconds"] >= 0
        assert s["log_cost"]["write:claims"]["n"] >= 1 and "refresh" in s["log_cost"]
        assert s["wall_end"] >= s["wall_start"]
