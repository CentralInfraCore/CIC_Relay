"""scripts/cancel_siblings.py and .github/workflows/cancel-siblings.yml: which runs a failed gate may stop, and that
the stop gives no pull-request code a write token, turns nothing green and leaves the required check names alone.
"""

import json
import os
import subprocess
import sys

import pytest
import yaml

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import cancel_siblings as cs  # noqa: E402

WF = os.path.join(REPO, ".github", "workflows")
# The required checks of main (ruleset 26873807, required_status_checks); this change must not rename any of them.
REQUIRED = {
    "verify",
    "coverage",
    "python",
    "rust",
    "ffi",
    "manifest",
    "mutation-pr",
    "wp4-acceptance",
}


def run(id_, name="verify", status="in_progress", **over):
    """A workflow run as the API returns it, of pull request 7 from branch b of o/r at commit s."""
    r = {
        "id": id_,
        "name": name,
        "status": status,
        "conclusion": None,
        "event": "pull_request",
        "head_sha": "s",
        "head_branch": "b",
        "head_repository": {"full_name": "o/r"},
        "pull_requests": [{"number": 7}],
    }
    r.update(over)
    return r


FAILED = run(1, name="docgate", status="completed", conclusion="failure")


def ids(chosen):
    return sorted(r["id"] for r in chosen[0])


def test_the_unfinished_gate_runs_of_the_same_change_are_chosen():
    runs = [FAILED, run(2, "verify"), run(3, "mutation-pr", status="queued")]
    assert ids(cs.select(FAILED, [], runs)) == [2, 3]


@pytest.mark.parametrize(
    "other",
    [
        run(2, head_sha="t"),  # another commit
        run(2, head_branch="c"),  # another branch on the same commit
        run(
            2, head_repository={"full_name": "fork/r"}
        ),  # another repository's branch of that name
        run(2, event="push"),  # the push of the same commit
        run(2, pull_requests=[{"number": 8}]),  # another pull request on the same head
        run(2, name="object-evidence"),  # a measurement
        run(2, name="mutation-pool-measure"),
        run(2, name="nightly"),
        run(2, status="completed", conclusion="success"),  # finished
    ],
)
def test_a_run_of_another_change_or_a_measurement_is_never_chosen(other):
    assert cs.select(FAILED, [], [FAILED, other])[0] == []


def test_the_unfinished_gate_runs_of_the_same_push_are_chosen():
    failed = {**FAILED, "event": "push", "pull_requests": []}
    same = run(2, event="push", pull_requests=[])
    other = run(3, event="push", pull_requests=[], head_branch="c")
    assert ids(cs.select(failed, [], [failed, same, other])) == [2]


def test_a_pull_request_from_a_fork_cancels_nothing():
    """GitHub names no pull request for a fork's run: which pull request failed is uncertain, so nothing stops."""
    failed = {**FAILED, "pull_requests": [], "head_repository": {"full_name": "fork/r"}}
    same = run(2, pull_requests=[], head_repository={"full_name": "fork/r"})
    chosen, why = cs.select(failed, [], [failed, same])
    assert chosen == [] and "uncertain" in why


@pytest.mark.parametrize(
    "failed_over, sibling_over",
    [
        (
            {"pull_requests": [{"number": 7}, {"number": 8}]},
            {},
        ),  # one branch, two pull requests
        ({}, {"pull_requests": []}),  # the sibling names none
        (
            {},
            {"pull_requests": [{"number": 7}, {"number": 8}]},
        ),  # the sibling names another too
        ({"head_repository": None}, {"head_repository": None}),  # no head repository
        ({"head_branch": None}, {"head_branch": None}),  # no head branch
    ],
)
def test_an_uncertain_change_cancels_nothing(failed_over, sibling_over):
    failed = {**FAILED, **failed_over}
    assert cs.select(failed, [], [failed, run(2, **sibling_over)])[0] == []


@pytest.mark.parametrize(
    "event",
    [
        "schedule",
        "workflow_dispatch",
        "workflow_run",
        "pull_request_target",
        "merge_group",
    ],
)
def test_a_run_that_is_not_of_a_push_or_a_pull_request_cancels_nothing(event):
    """A nightly, dispatched or chained run is not the verdict of a change: it stops nothing, not even its own kind."""
    failed = {**FAILED, "event": event, "pull_requests": []}
    assert (
        cs.select(failed, [], [failed, run(2, event=event, pull_requests=[])])[0] == []
    )


@pytest.mark.parametrize("conclusion", ["success", "cancelled", "skipped", None])
def test_only_a_failure_is_a_verdict(conclusion):
    failed = {**FAILED, "conclusion": conclusion}
    assert cs.select(failed, [], [failed, run(2)])[0] == []


def test_a_failure_that_follows_a_cancellation_spreads_nothing():
    jobs = [
        {"name": "go (shard 0/7)", "conclusion": "cancelled"},
        {"name": "completeness", "conclusion": "failure"},
    ]
    chosen, why = cs.select(FAILED, jobs, [FAILED, run(2)])
    assert chosen == [] and "cancellation" in why


def test_a_failed_measurement_is_not_a_verdict():
    failed = {**FAILED, "name": "object-evidence"}
    assert cs.select(failed, [], [failed, run(2)])[0] == []


def load(name):
    with open(os.path.join(WF, name)) as fh:
        return yaml.safe_load(fh)


def test_the_workflow_listens_to_exactly_the_gates_of_the_script():
    doc = load("cancel-siblings.yml")
    on = doc.get("on", doc.get(True))
    assert set(on) == {"workflow_run"}  # no pull_request: no code of a change runs here
    assert sorted(on["workflow_run"]["workflows"]) == sorted(cs.GATES)
    names = {
        load(f).get("name") for f in os.listdir(WF) if f.endswith((".yml", ".yaml"))
    }
    assert set(cs.GATES) <= names  # every gate is the name of a workflow


def test_the_workflow_holds_actions_write_only_and_checks_out_no_change():
    doc = load("cancel-siblings.yml")
    assert doc["permissions"] == {"contents": "read", "actions": "write"}
    for job in doc["jobs"].values():
        assert "permissions" not in job
        for step in job["steps"]:
            if str(step.get("uses", "")).startswith("actions/checkout"):
                w = step.get("with", {})
                assert "ref" not in w and "repository" not in w  # the default branch
                assert w.get("persist-credentials") is False


def test_no_gate_holds_a_write_token():
    """The gates run the code of a pull request: each declares its permissions at the top (the repository's default
    token may be write) and none grants itself a write scope, at the top or in a job."""
    for f in os.listdir(WF):
        doc = load(f)
        if doc.get("name") not in cs.GATES:
            continue
        top = doc.get("permissions")
        assert isinstance(top, dict) and top, f"{f}: no top-level permissions"
        scopes = [top] + [
            j["permissions"] for j in doc["jobs"].values() if "permissions" in j
        ]
        for s in scopes:
            assert isinstance(s, dict), f"{f}: {s!r}"
            assert "write" not in s.values(), f"{f}: {s}"


def test_the_required_check_names_are_still_job_names_of_pull_request_workflows():
    found = set()
    for f in os.listdir(WF):
        doc = load(f)
        on = doc.get("on", doc.get(True)) or {}
        if "pull_request" not in on:
            continue
        for jid, job in doc["jobs"].items():
            found.add(job.get("name", jid))
    assert REQUIRED <= found


@pytest.mark.parametrize(
    "results, ok",
    [
        (
            {
                "PLAN": "success",
                "GO": "success",
                "RUST": "skipped",
                "COMPLETENESS": "success",
                "GUARD": "success",
            },
            True,
        ),
        (
            {
                "PLAN": "success",
                "GO": "cancelled",
                "RUST": "skipped",
                "COMPLETENESS": "success",
                "GUARD": "success",
            },
            False,
        ),
        (
            {
                "PLAN": "cancelled",
                "GO": "skipped",
                "RUST": "skipped",
                "COMPLETENESS": "failure",
                "GUARD": "success",
            },
            False,
        ),
        (
            {
                "PLAN": "success",
                "GO": "success",
                "RUST": "skipped",
                "COMPLETENESS": "cancelled",
                "GUARD": "success",
            },
            False,
        ),
        (
            {
                "PLAN": "success",
                "GO": "success",
                "RUST": "skipped",
                "COMPLETENESS": "success",
                "GUARD": "cancelled",
            },
            False,
        ),
    ],
)
def test_a_cancelled_mutation_pr_never_passes_its_gate(results, ok):
    """mutation-pr's gate job runs with always(): when its run is cancelled it must fail, not pass."""
    gate = load("mutation-pr.yml")["jobs"]["gate"]
    assert gate["name"] == "mutation-pr"
    script = "\n".join(s["run"] for s in gate["steps"] if "run" in s)
    r = subprocess.run(
        ["bash", "-c", script],
        env={**os.environ, **results},
        capture_output=True,
        text=True,
    )
    assert (r.returncode == 0) is ok, r.stdout + r.stderr


FAKE_GH = r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
open(os.environ["GH_LOG"], "a").write(json.dumps(a) + "\n")
url = a[-1]
runs = json.loads(os.environ["GH_RUNS"])
if a[:3] == ["api", "-X", "POST"]:
    sys.exit(0)
if url.endswith("/jobs?per_page=100"):
    assert a[:4] == ["api", "--paginate", "--jq", ".jobs[]"]
    print(json.dumps({"name": "docs", "conclusion": "failure"}))
elif "?head_sha=" in url:
    assert a[:4] == ["api", "--paginate", "--jq", ".workflow_runs[]"]
    for r in runs:
        print(json.dumps(r))
else:
    print(json.dumps(runs[0]))
"""


def test_the_command_reads_the_runs_and_cancels_only_the_siblings(
    tmp_path, monkeypatch, capsys
):
    gh = tmp_path / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(0o755)
    log = tmp_path / "gh.log"
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("GH_LOG", str(log))
    monkeypatch.setenv(
        "GH_RUNS", json.dumps([FAILED, run(2), run(3, head_branch="other")])
    )
    assert cs.main(["--repo", "o/r", "--run-id", "1"]) == 0
    calls = [json.loads(x) for x in log.read_text().splitlines()]
    posts = [c for c in calls if c[:3] == ["api", "-X", "POST"]]
    assert posts == [["api", "-X", "POST", "repos/o/r/actions/runs/2/cancel"]]
    assert "cancelled 2 (verify)" in capsys.readouterr().out
