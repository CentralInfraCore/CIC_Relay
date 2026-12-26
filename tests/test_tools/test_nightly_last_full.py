"""When the nightly FULL runs (scripts/nightly_last_full.py): only a successful measurement of the head skips a night."""

import os
import sys

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../scripts"))
)

import nightly_last_full as n  # noqa: E402


def run(i, sha, status="completed"):
    """A workflow run record."""
    return {"id": i, "head_sha": sha, "status": status}


def jobs(conclusion):
    """The jobs of a run in which the joining job ended as given (None: it is not there)."""
    return lambda _i: (
        []
        if conclusion is None
        else [
            {"name": "plan", "conclusion": "success"},
            {"name": n.FULL_JOB, "conclusion": conclusion},
        ]
    )


def table(mapping):
    """jobs_of for several runs: {run id: conclusion of the joining job}."""
    return lambda i: jobs(mapping[i])(i)


def test_a_success_of_the_head_skips_the_night():
    last = n.last_full([run(2, "aaa")], table({2: "success"}), 9)
    assert last == "aaa" and n.decide(last, "aaa") is False


def test_a_failed_night_does_not_hide_the_commit():
    # the newest run failed on bbb; the older success measured aaa: bbb is still unmeasured
    runs = [run(3, "bbb"), run(2, "aaa")]
    last = n.last_full(runs, table({3: "failure", 2: "success"}), 9)
    assert last == "aaa" and n.decide(last, "bbb") is True


def test_a_failed_only_history_means_the_next_night_runs():
    last = n.last_full([run(3, "bbb")], table({3: "failure"}), 9)
    assert last is None and n.decide(last, "bbb") is True


def test_a_cancelled_or_skipped_joining_job_does_not_count():
    for c in ("cancelled", "skipped", None, "timed_out"):
        assert n.last_full([run(3, "bbb")], table({3: c}), 9) is None


def test_a_run_that_is_not_completed_does_not_count():
    assert n.last_full([run(3, "bbb", "in_progress")], table({3: "success"}), 9) is None


def test_the_current_run_is_not_its_own_reference():
    assert n.last_full([run(9, "bbb")], table({9: "success"}), 9) is None


def test_a_night_that_did_not_run_leaves_the_reference_where_it_was():
    runs = [
        run(4, "ccc"),
        run(3, "bbb"),
        run(2, "aaa"),
    ]  # 4 and 3 decided "nothing to do": no joining job ran
    last = n.last_full(runs, table({4: None, 3: None, 2: "success"}), 9)
    assert last == "aaa" and n.decide(last, "ccc") is True


def test_no_history_runs():
    assert n.decide(n.last_full([], table({}), 9), "aaa") is True


def test_an_api_error_answers_run_true(monkeypatch, capsys):
    def boom(_path):
        raise OSError("no network")

    monkeypatch.setattr(n, "gh", boom)
    monkeypatch.setattr(
        sys, "argv", ["x", "--repo", "o/r", "--head", "aaa", "--current", "9"]
    )
    assert n.main() == 0
    assert capsys.readouterr().out.strip() == "run=true"


def test_an_unreadable_answer_answers_run_true(monkeypatch, capsys):
    monkeypatch.setattr(n, "gh", lambda _p: {"unexpected": []})
    monkeypatch.setattr(
        sys, "argv", ["x", "--repo", "o/r", "--head", "aaa", "--current", "9"]
    )
    assert n.main() == 0
    assert capsys.readouterr().out.strip() == "run=true"


def test_the_whole_decision_through_main(monkeypatch, capsys):
    def fake(path):
        if "/runs?" in path:
            return {"workflow_runs": [run(5, "bbb"), run(4, "aaa")]}
        i = int(path.split("/runs/")[1].split("/")[0])
        return {
            "jobs": [
                {"name": n.FULL_JOB, "conclusion": {5: "failure", 4: "success"}[i]}
            ]
        }

    monkeypatch.setattr(n, "gh", fake)
    monkeypatch.setattr(
        sys, "argv", ["x", "--repo", "o/r", "--head", "aaa", "--current", "9"]
    )
    assert n.main() == 0
    assert capsys.readouterr().out.strip() == "run=false"
    monkeypatch.setattr(
        sys, "argv", ["x", "--repo", "o/r", "--head", "bbb", "--current", "9"]
    )
    assert n.main() == 0
    assert capsys.readouterr().out.strip() == "run=true"


def test_the_jobs_of_a_matrix_run_are_read_over_all_pages(monkeypatch):
    pages = {
        1: [{"name": "x%d" % i} for i in range(n.PAGE)],
        2: [{"name": n.FULL_JOB, "conclusion": "success"}],
    }
    monkeypatch.setattr(
        n, "gh", lambda p: {"jobs": pages[int(p.rsplit("page=", 1)[1])]}
    )
    got = n.jobs_of_run("o/r", 1)
    assert len(got) == n.PAGE + 1 and got[-1]["name"] == n.FULL_JOB


class Done:
    """A finished subprocess, as subprocess.run returns it."""

    def __init__(self, stdout):
        """Keep the output."""
        self.stdout = stdout


def test_gh_calls_the_api_with_a_checked_captured_run(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"], seen["kw"] = cmd, kw
        return Done('{"a": 1}')

    monkeypatch.setattr(n.subprocess, "run", fake_run)
    assert n.gh("repos/o/r/x") == {"a": 1}
    assert seen["cmd"] == ["gh", "api", "repos/o/r/x"]
    assert seen["kw"] == {"capture_output": True, "text": True, "check": True}


def test_gh_refuses_an_answer_that_is_not_an_object(monkeypatch):
    monkeypatch.setattr(n.subprocess, "run", lambda *a, **k: Done("[1]"))
    try:
        n.gh("x")
    except ValueError as exc:
        assert "not a JSON object" in str(exc)
    else:
        raise AssertionError("a list was accepted")


def main_with(monkeypatch, capsys, fake, head="aaa"):
    """Run main with a fake gh; (stdout, stderr)."""
    monkeypatch.setattr(n, "gh", fake)
    monkeypatch.setattr(
        sys, "argv", ["x", "--repo", "o/r", "--head", head, "--current", "9"]
    )
    assert n.main() == 0
    c = capsys.readouterr()
    return c.out.strip(), c.err


def history(i_to_conclusion, shas):
    """A fake gh over the given runs: {run id: conclusion}, newest first."""

    def fake(path):
        if "/runs?" in path:
            return {"workflow_runs": [run(i, shas[i]) for i in i_to_conclusion]}
        i = int(path.split("/runs/")[1].split("/")[0])
        return {"jobs": [{"name": n.FULL_JOB, "conclusion": i_to_conclusion[i]}]}

    return fake


def test_the_reasoning_goes_to_stderr_and_the_answer_to_stdout(monkeypatch, capsys):
    out, err = main_with(monkeypatch, capsys, history({4: "success"}, {4: "aaa"}))
    assert out == "run=false" and "nothing to do" in err
    out, err = main_with(monkeypatch, capsys, history({4: "success"}, {4: "zzz"}))
    assert out == "run=true" and "main is at aaa: the FULL runs" in err
    out, err = main_with(monkeypatch, capsys, history({4: "failure"}, {4: "aaa"}))
    assert (
        out == "run=true" and "no earlier nightly measured the FULL successfully" in err
    )


def test_the_arguments_are_required(monkeypatch):
    for argv in (
        ["x"],
        ["x", "--repo", "o/r"],
        ["x", "--repo", "o/r", "--head", "a"],
        ["x", "--head", "a", "--current", "9"],
        ["x", "--repo", "o/r", "--current", "9"],
    ):
        monkeypatch.setattr(sys, "argv", argv)
        try:
            n.main()
        except SystemExit:
            continue
        raise AssertionError(argv)


def test_another_workflow_branch_and_joining_job_are_read_when_named(
    monkeypatch, capsys
):
    # the CIR-01 research arm: its own workflow, branch and joining job; the defaults stay the nightly's
    seen = []

    def fake(path):
        seen.append(path)
        if "/runs?" in path:
            return {"workflow_runs": [run(4, "aaa")]}
        return {"jobs": [{"name": "queue-full", "conclusion": "success"}]}

    monkeypatch.setattr(n, "gh", fake)
    args = ["x", "--repo", "o/r", "--head", "aaa", "--current", "9"]
    monkeypatch.setattr(
        sys,
        "argv",
        [
            *args,
            "--workflow",
            "cir01-nightly-queue.yml",
            "--branch",
            "research/cir-01-x",
            "--job",
            "queue-full",
        ],
    )
    assert n.main() == 0
    assert capsys.readouterr().out.strip() == "run=false"
    assert (
        seen[0]
        == "repos/o/r/actions/workflows/cir01-nightly-queue.yml/runs?branch=research/cir-01-x&per_page=30"
    )
    # the defaults: nightly.yml on main, and a queue-full job is not the nightly's mutation-full
    seen.clear()
    monkeypatch.setattr(sys, "argv", args)
    assert n.main() == 0
    assert capsys.readouterr().out.strip() == "run=true"
    assert (
        seen[0]
        == "repos/o/r/actions/workflows/nightly.yml/runs?branch=main&per_page=30"
    )
