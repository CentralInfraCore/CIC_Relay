#!/usr/bin/env python3
"""Does main need a FULL mutation run tonight? (the scheduling rule of the nightly, after cic-primitive-forms #94)

    nightly_last_full.py --repo OWNER/REPO --head SHA --current RUN_ID    prints run=true or run=false (for $GITHUB_OUTPUT)

The nightly FULL measures the head of main. It is needed when the newest earlier nightly run in which the joining job
(`mutation-full`) SUCCEEDED measured another commit than the head. This differs from the Forms rule on one point, on purpose:
Forms counts a run whose joining job succeeded OR failed as a measurement (a failed FULL of a commit is not repeated, an
incident stays open). Here only a success counts, so a failed, cancelled, skipped or never-started night can never make the
next night skip the commit it did not measure: a failing commit is measured again every night until it passes or main moves on.
A night on which nothing ran (run=false) leaves no successful joining job and therefore does not move the reference.

Any doubt - no such run, an API error, an unreadable answer - answers run=true: a FULL too many costs time, one too few hides
a failure. The exit status is always 0.
"""

import argparse
import json
import subprocess
import sys
import urllib.parse

FULL_JOB = "mutation-full"  # the job of the nightly workflow that joins plan, go, rust and completeness
PAGE = 100


def last_full(
    runs: list[dict], jobs_of, current: int, job: str = FULL_JOB
) -> str | None:
    """The head commit of the newest completed run (other than `current`) whose joining job succeeded, or None.

    `runs` is newest first; `jobs_of(run id)` gives the jobs of that run. Only a conclusion of `success` counts.
    """
    for r in runs:
        if r["id"] == current or r.get("status") != "completed":
            continue
        if any(
            j.get("name") == job and j.get("conclusion") == "success"
            for j in jobs_of(r["id"])
        ):
            return r["head_sha"]
    return None


def gh(path: str) -> dict:
    """Call `gh api PATH` and return the decoded JSON object; raises on a failed call or an answer that is not an object."""
    out = subprocess.run(
        ["gh", "api", path], capture_output=True, text=True, check=True
    ).stdout
    doc = json.loads(out)
    if not isinstance(doc, dict):
        raise ValueError("the answer is not a JSON object")
    return doc


def jobs_of_run(repo: str, run_id: int) -> list[dict]:
    """Every job of a run, over all pages (a matrix run has more jobs than one page holds)."""
    jobs: list[dict] = []
    page = 1
    while True:
        chunk = gh(
            f"repos/{repo}/actions/runs/{run_id}/jobs?per_page={PAGE}&page={page}"
        )["jobs"]
        jobs += chunk
        if len(chunk) < PAGE:
            return jobs
        page += 1


def decide(last: str | None, head: str) -> bool:
    """True when the FULL has to run: no earlier measurement, or one of another commit."""
    return last != head


def main() -> int:
    """Print `run=false` only when the last successful nightly FULL measured the head of main, else `run=true`."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--repo", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--current", required=True, type=int)
    # (CIR-01 research arm: another workflow, branch and joining job; the defaults are the nightly's own)
    ap.add_argument("--workflow", default="nightly.yml")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--job", default=FULL_JOB)
    a = ap.parse_args()
    try:
        runs = gh(
            f"repos/{a.repo}/actions/workflows/{a.workflow}/runs"
            f"?branch={urllib.parse.quote(a.branch, safe='/')}&per_page=30"
        )["workflow_runs"]
        last = last_full(runs, lambda i: jobs_of_run(a.repo, i), a.current, a.job)
    except (
        subprocess.CalledProcessError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        print(
            f"the last FULL could not be read ({exc}): the FULL runs", file=sys.stderr
        )
        print("run=true")
        return 0
    if last is None:
        print(
            "no earlier nightly measured the FULL successfully: it runs",
            file=sys.stderr,
        )
    elif last == a.head:
        print(
            f"the last successful FULL measured {last}, the head of main: nothing to do",
            file=sys.stderr,
        )
    else:
        print(
            f"the last successful FULL measured {last}, main is at {a.head}: the FULL runs",
            file=sys.stderr,
        )
    print(f"run={'true' if decide(last, a.head) else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
