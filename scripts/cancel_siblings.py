#!/usr/bin/env python3
"""When a gate fails, stop the other gate runs of the same change (.github/workflows/cancel-siblings.yml).

GitHub Actions does not connect workflows: a push starts every matching workflow at once, and a failed docgate does
not stop a mutation run of the same change, which keeps its runners for many more minutes. A gate's failure is a
verdict (the change is red whatever else runs), so the rest is cancelled: a cancelled required check is not a success
either, so nothing turns green by it.

Which runs are siblings is decided here, from the failed run alone, and narrowly:
  - only a run that FAILED is a verdict; and not when one of its own jobs was cancelled (a newer push, a concurrency
    group): a job that fails because its inputs were cancelled is not a gate's verdict, and must not spread;
  - only a push or a pull_request run is a verdict of a change; a scheduled, dispatched or other run cancels nothing;
  - a sibling is an unfinished run of one of the GATES, other than the failed run, of the same event, the same head
    commit, the same head branch and the same head repository; for a pull request also of the same, single pull
    request, named by both runs. When the pull request is uncertain - GitHub names none (a pull request from a fork)
    or more than one (one branch, several pull requests) - nothing is cancelled. So the run of another pull request,
    another branch or another commit is never touched, even when it has the same head commit;
  - measurements (object-evidence, mutation-pool-measure, nightly, mutation) are not GATES: never cancelled.

The workflow runs on workflow_run, in the context of the default branch: it checks out no code of the change and
holds the only actions: write token, so no job that runs the code of a pull request gets one.

Exit 0 unless the arguments or the API reading fail: a cancellation that does not happen costs runner minutes only.
"""

from __future__ import annotations

import argparse
import json
import subprocess  # nosec B404 - gh only, argv lists
import sys
from typing import Any

# The workflows (their `name:`) whose failure is a verdict, and whose runs may be cancelled by another's failure.
GATES = (
    "docgate",
    "engine-cross-repo",
    "engine-cross-repo-v2",
    "manifest-check",
    "mutation-pr",
    "o1-cross-repo",
    "verify",
    "wp4-acceptance",
)


# The events whose run is the verdict of one change: a push, or a pull request.
EVENTS = ("push", "pull_request")


def _head_repo(run: dict[str, Any]) -> str | None:
    """The full name of the repository a run's head commit came from."""
    repo = run.get("head_repository") or {}
    return repo.get("full_name")


def _prs(run: dict[str, Any]) -> set[int]:
    """The pull request numbers GitHub names for a run (none for a pull request from a fork, several for a branch
    that is the head of several)."""
    return {p["number"] for p in run.get("pull_requests") or [] if "number" in p}


def select(
    failed: dict[str, Any],
    failed_jobs: list[dict[str, Any]],
    runs: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    """The runs to cancel after `failed`, and why (or why none)."""
    if failed.get("conclusion") != "failure":
        return [], f"run {failed.get('id')} did not fail ({failed.get('conclusion')})"
    if failed.get("name") not in GATES:
        return [], f"{failed.get('name')} is not a gate"
    stopped = [j.get("name") for j in failed_jobs if j.get("conclusion") == "cancelled"]
    if stopped:
        return (
            [],
            f"run {failed['id']} has cancelled job(s) {stopped}: its failure follows a cancellation",
        )
    event = failed.get("event")
    if event not in EVENTS:
        return [], f"run {failed['id']} is a {event} run: not the verdict of a change"
    if (
        not _head_repo(failed)
        or not failed.get("head_sha")
        or not failed.get("head_branch")
    ):
        return [], f"run {failed['id']} names no head repository, commit or branch"
    mine = _prs(failed)
    if event == "pull_request" and len(mine) != 1:
        return (
            [],
            f"run {failed['id']} names {len(mine)} pull request(s): which change failed is uncertain",
        )
    out = []
    for r in runs:
        if (
            r.get("id") == failed["id"]
            or r.get("status") == "completed"
            or r.get("name") not in GATES
            or r.get("event") != failed.get("event")
            or r.get("head_sha") != failed.get("head_sha")
            or r.get("head_branch") != failed.get("head_branch")
            or _head_repo(r) != _head_repo(failed)
        ):
            continue
        if event == "pull_request" and _prs(r) != mine:
            continue  # another, or an unnamed, pull request on the same head
        out.append(r)
    return out, f"{len(out)} sibling run(s) of {failed['name']} {failed['id']}"


def gh(*args: str) -> str:
    """gh, checked, its output."""
    return subprocess.run(  # nosec B603 B607 - gh, argv list, no shell
        ["gh", *args], capture_output=True, text=True, check=True
    ).stdout


def lines(text: str) -> list[dict[str, Any]]:
    """The JSON objects of a text, one per line."""
    return [json.loads(x) for x in text.splitlines() if x.strip()]


def main(argv: list[str] | None = None) -> int:
    """Read the failed run, choose its siblings, cancel them."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--repo", required=True, help="owner/name")
    ap.add_argument("--run-id", required=True, type=int, help="the failed run")
    ap.add_argument(
        "--dry-run", action="store_true", help="print the choice, cancel nothing"
    )
    a = ap.parse_args(argv)
    base = f"repos/{a.repo}/actions/runs"
    failed = json.loads(gh("api", f"{base}/{a.run_id}"))
    # one JSON object per line (--paginate --jq): works with every gh, older ones have no --slurp
    failed_jobs = lines(
        gh(
            "api",
            "--paginate",
            "--jq",
            ".jobs[]",
            f"{base}/{a.run_id}/jobs?per_page=100",
        )
    )
    runs = lines(
        gh(
            "api",
            "--paginate",
            "--jq",
            ".workflow_runs[]",
            f"{base}?head_sha={failed.get('head_sha')}&per_page=100",
        )
    )
    chosen, why = select(failed, failed_jobs, runs)
    print(why)
    for r in chosen:
        if a.dry_run:
            print(f"would cancel {r['id']} ({r['name']})")
            continue
        res = subprocess.run(  # nosec B603 B607 - gh, argv list, no shell
            ["gh", "api", "-X", "POST", f"{base}/{r['id']}/cancel"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            print(
                f"cancelled {r['id']} ({r['name']}): {failed['name']} {failed['id']} failed on {failed['head_sha']}"
            )
        else:
            print(
                f"::warning::could not cancel {r['id']} ({r['name']}): {res.stderr.strip()[-200:]}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
