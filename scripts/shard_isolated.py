#!/usr/bin/env python3
"""CIR-01: one static shard of a go_shards plan, every unit isolated (the isolated static execution model).

    shard_isolated.py run --plan P --shard N --out O --policy POLICY --state DIR [--repo .] [--expect-digest D]
                          [--workers W]

The plan, the units, their order and the shard report (mutation-shard-report/2, read by the unchanged
`go_shards.py verify`) are those of `go_shards.py run`. What differs is where a unit runs: each one in the life cycle
of scripts/unit_isolation.py (a fresh worktree at the commit under test without its .git link, the task sandbox,
the teardown), the same component the dynamic worker pool uses.

Integrity of the measured source, before and after every unit:
  - the checkout of the job: its HEAD and its full status (changed, untracked and ignored files) as at the start;
  - the unit's worktree: at the commit under test and clean before (make_workspace), unchanged after (teardown);
  - the sandbox: proven (namespaces recorded, nothing left in its cgroup or of its user, no process outlived it).
A unit that is not proven clean is refused, and so is every later unit of the shard (it ran, or would run, after a
contamination that was not contained): the report carries an error, the shard fails, and verify refuses it. Nothing
is retried and nothing is accepted on the strength of an earlier result.

The policy supplies env_pass, env_set and task_timeout_seconds (scripts/unit_policy.json in production; a
measurement may give the static and the dynamic isolated models one file, so that both run units alike). POOL_TOKEN_SHA256 (the digest of the job's token) is what the
sandbox probe looks for from inside; the token itself is not in this process's environment.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess  # nosec B404 - go env: an argv list
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import go_shards as g  # noqa: E402  the plan, the report format and verify, unchanged
import task_sandbox as sb  # noqa: E402  the task sandbox
import unit_isolation as ui  # noqa: E402  the isolation of one unit, shared with the worker pool

UNIT_KEYS = ("env_pass", "env_set", "task_timeout_seconds")


def load_unit_policy(path: str) -> dict:
    """The keys of a policy that the isolation of a unit reads; anything missing refuses the run."""
    pol = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = [k for k in UNIT_KEYS if k not in pol]
    if missing:
        raise ui.IsolationError("POLICY_INVALID", f"{path}: missing {missing}")
    return {k: pol[k] for k in UNIT_KEYS}


def checkout_state(repo: Path) -> tuple[str, str]:
    """(HEAD, full status) of the job's checkout."""
    return ui.git(repo, "rev-parse", "HEAD").strip(), ui.workspace_status(repo)


def run_shard_isolated(
    plan: dict,
    plan_path: Path,
    index: int,
    workers: int,
    policy: dict,
    repo: Path,
    state: Path,
    exec_unit: Any = ui.exec_unit_sandboxed,
    init: Any = ui.sandbox_init,
) -> dict:
    """Measure shard `index`, each unit isolated; the report of go_shards.run_shard plus what proves each unit."""
    if not 0 <= index < len(plan["shards"]):
        raise g.ShardError("SHARD_RANGE", f"shard {index} of {len(plan['shards'])}")
    report: dict[str, Any] = {
        "schema": g.REPORT_SCHEMA,
        "plan_digest": plan["digest"],
        "shard": index,
        "shards": len(plan["shards"]),
        "mutants": [],
        "units": [],
        "error": None,
        "isolation": {"model": "isolated-static", "sandbox": sb.SCHEMA},
    }
    worker = f"s{index}"
    modcache = os.environ.get("GOMODCACHE") or str(Path.home() / "go" / "pkg" / "mod")
    lower = Path(
        subprocess.run(
            ["go", "env", "GOCACHE"], capture_output=True, text=True, check=False
        ).stdout.strip()
        or str(state / "gocache-lower")
    )
    t0 = time.monotonic()
    facts, problems = init(worker, state, lower, modcache)
    lower = Path(
        facts.get("task_lower") or lower
    )  # the worker's own copy below the overlay
    report["isolation"]["init_seconds"] = round(time.monotonic() - t0, 3)
    report["isolation"]["init"] = {
        k: v for k, v in facts.items() if k != "probe_sandbox"
    }
    if problems:
        report["error"] = "ISOLATION_UNPROVEN: sandbox init: " + "; ".join(problems)
        return report
    ids = (facts["uid"], facts["gid"])
    census = bool(os.environ.get(g.CENSUS_ENV))
    low: dict[str, list] = {}
    if (
        census
    ):  # research only: the cache every unit starts from, then what each unit adds above it
        tc = time.monotonic()
        low = g.cache_census(lower)
        g.write_census(
            f"s{index}-lower",
            {
                "shard": index,
                "gocache": str(lower),
                "entries": low,
                "census_seconds": round(time.monotonic() - tc, 3),
            },
        )
    commit, status0 = checkout_state(repo)
    report["isolation"]["commit"] = commit
    logs = state / "task-logs"
    logs.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    g.log(
        f"shard {index}",
        f"start (isolated): {len(plan['shards'][index]['units'])} units",
    )
    units = plan["shards"][index]["units"]
    for n, unit in enumerate(units):
        rec: dict[str, Any] = {
            "pkg": unit["pkg"],
            "files": unit["files"],
            "runnable": unit["runnable"],
        }
        tu = time.monotonic()
        problems = []
        if checkout_state(repo) != (commit, status0):
            problems.append("INTEGRITY: the checkout changed before the unit")
        ws = None
        doc, err, rep = None, None, None
        if not problems:
            try:
                tp = time.monotonic()
                ws = ui.make_workspace(
                    repo, commit, state / "ws" / worker / f"u{n:04d}"
                )
                rec["workspace_seconds"] = round(time.monotonic() - tp, 3)
                env = ui.task_env(policy, ws, state / "gocache-unused", modcache)
                task = {"task_id": f"{worker}u{n}", "shard": index, "unit": unit}
                tp = time.monotonic()
                doc, err, rep = exec_unit(
                    ws,
                    plan_path,
                    task,
                    env,
                    {**policy, "gremlins_workers": workers},
                    ids,
                    f"cirshard-{worker}-u{n}-{os.getpid()}",
                    modcache,
                    lower,
                )
                rec["execute_seconds"] = round(time.monotonic() - tp, 3)
                if (
                    doc is not None
                ):  # recorded on refusal too: what the unit left and how it ended
                    rec["orphans"] = doc.get("orphans")
                    rec["drain"] = doc.get("drain")
                problems += sb.problems(rep)
            except ui.IsolationError as exc:
                problems.append(str(exc))
        if census and ws is not None:
            tc = time.monotonic()
            up = g.cache_census(ws["base"] / "ov" / "upper")
            g.write_census(
                f"s{index}-u{n:04d}",
                {
                    "shard": index,
                    "unit": n,
                    "pkg": unit["pkg"],
                    "files": unit["files"],
                    "new": {a: v for a, v in up.items() if a not in low},
                    "copied_up": sum(
                        1 for a in up if a in low
                    ),  # lower entries the unit only touched
                    "census_seconds": round(time.monotonic() - tc, 3),
                },
            )
        tp = time.monotonic()
        problems += ui.teardown(repo, ws, commit)
        rec["teardown_seconds"] = round(time.monotonic() - tp, 3)
        if checkout_state(repo) != (commit, status0):
            problems.append("INTEGRITY: the checkout changed during the unit")
        if rep is not None:
            text = rep.get("exec_log", "")
            (logs / f"{worker}-u{n:04d}.log").write_text(text, encoding="utf-8")
            rec["sandbox"] = ui.sandbox_summary(rep, problems)
            rec["exec_log_sha256"] = hashlib.sha256(text.encode()).hexdigest()
        rec["problems"] = problems
        rec["seconds"] = round(time.monotonic() - tu, 1)
        report["units"].append(rec)
        if problems:
            report["error"] = (
                f"UNIT_REFUSED {unit['pkg']} {unit['files']}: "
                + "; ".join(problems[:3])
            )
        elif err is not None or doc is None:
            report["error"] = (
                f"UNIT_FAILED {unit['pkg']} {unit['files']}: {err or 'no result'}"
            )
        elif doc.get("error"):
            report["error"] = (
                f"UNIT_FAILED {unit['pkg']} {unit['files']}: {doc['error']}"
            )
        else:
            report["mutants"] += [
                {"id": m["id"], "status": m["status"]} for m in doc["mutants"]
            ]
            rec["timings"] = doc.get("timings")
            continue
        refused = [{"pkg": u["pkg"], "files": u["files"]} for u in units[n + 1 :]]
        report["isolation"]["not_accepted_after_refusal"] = refused
        g.log(
            f"shard {index}",
            f"REFUSED {report['error']}; {len(refused)} later units not accepted",
        )
        break
    report["mutants"].sort(key=lambda m: m["id"])
    g.log(
        f"shard {index}",
        f"end after {time.monotonic() - started:.0f} s: {len(report['mutants'])} mutants"
        + ("" if not report["error"] else ", INCOMPLETE"),
    )
    return report


def cmd_run(a: argparse.Namespace) -> int:
    """`run`: one shard, every unit isolated; exit non-zero if the shard is not complete and proven."""
    plan = g.load_bound_plan(a.plan, a.expect_digest)
    rep = run_shard_isolated(
        plan,
        Path(a.plan).resolve(),
        a.shard,
        a.workers,
        load_unit_policy(a.policy),
        Path(a.repo).resolve(),
        Path(a.state).resolve(),
    )
    g.write_json(a.out, rep)
    print(
        f"shard {a.shard}/{len(plan['shards'])} (isolated): {len(rep['mutants'])} mutants"
        + (f"; {rep['error']}" if rep["error"] else "")
    )
    return 1 if rep["error"] else 0


def main(argv: list[str] | None = None) -> int:
    """CLI."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run")
    p.add_argument("--plan", required=True)
    p.add_argument("--shard", type=int, required=True)
    p.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    p.add_argument("--expect-digest", help="the digest the plan job published")
    p.add_argument("--out", required=True)
    p.add_argument("--policy", required=True)
    p.add_argument(
        "--state",
        required=True,
        help="a directory outside the checkout for worktrees and logs",
    )
    p.add_argument("--repo", default=".")
    p.set_defaults(fn=cmd_run)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except (ui.IsolationError, g.ShardError) as exc:
        print(f"REFUSED {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
