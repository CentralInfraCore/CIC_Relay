#!/usr/bin/env python3
"""Go mutation testing in shards of whole packages and of files of large packages (fail-closed).

A Go mutation chunk used to be a list of packages, so one package with a thousand mutants (pkg/m5evidence: 934
runnable ones, each run against the 11 s test suite of the package) set the length of the whole pull request check.
This script cuts the same work into shards that take about the same time, and proves afterwards that nothing was lost:

  inventory  list the mutants of the planned packages (`gremlins unleash --dry-run`), one id each
  plan       deal them over a number of shards chosen from a measured cost table and a time budget
  run        measure one shard; a pre-check proves that the shard selects exactly the planned mutants
  verify     planned = measured (every mutant exactly once, in the shard that owns it), then the unchanged
             per-package judgement (scripts/gremlins_gate.py: efficacy, mutant coverage, ratchet baseline)
  equiv      prove, for whole packages, that cutting by file selects exactly the mutants of the whole listing
  costs      make a cost table from the reports of a verified run

What does not change: the tool (gremlins, pinned by the measurement reference), the mutants, the test runs, the
time limit of a mutant, the thresholds and the ratchet baseline. A mutant is run by the same command on the same
package; only the files that are not the shard's own are left out with --exclude-files. A shard does not judge
anything: a package is judged on the sum of its shards, never on the share of one shard.

Contracts (versioned):
  go-mutant-id/1      "<package>|<file>|<TYPE>|<line>:<column>"; the file is the path gremlins prints, relative to the
                      package directory. An inventory in which two mutants share an id is invalid, not merged.
  mutation-plan/2     the plan record (kind go-shards): the sorted ids, the shards with their units, the digest of
                      the budget and of the cost table; the digest covers everything but itself.
  mutation-shard-report/2   one shard's verdict per planned mutant, bound to the plan digest.
The cost table and the budget only decide how the work is cut. They are not part of what is measured.
"""

import argparse
import concurrent.futures
import datetime
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

PLAN_SCHEMA = "mutation-plan/2"
PLAN_KIND = "go-shards"
ID_CONTRACT = "go-mutant-id/1"
REPORT_SCHEMA = "mutation-shard-report/2"
COSTS_SCHEMA = "mutation-costs/1"
BUDGET_SCHEMA = "shard-budget/1"

RUNNABLE = "RUNNABLE"
NOT_COVERED = "NOT COVERED"
# the verdicts gremlins v0.6.0 gives a mutant that was run, and the one it gives a mutant no test covers
RUN_VERDICTS = ("KILLED", "LIVED", "TIMED OUT", "NOT VIABLE")
VERDICTS = RUN_VERDICTS + (NOT_COVERED,)
DEFAULT_BASELINE = ".mutation-baseline.json"
# gremlins exits 0 when it is done, and 10 / 11 when it is done but the efficacy / mutant coverage of THIS run is below the
# thresholds of .gremlins.yaml (measured on the first CI run: a shard holds only a share of a package, so its own percentage
# says nothing). Those two are completed runs with a result document; the thresholds are applied to the summed counts by
# `verify`, never to a shard. Every other exit status is a failed run.
FINISHED_EXITS = (0, 10, 11)
# A measured package never costs less than this per runnable mutant: a row of 0 would read as "no measured cost" and the
# package would be planned at the budget default (found on the first CI run: a fast package was planned at 10 s a mutant).
MIN_SECONDS_PER_MUTANT = 0.05


class ShardError(Exception):
    """A plan, a report or a measurement that cannot be trusted; carries the code of the refusal."""

    def __init__(self, code: str, detail: str):
        """Keep the machine-readable code and the sentence for the reader."""
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------- identities and digests


def canonical_digest(obj: object) -> str:
    """sha256 of the canonical JSON (sorted keys, no whitespace) of obj, as `sha256:<hex>`."""
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def mutant_id(pkg: str, file: str, kind: str, line: int, col: int) -> str:
    """The id of one mutant (go-mutant-id/1)."""
    return f"{pkg}|{file}|{kind}|{line}:{col}"


def split_id(mid: str) -> tuple[str, str]:
    """(package, file) of a mutant id; a malformed id is refused."""
    parts = mid.split("|")
    if len(parts) != 4 or not all(parts[:3]) or not re.fullmatch(r"\d+:\d+", parts[3]):
        raise ShardError("ID_MALFORMED", f"not a go-mutant-id/1: {mid!r}")
    return parts[0], parts[1]


def read_json(path: str | Path, what: str) -> dict:
    """Read a JSON object; a missing, unreadable or non-object file is refused with the name of what it was."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ShardError("UNREADABLE", f"{what} {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ShardError("UNREADABLE", f"{what} {path} is not a JSON object")
    return doc


# --------------------------------------------------------------------------- the measuring tool


def gremlins_env() -> dict:
    """The environment of every gremlins run: -count=1, so that the baseline test run is not read from the test cache."""
    return {
        **os.environ,
        "GOFLAGS": (os.environ.get("GOFLAGS", "") + " -count=1").strip(),
    }


def log(tag: str, text: str) -> None:
    """One progress line, stamped with the time and the shard/package it belongs to, flushed at once so a CI log shows it live."""
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S")
    print(f"{stamp} [{tag}] {text}", flush=True)


def run_gremlins(args: list[str], tag: str = "") -> tuple[int, str]:
    """Run `gremlins unleash <args>`, passing its lines on as they come (with tag); (exit status, the output without colours)."""
    try:
        proc = subprocess.Popen(
            ["gremlins", "unleash", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=gremlins_env(),
        )
    except OSError as exc:
        raise ShardError(
            "TOOL_FAILED", f"gremlins could not be started: {exc}"
        ) from exc
    lines = []
    assert proc.stdout is not None
    for raw in proc.stdout:
        line = re.sub(r"\x1b\[[0-9;]*m", "", raw).rstrip("\n")
        lines.append(line)
        if tag and line.strip():
            log(tag, line.strip())
    return proc.wait(), "\n".join(lines)


def mutants_of(doc: dict, pkg: str) -> list[dict]:
    """The mutants of a gremlins -o document as [{id, file, status}]; a duplicated id or an unknown shape is refused."""
    out, seen = [], set()
    files = doc.get("files")
    if not isinstance(files, list):
        raise ShardError("TOOL_OUTPUT", "the gremlins document has no file list")
    for f in files:
        name = f.get("file_name") if isinstance(f, dict) else None
        muts = f.get("mutations") if isinstance(f, dict) else None
        if not isinstance(name, str) or not name or not isinstance(muts, list):
            raise ShardError(
                "TOOL_OUTPUT", "a file entry of the gremlins document is malformed"
            )
        for m in muts:
            try:
                mid = mutant_id(
                    pkg, name, str(m["type"]), int(m["line"]), int(m["column"])
                )
                status = str(m["status"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ShardError(
                    "TOOL_OUTPUT", f"a mutant entry of {name} is malformed: {exc}"
                ) from exc
            if mid in seen:
                raise ShardError("ID_DUPLICATE", f"two mutants share the id {mid}")
            seen.add(mid)
            out.append({"id": mid, "file": name, "status": status})
    return sorted(out, key=lambda m: m["id"])


def measure(
    pkg: str, excluded: list[str], dry: bool, workers: int, tag: str = ""
) -> list[dict]:
    """Run gremlins on one package (leaving out the excluded file patterns) and return its mutants with their status.

    A dry run lists RUNNABLE and NOT COVERED mutants. A package without any mutant gives an empty list; any other
    output that holds no document is a failed enumeration or run, never an empty one.
    """
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "out.json"
        args = ["--workers", str(workers), "-o", str(out)]
        if dry:
            args.append("-d")
        for pat in excluded:
            args += ["-E", pat]
        code, text = run_gremlins(args + [pkg], tag)
        if code in FINISHED_EXITS and out.is_file():
            return mutants_of(read_json(out, "gremlins output"), pkg)
        if code == 0 and "No results to report" in text:
            return []
        raise ShardError(
            "TOOL_FAILED",
            f"gremlins gave no result for {pkg} (exit {code}): {text[-400:]}",
        )


# --------------------------------------------------------------------------- inventory


def list_package(pkg: str) -> list[dict]:
    """The dry-run listing of one package; every mutant has to be RUNNABLE or NOT COVERED, anything else is not a dry run."""
    muts = measure(pkg, [], True, 1)
    bad = sorted({m["status"] for m in muts} - {RUNNABLE, NOT_COVERED})
    if bad:
        raise ShardError("TOOL_OUTPUT", f"{pkg}: a dry run listed the status {bad}")
    return muts


def inventory(pkgs: list[str], jobs: int = 1) -> dict:
    """The mutant inventory of the planned packages: {package: [{id, file, status}]} from a dry run each (jobs at a time).

    The result does not depend on the order the runs finish in; a failed listing of any package fails the inventory.
    """
    names = sorted(set(pkgs))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        listed = list(pool.map(list_package, names))
    return dict(zip(names, listed))


# --------------------------------------------------------------------------- cost model and plan


def load_budget(path: str) -> dict:
    """The time budget: seconds a shard may take (target_seconds), the most shards, the fallback cost of an unknown package."""
    b = read_json(path, "budget")
    if b.get("schema") != BUDGET_SCHEMA:
        raise ShardError("BUDGET_INVALID", f"{path}: schema is not {BUDGET_SCHEMA}")
    for key in (
        "target_seconds",
        "max_shards",
        "default_seconds_per_mutant",
        "default_setup_seconds",
    ):
        v = b.get(key)
        if not isinstance(v, (int, float)) or isinstance(v, bool) or v <= 0:
            raise ShardError(
                "BUDGET_INVALID", f"{path}: {key} must be a positive number"
            )
    return b


def load_costs(path: str | None) -> dict:
    """The measured cost table {package: {seconds_per_mutant, setup_seconds}}; none given is an empty table."""
    if path is None:
        return {"schema": COSTS_SCHEMA, "packages": {}}
    c = read_json(path, "cost table")
    if c.get("schema") != COSTS_SCHEMA or not isinstance(c.get("packages"), dict):
        raise ShardError("COSTS_INVALID", f"{path}: not a {COSTS_SCHEMA} table")
    return c


def package_cost(costs: dict, budget: dict, pkg: str) -> tuple[float, float, bool]:
    """(seconds per runnable mutant, setup seconds, known). An unknown package costs the budget's default."""
    row = costs["packages"].get(pkg)
    if isinstance(row, dict) and row.get("seconds_per_mutant", 0) > 0:
        return (
            float(row["seconds_per_mutant"]),
            float(row.get("setup_seconds", budget["default_setup_seconds"])),
            True,
        )
    return (
        float(budget["default_seconds_per_mutant"]),
        float(budget["default_setup_seconds"]),
        False,
    )


def units_of(inv: dict, costs: dict, budget: dict) -> list[dict]:
    """The work items: a whole package, or one item per file when the package alone is longer than a shard may take."""
    target = float(budget["target_seconds"])
    items = []
    for pkg in sorted(inv):
        spm, setup, known = package_cost(costs, budget, pkg)
        by_file: dict[str, list[dict]] = {}
        for m in inv[pkg]:
            by_file.setdefault(m["file"], []).append(m)
        runnable = {
            f: sum(1 for m in ms if m["status"] == RUNNABLE)
            for f, ms in by_file.items()
        }
        whole = setup + spm * sum(runnable.values())
        if whole <= target or len(by_file) <= 1:
            items.append(
                {
                    "pkg": pkg,
                    "files": None,
                    "all_files": sorted(by_file),
                    "runnable": sum(runnable.values()),
                    "mutants": len(inv[pkg]),
                    "spm": spm,
                    "setup": setup,
                    "known": known,
                    "base": whole,
                }
            )
            continue
        file_rows = (costs["packages"].get(pkg) or {}).get("files") or {}
        for f in sorted(by_file):
            fspm = float(file_rows[f]) if file_rows.get(f, 0) > 0 else spm
            items.append(
                {
                    "pkg": pkg,
                    "files": [f],
                    "all_files": sorted(by_file),
                    "runnable": runnable[f],
                    "mutants": len(by_file[f]),
                    "spm": fspm,
                    "setup": setup,
                    "known": known,
                    "base": fspm * runnable[f],
                }
            )
    return items


def deal(items: list[dict], shards: int) -> list[list[dict]]:
    """Longest item first, each onto the shard it makes the least loaded; ties by index. Deterministic.

    A shard pays the setup of a package (build, baseline test run) once, however many of its files it holds.
    """
    loads = [0.0] * shards
    held: list[set[str]] = [set() for _ in range(shards)]
    out: list[list[dict]] = [[] for _ in range(shards)]
    for it in sorted(items, key=lambda i: (-i["base"], i["pkg"], i["files"] or [""])):

        def after(s: int, it=it) -> float:
            """The load shard s would have with this item added."""
            return (
                loads[s]
                + it["spm"] * it["runnable"]
                + (0.0 if it["pkg"] in held[s] else it["setup"])
            )

        best = min(range(shards), key=lambda s: (after(s), s))
        loads[best] = after(best)
        held[best].add(it["pkg"])
        out[best].append(it)
    return out


def shard_seconds(sh: list[dict]) -> float:
    """The predicted time of one shard: the runnable mutants of its units, and the setup of each package once."""
    return sum(i["spm"] * i["runnable"] for i in sh) + sum(
        {i["pkg"]: i["setup"] for i in sh}.values()
    )


def build_plan(inv: dict, costs: dict, budget: dict, source: dict) -> dict:
    """Seal the plan record: the smallest number of shards whose predicted longest shard fits the budget."""
    ids = sorted(m["id"] for ms in inv.values() for m in ms)
    if len(ids) != len(set(ids)):
        raise ShardError("ID_DUPLICATE", "the inventory holds a duplicated mutant id")
    items = units_of(inv, costs, budget)
    target, top = float(budget["target_seconds"]), int(budget["max_shards"])
    total = sum(
        i["base"] + (i["setup"] if i["files"] is not None else 0) for i in items
    )
    n = max(1, min(top, math.ceil(total / target))) if items else 0
    layout: list[list[dict]] = []
    # a file is never split, so no number of shards makes a shard shorter than the longest file: stop there
    floor = max((i["spm"] * i["runnable"] + i["setup"] for i in items), default=0.0)
    while items:
        layout = deal(items, n)
        if max(shard_seconds(sh) for sh in layout) <= max(target, floor) or n >= top:
            break
        n += 1
    layout = [
        sh for sh in layout if sh
    ]  # an empty shard would be a job that measures nothing
    shards = []
    for index, sh in enumerate(layout):
        units = []
        for it in sorted(sh, key=lambda i: (i["pkg"], i["files"] or [""])):
            units.append(
                {
                    "pkg": it["pkg"],
                    "files": it["files"],
                    "mutants": it["mutants"],
                    "runnable": it["runnable"],
                }
            )
        shards.append(
            {
                "index": index,
                "units": units,
                "predicted_seconds": round(shard_seconds(sh), 1),
            }
        )
    body = {
        "schema": PLAN_SCHEMA,
        "kind": PLAN_KIND,
        "id_contract": ID_CONTRACT,
        "tool": "gremlins",
        "source": source,
        "budget_digest": canonical_digest(budget),
        "costs_digest": canonical_digest(costs),
        "unknown_cost_packages": sorted({i["pkg"] for i in items if not i["known"]}),
        "ids": ids,
        "count": len(ids),
        "shards": shards,
    }
    body["state"] = "PLAN_VALID_NONEMPTY" if ids else "PLAN_VALID_EMPTY"
    body["digest"] = canonical_digest({k: v for k, v in body.items() if k != "digest"})
    return body


def load_plan(path: str) -> dict:
    """Read a plan and check it: schema, contract, digest, that its shards hold every id exactly once. Else PLAN_INVALID."""
    plan = read_json(path, "plan")
    if (
        plan.get("schema") != PLAN_SCHEMA
        or plan.get("kind") != PLAN_KIND
        or plan.get("id_contract") != ID_CONTRACT
    ):
        raise ShardError(
            "PLAN_INVALID", f"{path}: not a {PLAN_SCHEMA} {PLAN_KIND} plan"
        )
    if canonical_digest({k: v for k, v in plan.items() if k != "digest"}) != plan.get(
        "digest"
    ):
        raise ShardError(
            "PLAN_INVALID", f"{path}: the digest does not match the content"
        )
    ids = plan.get("ids")
    if (
        not isinstance(ids, list)
        or ids != sorted(set(ids))
        or plan.get("count") != len(ids)
    ):
        raise ShardError(
            "PLAN_INVALID", f"{path}: the ids are not sorted, unique and counted"
        )
    if not ids and plan.get("state") != "PLAN_VALID_EMPTY":
        raise ShardError("PLAN_INVALID", f"{path}: an empty plan has to say so")
    if not isinstance(plan.get("shards"), list) or any(
        s.get("index") != i for i, s in enumerate(plan["shards"])
    ):
        raise ShardError("PLAN_INVALID", f"{path}: the shards are not numbered from 0")
    owners = owner_map(plan)
    if sorted(owners) != ids:
        raise ShardError(
            "PLAN_INVALID",
            f"{path}: the shards do not hold the planned ids exactly once",
        )
    return plan


def owner_map(plan: dict) -> dict[str, int]:
    """{mutant id: the shard that owns it}. A shard owns a mutant by the package and file of its units.

    A package or a file held by two units is refused: ownership has to be unambiguous.
    """
    by_file: dict[tuple[str, str], int] = {}
    by_pkg: dict[str, int] = {}
    for sh in plan["shards"]:
        for u in sh["units"]:
            if u["files"] is None:
                if u["pkg"] in by_pkg:
                    raise ShardError(
                        "PLAN_INVALID", f"{u['pkg']} is held by two shards"
                    )
                by_pkg[u["pkg"]] = sh["index"]
            else:
                for f in u["files"]:
                    if (u["pkg"], f) in by_file:
                        raise ShardError(
                            "PLAN_INVALID", f"{u['pkg']} {f} is held by two shards"
                        )
                    by_file[(u["pkg"], f)] = sh["index"]
    owners: dict[str, int] = {}
    for mid in plan["ids"]:
        pkg, file = split_id(mid)
        if pkg in by_pkg and (pkg, file) in by_file:
            raise ShardError(
                "PLAN_INVALID", f"{mid} is held by a whole package and by a file unit"
            )
        owner = by_pkg.get(pkg, by_file.get((pkg, file)))
        if owner is None:
            raise ShardError("PLAN_INVALID", f"{mid} belongs to no shard")
        owners[mid] = owner
    return owners


# --------------------------------------------------------------------------- one shard


def exclusion_patterns(pkg: str, keep: list[str], all_files: list[str]) -> list[str]:
    """--exclude-files patterns that leave exactly the kept files of the package: one anchored pattern per other file."""
    # measured: gremlins matches the pattern against the path of the file relative to the package directory
    # (the `file_name` of its own output, e.g. `absence.go` or `pkgwriter/writer.go`), not against a longer path
    return ["^" + re.escape(f) + "$" for f in all_files if f not in keep]


def unit_expectation(plan: dict, unit: dict) -> list[str]:
    """The ids a unit has to select."""
    return [
        m
        for m in plan["ids"]
        if m.split("|")[0] == unit["pkg"]
        and (unit["files"] is None or m.split("|")[1] in unit["files"])
    ]


CENSUS_ENV = "CIR_CACHE_CENSUS"  # research only (CIR-01 P3): a directory; set, every unit's new build-cache entries are recorded


def cache_census(gocache: Path, known: dict | None = None) -> dict[str, list]:
    """{action id: [output id, size]} of the Go build cache under gocache, read from the go command's own `*-a` entries.

    Only regular files count (overlay whiteouts and links are skipped); an entry already in `known` is not read again.
    """
    out: dict[str, list] = {}
    if not gocache.is_dir():
        return out
    for sub in sorted(gocache.iterdir()):
        if len(sub.name) != 2 or not sub.is_dir() or sub.is_symlink():
            continue
        for f in sub.iterdir():
            if not f.name.endswith("-a"):
                continue
            action = f.name[:-2]
            if known is not None and action in known:
                out[action] = known[action]
                continue
            try:
                if f.is_symlink() or not f.is_file():
                    continue
                parts = f.read_text(encoding="ascii", errors="replace").split()
            except OSError:
                continue
            if (
                len(parts) >= 4
                and parts[0] == "v1"
                and parts[1] == action
                and parts[3].isdigit()
            ):
                out[action] = [parts[2], int(parts[3])]
    return out


def write_census(name: str, doc: dict) -> None:
    """Write one census record to $CIR_CACHE_CENSUS/<name>.json; nothing when the variable is unset."""
    d = os.environ.get(CENSUS_ENV)
    if not d:
        return
    Path(d).mkdir(parents=True, exist_ok=True)
    (Path(d) / f"{name}.json").write_text(
        json.dumps(doc, sort_keys=True), encoding="utf-8"
    )


def go_cache_dir() -> Path | None:
    """The go command's GOCACHE, or None."""
    r = subprocess.run(
        ["go", "env", "GOCACHE"], capture_output=True, text=True, check=False
    )
    return Path(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else None


def run_unit(plan: dict, index: int, unit: dict, workers: int) -> list[dict]:
    """Measure one unit. Before anything is run, a dry run has to select exactly the planned mutants of the unit."""
    expected = unit_expectation(plan, unit)
    all_files = sorted(
        {m.split("|")[1] for m in plan["ids"] if m.split("|")[0] == unit["pkg"]}
    )
    excluded = (
        []
        if unit["files"] is None
        else exclusion_patterns(unit["pkg"], unit["files"], all_files)
    )
    tag = f"shard {index} {unit['pkg']}" + (
        f" {','.join(unit['files'])}" if unit["files"] else ""
    )
    listed = sorted(m["id"] for m in measure(unit["pkg"], excluded, True, 1))
    if listed != expected:
        raise ShardError(
            "SELECTION_MISMATCH",
            f"{unit['pkg']}: the exclusion selects {len(listed)} mutants, the plan {len(expected)}",
        )
    log(tag, f"selection proven: {len(expected)} planned mutants; measuring")
    started = time.monotonic()
    muts = measure(unit["pkg"], excluded, False, workers, tag)
    if (
        sum(1 for m in muts if m["status"] == "TIMED OUT") > max(3, 0.2 * len(muts))
        and workers > 1
    ):
        log(tag, "timed-out mutants dominate; repeating with one worker")
        muts = measure(
            unit["pkg"], excluded, False, 1, tag
        )  # more workers than the machine serves slow the tests down
    counts = {st: sum(1 for m in muts if m["status"] == st) for st in VERDICTS}
    log(
        tag,
        f"unit done in {time.monotonic() - started:.0f} s: "
        + ", ".join(f"{k} {v}" for k, v in counts.items() if v),
    )
    return muts


def run_shard(plan: dict, index: int, workers: int) -> dict:
    """Measure shard `index` and return its report (mutation-shard-report/2). A failed unit makes a report with an error."""
    if not 0 <= index < len(plan["shards"]):
        raise ShardError("SHARD_RANGE", f"shard {index} of {len(plan['shards'])}")
    report = {
        "schema": REPORT_SCHEMA,
        "plan_digest": plan["digest"],
        "shard": index,
        "shards": len(plan["shards"]),
        "mutants": [],
        "units": [],
        "error": None,
    }
    started = time.monotonic()
    log(
        f"shard {index}",
        f"start: {len(plan['shards'][index]['units'])} units, predicted {plan['shards'][index]['predicted_seconds']} s",
    )
    gocache = go_cache_dir() if os.environ.get(CENSUS_ENV) else None
    known: dict[str, list] = {}
    if gocache is not None:
        tc = time.monotonic()
        known = cache_census(gocache)
        write_census(
            f"s{index}-lower",
            {
                "shard": index,
                "gocache": str(gocache),
                "entries": known,
                "census_seconds": round(time.monotonic() - tc, 3),
            },
        )
    try:
        for n, unit in enumerate(plan["shards"][index]["units"]):
            t0 = time.monotonic()
            muts = run_unit(plan, index, unit, workers)
            if (
                gocache is not None
            ):  # the one cache of the shard: what this unit added to it
                tc = time.monotonic()
                now = cache_census(gocache, known)
                write_census(
                    f"s{index}-u{n:04d}",
                    {
                        "shard": index,
                        "unit": n,
                        "pkg": unit["pkg"],
                        "files": unit["files"],
                        "new": {a: v for a, v in now.items() if a not in known},
                        "gone": sum(1 for a in known if a not in now),
                        "census_seconds": round(time.monotonic() - tc, 3),
                    },
                )
                known = now
            report["mutants"] += [{"id": m["id"], "status": m["status"]} for m in muts]
            # the measured time of the unit: evidence for the cost table, never an input of what is measured
            report["units"].append(
                {
                    "pkg": unit["pkg"],
                    "files": unit["files"],
                    "runnable": unit["runnable"],
                    "seconds": round(time.monotonic() - t0, 1),
                }
            )
    except ShardError as exc:
        report["error"] = str(exc)
        log(f"shard {index}", f"FAILED {exc}")
    report["mutants"].sort(key=lambda m: m["id"])
    log(
        f"shard {index}",
        f"end after {time.monotonic() - started:.0f} s: {len(report['mutants'])} mutants"
        + ("" if not report["error"] else ", INCOMPLETE"),
    )
    return report


# --------------------------------------------------------------------------- verify


def load_reports(directory: str) -> list[tuple[str, dict]]:
    """Every *.json report of a directory, with its file name; no directory or no report gives an empty list."""
    d = Path(directory)
    files = sorted(d.glob("*.json")) if d.is_dir() else []
    return [(f.name, read_json(f, "shard report")) for f in files]


def verify(plan: dict, reports: list[tuple[str, dict]]) -> dict:
    """Accept the reports only if the measured mutants are the planned ones: each exactly once, in the shard that owns it.

    Returns the per-package counts {pkg: [killed, lived, not covered, timed out, not viable]}; raises ShardError otherwise.
    """
    shards = len(plan["shards"])
    seen_shards: dict[int, str] = {}
    verdicts: dict[str, str] = {}
    owners = owner_map(plan)
    for name, rep in reports:
        if rep.get("schema") != REPORT_SCHEMA:
            raise ShardError("REPORT_INVALID", f"{name}: not a {REPORT_SCHEMA}")
        if rep.get("plan_digest") != plan["digest"]:
            raise ShardError("PLAN_DIGEST_MISMATCH", f"{name}: bound to another plan")
        idx = rep.get("shard")
        if (
            not isinstance(idx, int)
            or isinstance(idx, bool)
            or not 0 <= idx < shards
            or rep.get("shards") != shards
        ):
            raise ShardError(
                "REPORT_INVALID",
                f"{name}: shard {idx!r} of {rep.get('shards')!r}, the plan has {shards}",
            )
        if idx in seen_shards:
            raise ShardError(
                "SHARD_DUPLICATE", f"shard {idx} is in {seen_shards[idx]} and in {name}"
            )
        seen_shards[idx] = name
        if rep.get("error"):
            raise ShardError("SHARD_FAILED", f"{name}: {rep['error']}")
        if not isinstance(rep.get("mutants"), list):
            raise ShardError("REPORT_INVALID", f"{name}: no mutant list")
        for m in rep["mutants"]:
            mid, status = (
                (m.get("id"), m.get("status")) if isinstance(m, dict) else (None, None)
            )
            if mid not in owners:
                raise ShardError(
                    "MUTANT_UNKNOWN", f"{name}: {mid!r} is not a planned mutant"
                )
            if owners[mid] != idx:
                raise ShardError(
                    "MUTANT_FOREIGN", f"{name}: {mid} belongs to shard {owners[mid]}"
                )
            if status not in VERDICTS:
                raise ShardError(
                    "STATUS_UNKNOWN", f"{name}: {mid} has the status {status!r}"
                )
            if mid in verdicts:
                raise ShardError("MUTANT_DUPLICATE", f"{mid} is reported twice")
            verdicts[mid] = status
    missing = sorted(set(seen_shards) ^ set(range(shards)))
    if missing:
        raise ShardError("SHARD_MISSING", f"no report of shard(s) {missing}")
    lost = [m for m in plan["ids"] if m not in verdicts]
    if lost:
        raise ShardError(
            "MUTANT_MISSING",
            f"{len(lost)} planned mutants have no verdict, the first {lost[0]}",
        )
    counts: dict[str, list[int]] = {}
    for mid, status in verdicts.items():
        row = counts.setdefault(split_id(mid)[0], [0, 0, 0, 0, 0])
        row[
            {"KILLED": 0, "LIVED": 1, NOT_COVERED: 2, "TIMED OUT": 3, "NOT VIABLE": 4}[
                status
            ]
        ] += 1
    return counts


def judge(counts: dict, baseline_path: str, out=print) -> bool:
    """The unchanged per-package judgement of scripts/gremlins_gate.py on the summed counts; True only if every package passes."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import gremlins_gate as g  # the thresholds, the ratchet and the timeout rule stay where they are

    baseline = read_json(baseline_path, "baseline").get("packages", {})
    ok = True
    for pkg in sorted(counts):
        k, lived, nc, to, _nv = counts[pkg]
        if k + lived + nc + to == 0:
            out(f"ok   {pkg}: no mutants")
            continue
        entry = baseline.get(pkg)
        eff_t, mc_t = g.thresholds(entry)
        eff, mc, problems = g.evaluate((k, lived, nc, to), eff_t, mc_t)
        line = (
            f"{pkg}: killed {k}, timed out {to}, lived {lived}, not covered {nc}; efficacy {eff:.2f} (need {eff_t}), "
            f"coverage {mc:.2f} (need {mc_t}) [{'baseline' if entry else 'default'}]"
        )
        out(
            ("FAIL " + line + " -> " + "; ".join(problems))
            if problems
            else "ok   " + line
        )
        ok = ok and not problems
    return ok


# --------------------------------------------------------------------------- costs


def costs_from_reports(
    plan: dict,
    seconds: dict[str, float],
    setup: float,
    file_seconds: dict[tuple[str, str], float] | None = None,
) -> dict:
    """A cost table from the measured seconds a package took in a verified run: (seconds - setup) per runnable mutant.

    The setup (build, the dry run that proves the selection, the baseline test run) is a constant of the budget, paid once
    per package in a shard. A package without runnable mutants has no row: it costs the budget's default. A package that
    was run file by file also gets a `files` row per file (its own seconds per runnable mutant): the files of one package
    differ by a factor of several, so the package average would misplace them.
    """
    runnable: dict[str, int] = {}
    for u in (u for sh in plan["shards"] for u in sh["units"]):
        runnable[u["pkg"]] = runnable.get(u["pkg"], 0) + u["runnable"]
    table: dict[str, dict[str, Any]] = {}
    for pkg, secs in sorted(seconds.items()):
        if runnable.get(pkg):
            table[pkg] = {
                "seconds_per_mutant": round(
                    max((secs - setup) / runnable[pkg], MIN_SECONDS_PER_MUTANT), 3
                ),
                "setup_seconds": setup,
                "measured_seconds": round(secs, 1),
                "runnable": runnable[pkg],
            }
    file_runnable: dict[tuple[str, str], int] = {}
    for u in (u for sh in plan["shards"] for u in sh["units"]):
        if u.get("files") and len(u["files"]) == 1:
            file_runnable[(u["pkg"], u["files"][0])] = u["runnable"]
    for (pkg, f), secs in sorted((file_seconds or {}).items()):
        if pkg in table and file_runnable.get((pkg, f)):
            table[pkg].setdefault("files", {})[f] = round(
                max((secs - setup) / file_runnable[(pkg, f)], MIN_SECONDS_PER_MUTANT), 3
            )
    return {"schema": COSTS_SCHEMA, "packages": table}


# --------------------------------------------------------------------------- command line


def write_json(path: str, doc: dict) -> None:
    """Write a JSON document, sorted and indented, with a final newline."""
    Path(path).write_text(
        json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )


def cmd_plan(a: argparse.Namespace) -> int:
    """`plan`: inventory the packages, deal the shards, write the sealed plan; print the matrix."""
    inv = inventory([p for p in a.pkgs if p], a.jobs)
    plan = build_plan(
        inv, load_costs(a.costs), load_budget(a.budget), {"planner": a.source}
    )
    write_json(a.out, plan)
    print(
        f"plan {plan['state']}: {plan['count']} mutants, {len(plan['shards'])} shards, digest {plan['digest']}"
    )
    for sh in plan["shards"]:
        print(
            f"  shard {sh['index']}: {sum(u['runnable'] for u in sh['units'])} runnable, predicted {sh['predicted_seconds']} s"
        )
    if plan["unknown_cost_packages"]:
        print(
            "  without a measured cost (the budget default is used): "
            + ", ".join(plan["unknown_cost_packages"])
        )
    if a.github_output:
        with open(a.github_output, "a", encoding="utf-8") as fh:
            fh.write(
                f"go_shards={json.dumps(list(range(len(plan['shards']))))}\ngo_shard_count={len(plan['shards'])}\n"
                f"go_plan_digest={plan['digest']}\n"
            )
    return 0


def load_bound_plan(path: str, expect_digest: str | None) -> dict:
    """Load a plan; if the plan job published a digest, the plan file has to carry exactly that one."""
    plan = load_plan(path)
    if expect_digest and plan["digest"] != expect_digest:
        raise ShardError(
            "PLAN_DIGEST_MISMATCH",
            f"the plan file has {plan['digest']}, the plan job published {expect_digest}",
        )
    return plan


def cmd_run(a: argparse.Namespace) -> int:
    """`run`: measure one shard of a plan and write its report; exit non-zero if the shard could not be measured."""
    plan = load_bound_plan(a.plan, a.expect_digest)
    rep = run_shard(plan, a.shard, a.workers)
    write_json(a.out, rep)
    print(
        f"shard {a.shard}/{len(plan['shards'])}: {len(rep['mutants'])} mutants"
        + (f"; {rep['error']}" if rep["error"] else "")
    )
    return 1 if rep["error"] else 0


def cmd_verify(a: argparse.Namespace) -> int:
    """`verify`: planned = measured, then the per-package judgement; 0 only if both hold."""
    plan = load_bound_plan(a.plan, a.expect_digest)
    if a.budget and canonical_digest(load_budget(a.budget)) != plan["budget_digest"]:
        raise ShardError(
            "BUDGET_STALE",
            "the plan was cut with another budget than the committed one",
        )
    if a.costs and canonical_digest(load_costs(a.costs)) != plan["costs_digest"]:
        raise ShardError(
            "COSTS_STALE",
            "the plan was cut with another cost table than the committed one",
        )
    counts = verify(plan, load_reports(a.reports))
    print(
        f"planned = measured: {plan['count']} mutants in {len(plan['shards'])} shards, plan {plan['digest']}"
    )
    return 0 if judge(counts, a.baseline) else 1


def file_partition_proof(pkg: str, listing: list[dict]) -> dict:
    """Prove, for one package, that cutting it by file selects exactly the mutants of the whole listing.

    For every file of the package a dry run with the other files excluded must list that file's mutants (same ids, same
    covered / not covered status) and nothing else; the files together must be the whole listing, with no mutant twice.
    """
    files = sorted({m["file"] for m in listing})
    whole = {m["id"]: m["status"] for m in listing}
    seen: dict[str, str] = {}
    problems = []
    for f in files:
        part = measure(pkg, exclusion_patterns(pkg, [f], files), True, 1)
        want = {m["id"]: m["status"] for m in listing if m["file"] == f}
        got = {m["id"]: m["status"] for m in part}
        if got != want:
            problems.append(f"{f}: selected {len(got)}, expected {len(want)}")
        for mid, st in got.items():
            if mid in seen:
                problems.append(f"{mid} selected by two files")
            seen[mid] = st
    if seen != whole:
        problems.append(
            f"the files together hold {len(seen)} mutants, the whole package {len(whole)}"
        )
    return {
        "pkg": pkg,
        "files": len(files),
        "mutants": len(whole),
        "ok": not problems,
        "problems": problems,
    }


def cmd_equiv(a: argparse.Namespace) -> int:
    """`equiv`: the file-partition proof for every given package (the whole inventory); 0 only if every package holds."""
    inv = inventory(a.pkgs, a.jobs)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.jobs)) as pool:
        rows = list(pool.map(lambda p: file_partition_proof(p, inv[p]), sorted(inv)))
    for r in rows:
        print(
            ("ok   " if r["ok"] else "FAIL ")
            + f"{r['pkg']}: {r['files']} files, {r['mutants']} mutants"
            + ("" if r["ok"] else " -> " + "; ".join(r["problems"])),
            flush=True,
        )
    write_json(
        a.out,
        {
            "schema": "file-partition-proof/1",
            "packages": rows,
            "mutants": sum(r["mutants"] for r in rows),
            "ok": all(r["ok"] for r in rows),
        },
    )
    return 0 if all(r["ok"] for r in rows) else 1


def cmd_costs(a: argparse.Namespace) -> int:
    """`costs`: write a cost table from the measured seconds of the units of a verified run (evidence, not an input of scope)."""
    plan = load_plan(a.plan)
    reports = load_reports(a.reports)
    verify(plan, reports)  # a table is made only from a run that is proven complete
    seconds: dict[str, float] = {}
    file_seconds: dict[tuple[str, str], float] = {}
    for _, rep in reports:
        for u in rep.get("units", []):
            seconds[u["pkg"]] = seconds.get(u["pkg"], 0.0) + float(u["seconds"])
            if u.get("files") and len(u["files"]) == 1:
                file_seconds[(u["pkg"], u["files"][0])] = float(u["seconds"])
    write_json(
        a.out,
        costs_from_reports(
            plan,
            seconds,
            float(load_budget(a.budget)["default_setup_seconds"]),
            file_seconds,
        ),
    )
    print(f"cost table of {len(seconds)} packages from the plan {plan['digest']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Command line entry; a refusal prints its code and exits 2, so a gap is never read as a pass."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--pkgs", nargs="*", default=[])
    p.add_argument("--budget", default="scripts/shard_budget.json")
    p.add_argument("--costs", default="scripts/mutation-costs.json")
    p.add_argument("--source", default="mutation_plan.py")
    p.add_argument("--jobs", type=int, default=4, help="packages listed at a time")
    p.add_argument("--out", required=True)
    p.add_argument("--github-output")
    p.set_defaults(fn=cmd_plan)
    p = sub.add_parser("run")
    p.add_argument("--plan", required=True)
    p.add_argument("--shard", type=int, required=True)
    p.add_argument("--workers", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    p.add_argument("--expect-digest", help="the digest the plan job published")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("verify")
    p.add_argument("--plan", required=True)
    p.add_argument("--reports", required=True)
    p.add_argument("--baseline", default=DEFAULT_BASELINE)
    p.add_argument("--expect-digest", help="the digest the plan job published")
    p.add_argument(
        "--budget", help="the committed budget: the plan has to have been cut with it"
    )
    p.add_argument(
        "--costs",
        help="the committed cost table: the plan has to have been cut with it",
    )
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("equiv")
    p.add_argument("--pkgs", nargs="+", required=True)
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_equiv)
    p = sub.add_parser("costs")
    p.add_argument("--plan", required=True)
    p.add_argument("--reports", required=True)
    p.add_argument("--budget", default="scripts/shard_budget.json")
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_costs)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except ShardError as exc:
        print(f"REFUSED {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
