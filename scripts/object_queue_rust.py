#!/usr/bin/env python3
"""CIR-01 P3: the object queue for Rust (cargo-mutants) — the catalogue and the task set.

The queue itself (records, batches, fencing, exactly-once acceptance, finalize) is object_queue.py, unchanged; Rust
differs in two places only: this task set builder and the executor (objmutexec_rust.py).

  catalogue   `cargo mutants --workspace --list --json` (the repository's .cargo/mutants.toml applies); a mutant's
              id is a 64-hex digest of its listing entry (rust-mutant-id/1), the same on every worker of the tree.
  objects     object_model.py's object-id/1 for Rust (rust:<demangled path>) from `cargo llvm-cov --json`, joined
              to the listing by object_model.rust_mutant_object (the rule of the evidence record); a mutant the model
              does not attribute is a group of its file, as in Go. No second object registry.
  task set    object_queue.taskset_body: the same grouping, splitting and bundling as Go's.

Usage:
  object_queue_rust.py tasks --rust-list L.json --llvm-cov C.json --root . --prefix "$PWD/" --costs costs.json
                             --tools tools.json --jobs 1 --out taskset.json --catalogue-out catalogue.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import mutation_pool as mp  # noqa: E402
import object_model  # noqa: E402
import object_mutation as om  # noqa: E402
import object_queue as oq  # noqa: E402

ID_CONTRACT = "rust-mutant-id/1"


def mutant_id(m: dict) -> str:
    """rust-mutant-id/1: sha256 over the listing entry's package, file, span, genre, replacement and name."""
    body = [
        ID_CONTRACT,
        m.get("package"),
        m.get("file"),
        m.get("span"),
        m.get("genre"),
        m.get("replacement"),
        m.get("name"),
    ]
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def catalogue(listing: list[dict]) -> list[dict]:
    """The listing as catalogue entries: id, path, package, line, name, function; start_byte orders a cut object's
    mutants in source order, and with end_byte bounds it for the report (line x 100000 + column, not a byte offset:
    cargo-mutants gives none)."""
    if not isinstance(listing, list) or not listing:
        raise mp.PoolError("CATALOGUE", "an empty or malformed cargo-mutants listing")
    out = []
    for m in listing:
        start, end = m["span"]["start"], m["span"]["end"]
        out.append(
            {
                "id": mutant_id(m),
                "path": m["file"],
                "package": m.get("package", ""),
                "line": start["line"],
                "column": start["column"],
                "start_byte": start["line"] * 100_000 + start["column"],
                "end_byte": end["line"] * 100_000 + end["column"],
                "rule": m.get("genre"),
                "name": m["name"],
                "function": (m.get("function") or {}).get("function_name"),
            }
        )
    ids = [m["id"] for m in out]
    if len(set(ids)) != len(ids):
        raise mp.PoolError("CATALOGUE", "two listing entries with one id")
    return out


def catalogue_doc(listing: list[dict]) -> dict:
    """The catalogue document finalize reads (object_queue.finalize: its digest is the task set's)."""
    return {"document_type": "cargo-mutants/catalog", "mutants": catalogue(listing)}


def catalogue_digest(listing: list[dict]) -> str:
    """The digest of the catalogue entries (what the tasks, the prepared sessions and finalize are bound to)."""
    return om.digest(catalogue(listing))


def owners(listing: list[dict], objects: list[dict]) -> dict[str, str | None]:
    """{mutant id: object-id/1 or None} by object_model.rust_mutant_object."""
    by_file: dict[str, list[dict]] = {}
    for o in objects:
        by_file.setdefault(o["file"], []).append(o)
    out: dict[str, str | None] = {}
    for m in listing:
        how, cand = object_model.rust_mutant_object(by_file, m)
        out[mutant_id(m)] = cand[0]["id"] if how == "mapped" else None
    return out


def objects_from_llvm(llvm: dict, root: str, prefix: str) -> list[dict]:
    """object_model's Rust objects of a `cargo llvm-cov --json` export (demangled with c++filt, as `build` does)."""
    syms = sorted({f["name"] for f in llvm["data"][0]["functions"]})
    names, _ = object_model.demangle(syms)
    objs, _ = object_model.rust_objects(llvm, names, root, None, None, prefix=prefix)
    return objs


def read_in_diff(path: str) -> list[dict]:
    """The `cargo mutants --list --json --in-diff` listing. cargo-mutants 27.1.0 prints nothing at all (exit 0, "No
    mutants to filter") when the diff reaches no mutant, so an empty file is the empty listing; a failed listing is
    caught by its exit status in the workflow, never read as empty here."""
    text = open(path, encoding="utf-8").read()
    if not text.strip():
        return []
    listing = json.loads(text)
    if not isinstance(listing, list):
        raise mp.PoolError("SELECTION", "the --in-diff listing is not a list")
    return listing


def read_plan_output(path: str) -> dict[str, str]:
    """The key=value lines mutation_plan.py writes to GITHUB_OUTPUT (rust, rust_full, full_reasons, ...)."""
    out: dict[str, str] = {}
    for line in open(path, encoding="utf-8"):
        k, sep, v = line.rstrip("\n").partition("=")
        if sep:
            out[k] = v
    return out


def diff_selection(
    base: str, head: str, plan: dict[str, str], in_diff: list[dict] | None
) -> dict:
    """rust-diff-selection/1: what mutation-pr measures for this change, unchanged. mutation_plan.py decides whether
    Rust is measured (rust) and whether it is narrowed (rust_full false: `cargo mutants --in-diff`, the given listing);
    on its escalations (dependencies, configuration, a changed #[cfg(test)] region) every mutant is selected.
    """
    if plan.get("rust") not in ("true", "false") or plan.get("rust_full") not in (
        "true",
        "false",
        "",
        None,
    ):
        raise mp.PoolError("SELECTION", f"not a mutation_plan output: {plan}")
    rust, full = plan["rust"] == "true", plan.get("rust_full") == "true"
    if rust and not full and in_diff is None:
        raise mp.PoolError(
            "SELECTION", "a narrowed selection needs the --in-diff listing"
        )
    return {
        "schema": "rust-diff-selection/1",
        "base": base,
        "head": head,
        "rust": rust,
        "full": full,
        "reasons": plan.get("full_reasons", ""),
        "ids": (
            sorted(mutant_id(m) for m in in_diff)
            if rust and not full and in_diff
            else []
        ),
    }


def selected(muts: list[dict], selection: dict | None) -> list[dict]:
    """The catalogue entries a selection measures: all without one or on escalation, none when Rust is not measured,
    else the --in-diff mutants (each must be in the full listing: both are listings of the same head).
    """
    if selection is None or (selection["rust"] and selection["full"]):
        return muts
    if not selection["rust"]:
        return []
    ids = set(selection["ids"])
    missing = ids - {m["id"] for m in muts}
    if missing:
        raise mp.PoolError(
            "SELECTION", f"{len(missing)} --in-diff mutant(s) not in the full listing"
        )
    return [m for m in muts if m["id"] in ids]


def make_rust_tasks(
    listing: list[dict],
    objects: list[dict],
    cost: dict,
    tree: str,
    tools: dict,
    jobs: int,
    min_task_seconds: float,
    max_task_seconds: float = float("inf"),
    selection: dict | None = None,
) -> dict:
    """The task set of a Rust workspace (object_queue's schema: finalize, the worker and the report are the same).
    With a selection (diff mode) the tasks hold the selected mutants; the catalogue stays the full listing, which
    every prepared session holds, as in the Go diff mode."""
    muts = catalogue(listing)
    body = oq.taskset_body(
        muts,
        selected(muts, selection),
        owners(listing, objects),
        catalogue_digest(listing),
        cost,
        tree,
        tools,
        jobs,
        min_task_seconds,
        max_task_seconds,
    )
    if selection is not None:
        body["selected_ids"] = sorted(i for t in body["tasks"] for i in t["expected"])
        body["selection"] = {
            k: selection[k] for k in ("base", "head", "rust", "full", "reasons")
        } | {"digest": om.digest(selection)}
    return {**body, "plan_digest": mp.digest(body)}


def main(argv: list[str] | None = None) -> int:
    """CLI: tasks."""
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tasks")
    t.add_argument("--rust-list", required=True)
    t.add_argument("--llvm-cov", required=True)
    t.add_argument("--root", default=".")
    t.add_argument("--prefix", default="")
    t.add_argument("--costs", required=True)
    t.add_argument("--tools", required=True)
    t.add_argument("--jobs", type=int, default=1)
    t.add_argument("--min-task-seconds", type=float, default=30.0)
    t.add_argument("--max-task-seconds", type=float, default=float("inf"))
    t.add_argument("--out", required=True)
    t.add_argument("--catalogue-out", required=True)
    # diff mode: mutation_plan.py's output and, when it narrows, the --in-diff listing
    t.add_argument("--plan-output")
    t.add_argument("--in-diff-list")
    t.add_argument("--base", default="")
    t.add_argument("--head", default="")
    # how many workers (object_queue.worker_plan): the same rule and outputs as the Go task set
    t.add_argument("--max-workers", type=int, default=4)
    t.add_argument("--worker-seconds", type=float, default=0.0)
    t.add_argument("--max-seconds", type=float, default=0.0)
    t.add_argument("--isolation", choices=("process", "sandbox"), default="process")
    t.add_argument("--decision")
    t.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT"))
    a = ap.parse_args(argv)
    try:
        listing = json.load(open(a.rust_list))
        objs = objects_from_llvm(json.load(open(a.llvm_cov)), a.root, a.prefix)
        tree = oq.tree_of(a.root)  # what the worker compares with its own checkout
        sel = (
            diff_selection(
                a.base,
                a.head,
                read_plan_output(a.plan_output),
                read_in_diff(a.in_diff_list) if a.in_diff_list else None,
            )
            if a.plan_output
            else None
        )
        ts = make_rust_tasks(
            listing,
            objs,
            json.load(open(a.costs)),
            tree,
            json.load(open(a.tools)),
            a.jobs,
            a.min_task_seconds,
            a.max_task_seconds,
            sel,
        )
        ts = oq.with_isolation(ts, a.isolation)
    except (mp.PoolError, object_model.ModelError) as e:
        print(f"REFUSED {e}", file=sys.stderr)
        return 2
    json.dump(ts, open(a.out, "w"), indent=1, sort_keys=True)
    json.dump(catalogue_doc(listing), open(a.catalogue_out, "w"), sort_keys=True)
    if a.github_output:
        oq.worker_plan(
            ts,
            a.max_workers,
            a.worker_seconds,
            a.decision,
            a.github_output,
            a.max_seconds,
        )
    owned = sum(1 for t_ in ts["tasks"] for o in t_["objects"] if o.startswith("rust:"))
    if sel is not None:
        print(
            f"diff: rust={sel['rust']} full={sel['full']} ({sel['reasons'] or 'narrowed by --in-diff'}),"
            f" {len(ts['selected_ids'])} of {len(ts['catalogue_ids'])} mutants selected"
        )
    print(
        f"{len(ts['catalogue_ids'])} mutants, {len(ts['tasks'])} tasks, {owned} objects attributed,"
        f" predicted {sum(t_['cost'] for t_ in ts['tasks']):.0f} s"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
