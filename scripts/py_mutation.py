#!/usr/bin/env python3
"""A small mutation tester for the Python gate scripts: does the test suite turn red when the code is changed?

Gremlins and cargo-mutants do not read Python, and the shard planner, executor and verifier (scripts/go_shards.py) are
the code that proves nothing was lost, so they are mutated here: every comparison, boolean operator, `not`, constant,
arithmetic operator and `raise` of the chosen functions is changed once, the tests of the module are run against that
one change in a temporary copy, and a change that the tests do not notice is a survivor. The product files are never
written. The exit status is 0 only if no mutant survived (or each survivor is listed in --accept with its reason).

usage: py_mutation.py --module scripts/go_shards.py --tests tests/test_tools/test_go_shards.py
                      [--functions NAME ...] [--workers N] [--report FILE] [--accept FILE]
"""

import argparse
import ast
import concurrent.futures
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SWAPS = {
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}
ARITH = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Div, ast.Div: ast.Mult}


def sites(tree: ast.AST, functions: set[str] | None) -> list[tuple[str, int, Any, str]]:
    """Every mutation site as (function, index, node, what it becomes), in the order of the source."""
    found: list[tuple[str, int, Any, str]] = []
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        if functions and fn.name not in functions:
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Compare):
                for i, op in enumerate(node.ops):
                    if type(op) in SWAPS:
                        found.append(
                            (
                                fn.name,
                                node.lineno,
                                node,
                                f"cmp{i}:{type(op).__name__}->{SWAPS[type(op)].__name__}",
                            )
                        )
            elif isinstance(node, ast.BoolOp):
                found.append((fn.name, node.lineno, node, "boolop"))
            elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
                found.append((fn.name, node.lineno, node, "not-removed"))
            elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
                found.append((fn.name, node.lineno, node, f"bool->{not node.value}"))
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, int)
                and not isinstance(node.value, bool)
            ):
                found.append(
                    (fn.name, node.lineno, node, f"int {node.value}->{node.value + 1}")
                )
            elif isinstance(node, ast.BinOp) and type(node.op) in ARITH:
                found.append(
                    (fn.name, node.lineno, node, f"arith:{type(node.op).__name__}")
                )
            elif isinstance(node, ast.Raise):
                found.append((fn.name, node.lineno, node, "raise-removed"))
    return found


def apply(node: Any, what: str) -> None:
    """Change the node in place the way `what` says."""
    if what.startswith("cmp"):
        i = int(what[3 : what.index(":")])
        node.ops[i] = SWAPS[type(node.ops[i])]()
    elif what == "boolop":
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
    elif what.startswith("bool->"):
        node.value = what.endswith("True")
    elif what.startswith("int "):
        node.value = node.value + 1
    elif what.startswith("arith:"):
        node.op = ARITH[type(node.op)]()


def mutate_source(
    source: str, functions: set[str] | None, index: int
) -> tuple[str, str]:
    """The source with the index-th site mutated, and its description."""
    tree = ast.parse(source)
    site = sites(tree, functions)[index]
    fn, line, node, what = site
    if what == "raise-removed":
        for parent in ast.walk(tree):
            for field in ("body", "orelse", "finalbody"):
                body = getattr(parent, field, None)
                if isinstance(body, list) and node in body:
                    body[body.index(node)] = ast.Pass()
    elif what == "not-removed":
        for parent in ast.walk(tree):
            for field, value in ast.iter_fields(parent):
                if value is node:
                    setattr(parent, field, node.operand)
                elif isinstance(value, list) and node in value:
                    value[value.index(node)] = node.operand
    else:
        apply(node, what)
    return ast.unparse(ast.fix_missing_locations(tree)), f"{fn}:{line} {what}"


def run_one(job: tuple[str, str, str, str, int, list[str] | None, str]) -> dict:
    """Run the tests against one mutant in its own temporary copy of the tree; the result row.

    The source is the snapshot taken when the run started, so that an edit of the file during the run cannot shift the sites.
    """
    module, tests, root, workdir, index, functions, source = job
    mutated, desc = mutate_source(source, set(functions) if functions else None, index)
    tmp = Path(tempfile.mkdtemp(prefix="pymut-", dir=workdir))
    try:
        for rel in (module, "scripts/gremlins_gate.py", tests):
            dst = tmp / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(Path(root, rel), dst)
        (tmp / module).write_text(mutated, encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                tests,
                "-x",
                "-q",
                "--no-cov",
                "-o",
                "addopts=",
                "-p",
                "no:cacheprovider",
            ],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
        return {"index": index, "mutant": desc, "killed": proc.returncode != 0}
    except subprocess.TimeoutExpired:
        return {"index": index, "mutant": desc, "killed": True, "note": "timed out"}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    """Run every mutant; print the survivors; 0 only if none is left unaccepted."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--module", required=True)
    ap.add_argument("--tests", required=True)
    ap.add_argument("--functions", nargs="*")
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--report")
    ap.add_argument(
        "--accept",
        help="JSON {mutant description: reason} of survivors that were judged equivalent",
    )
    ap.add_argument("--root", default=".")
    a = ap.parse_args()
    root = str(Path(a.root).resolve())
    snapshot = Path(root, a.module).read_text(encoding="utf-8")
    total = len(sites(ast.parse(snapshot), set(a.functions) if a.functions else None))
    accepted = json.loads(Path(a.accept).read_text()) if a.accept else {}
    with tempfile.TemporaryDirectory() as workdir:
        jobs = [
            (a.module, a.tests, root, workdir, i, a.functions, snapshot)
            for i in range(total)
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
            rows = []
            for row in pool.map(run_one, jobs):
                rows.append(row)
                print(
                    f"{'killed  ' if row['killed'] else 'SURVIVED'} {row['mutant']}",
                    flush=True,
                )
    survivors = [r for r in rows if not r["killed"]]
    unaccepted = [r for r in survivors if r["mutant"] not in accepted]
    print(
        f"mutants {len(rows)}, killed {len(rows) - len(survivors)}, survived {len(survivors)}, unaccepted {len(unaccepted)}"
    )
    if a.report:
        Path(a.report).write_text(
            json.dumps({"module": a.module, "total": len(rows), "rows": rows}, indent=1)
            + "\n"
        )
    return 1 if unaccepted else 0


if __name__ == "__main__":
    sys.exit(main())
