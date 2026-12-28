#!/usr/bin/env python3
"""CIR-01 (research fork): the diff mode of the object queue: which objects a change reaches.

mutation-pr (scripts/mutation_plan.py) selects whole Go packages from a diff. The object queue measures objects, so
the same diff can select less: the objects whose lines changed. This module narrows mutation_plan's selection; it
never widens it, and it reuses its rules unchanged (the changed files, the escalation to every package, the package
of a test or testdata change).

Per package mutation_plan selected:

* the whole package when the change can reach every object of it:
  - a file under testdata/ changed (any test may read it);
  - a file was deleted, or a file is not parseable on one side;
  - a line outside every function changed that is not an import, a blank line or a plain comment
    (a const, a var, a type, a `package` clause, a `//go:` directive, a build constraint);
  - a function that existed at the base is gone at the head (what called it changed, but an init or a method
    that satisfied an interface may leave no other trace);
* otherwise the objects (object-id/1, the identity of the queue) whose span holds a changed line, on either side
  of the diff: at the head the changed lines, at the base the removed ones;
* and for a changed test FUNCTION (Test*, Fuzz*, Example*), its name: the plan resolves it through the covering
  map of the prepared session to the objects of this package whose mutants it covers (selected_mutants);
* a changed test HELPER stands for the test functions that reach it by name, transitively (tests_reaching);
  the whole package when a package-level declaration of the tests names it, or TestMain or an init changes or
  reaches it. A deleted test or a testdata change still reaches the whole package.

On escalation (go_full: dependencies, build or mutation configuration, the gate logic) every package of the root
module is selected, as in mutation-pr.

Output (object-diff-selection/1): full, reasons, packages {dir: why}, objects {object-id: why}, tests {dir: [test
function names]}, include (the go-mutants include patterns of every package that holds a selected object or is selected whole).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mutation_plan as mplan  # noqa: E402  (unchanged: changed_files, full_reasons, go_packages, go_source_dirs)
import object_mutation as om  # noqa: E402  (file_objects: object-id/1 of an inventory file)

SCHEMA = "object-diff-selection/1"
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
# a comment line that still changes the build: a constraint or a compiler directive
DIRECTIVE = re.compile(r"^\s*//(go:|\s*\+build)")


def git(*args: str, root: str = ".") -> str:
    """The output of a git command in root."""
    return subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    ).stdout


def show(rev: str, path: str, root: str = ".") -> str | None:
    """The file at rev, None when it does not exist there."""
    r = subprocess.run(
        ["git", "show", f"{rev}:{path}"], cwd=root, capture_output=True, text=True
    )
    return r.stdout if r.returncode == 0 else None


def hunks(
    base: str, head: str, path: str, root: str = "."
) -> list[tuple[int, int, int, int]]:
    """(old start, old length, new start, new length) of every hunk of one file, without context."""
    out = git("diff", "-U0", "--no-renames", f"{base}...{head}", "--", path, root=root)
    res = []
    for line in out.splitlines():
        m = HUNK.match(line)
        if m:
            a, b, c, d = m.groups()
            res.append((int(a), int(b or 1), int(c), int(d or 1)))
    return res


def added_only(hs: list[tuple[int, int, int, int]]) -> set[int]:
    """The head lines of the hunks that only add (nothing removed there): a new file, a new declaration, a new field.

    Outside every function such a line cannot change what existing code does: whatever starts to use it is a changed
    line of its own (an object, or a modified declaration). A modified or removed declaration still reaches the
    package. (A new var whose initializer has a side effect is the known gap of this rule.)
    """
    return {n for _, b, c, d in hs if b == 0 and d for n in range(c, c + d)}


def changed_lines(hs: list[tuple[int, int, int, int]]) -> tuple[set[int], set[int]]:
    """The removed lines (base numbering) and the added lines (head numbering) of the hunks.

    Each side is judged by its own lines: a deletion inside a function is a removed line of that function at the
    base, an addition a new line of it at the head; the unchanged neighbours of a gap are not part of the change.
    """
    old: set[int] = set()
    new: set[int] = set()
    for a, b, c, d in hs:
        old.update(range(a, a + b))
        new.update(range(c, c + d))
    return old, new


def inventory(objinventory: str, files: dict[str, str]) -> dict[str, dict]:
    """objinventory -decls over {relative path: source}, written under a temporary root; {path: file dump}."""
    if not files:
        return {}
    with tempfile.TemporaryDirectory() as tmp:
        for rel, text in files.items():
            p = Path(tmp, rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        r = subprocess.run(
            [objinventory, "-decls", *sorted(files)],
            cwd=tmp,
            capture_output=True,
            text=True,
        )
    if r.returncode not in (
        0,
        1,
    ):  # 1: a file does not parse; it is in the output with its error
        raise om.Refused(
            "INVENTORY", r.stderr.strip() or f"objinventory exited {r.returncode}"
        )
    return {f["file"]: f for f in json.loads(r.stdout)["files"]}


def inside(line: int, spans: list[tuple[int, int]]) -> bool:
    """Whether a line lies in one of the (first, last) line spans."""
    return any(a <= line <= b for a, b in spans)


def reach(
    text: str,
    lines: set[int],
    fdump: dict,
    module: str,
    free: frozenset[int] = frozenset(),
) -> tuple[set[str], str | None]:
    """The objects of one side of one file that the lines reach, and why the whole package is reached (or None)."""
    if fdump.get("error"):
        return set(), f"does not parse: {fdump['error']}"
    objs = [(oid, s[0], e[0]) for oid, s, e in om.file_objects(fdump, module)]
    imports = [
        (d["start"]["line"], d["end"]["line"])
        for d in fdump.get("decls", [])
        if d["kind"] == "import"
    ]
    src = text.splitlines()
    hit: set[str] = set()
    for n in sorted(lines):
        owners = {oid for oid, a, b in objs if a <= n <= b}
        if owners:
            hit |= owners
            continue
        if n < 1 or n > len(src) or inside(n, imports):
            continue
        s = src[n - 1].strip()
        if not s or (s.startswith("//") and not DIRECTIVE.match(s)):
            continue
        if n in free and not DIRECTIVE.match(s):
            continue
        return hit, f"line {n} outside every function: {s[:60]}"
    return hit, None


TEST_FUNC = re.compile(r"^(Test|Fuzz|Example)([A-Z0-9_]|$)")


def package_reach(
    base: str, head: str, fs: list[str], module: str, objinventory: str, root: str
) -> tuple[str | None, dict[str, str], set[str]]:
    """For the changed files of one package: why the whole package is reached (or None), else the objects its
    source changes reach and the names of the test functions its test changes reach.

    A changed test function is resolved later, through the covering map of the prepared session (the objects whose
    mutants it covers); a changed test helper, a deleted test, a testdata file, a deleted file or a line outside every
    function reaches the whole package.
    """
    for f in fs:
        if "/testdata/" in f"/{f}":
            return f"{f}: testdata changed", {}, set()
    texts = {f: (show(base, f, root), show(head, f, root)) for f in fs}
    for f, (_, h) in texts.items():
        if h is None:
            return f"{f}: deleted", {}, set()
    inv_old = inventory(
        objinventory, {f: o for f, (o, _) in texts.items() if o is not None}
    )
    inv_new = inventory(objinventory, {f: h for f, (_, h) in texts.items() if h})
    reached: dict[str, str] = {}
    tests: set[str] = set()
    helpers: set[str] = set()
    for f, (o, h) in texts.items():
        assert h is not None
        hs = hunks(base, head, f, root)
        old, new = changed_lines(hs)
        hit, pkg_why = reach(h, new, inv_new[f], module, frozenset(added_only(hs)))
        if pkg_why is None and o is not None:
            gone, pkg_why = reach(o, old, inv_old[f], module)
            now = {oid for oid, _, _ in om.file_objects(inv_new[f], module)}
            lost = sorted(gone - now)
            if pkg_why is None and lost:
                pkg_why = f"{lost[0]} is gone"
            hit |= gone & now
        if pkg_why:
            return f"{f}: {pkg_why}", {}, set()
        if f.endswith("_test.go"):
            names = {
                oid: fn
                for (oid, _, _), fn in zip(
                    om.file_objects(inv_new[f], module), inv_new[f]["funcs"]
                )
            }
            for oid in sorted(hit):
                fn = names[oid]
                if fn["kind"] == "init" or fn["name"] == "TestMain":
                    return (
                        f"{f}: {fn['name']} changed (it runs for every test)",
                        {},
                        set(),
                    )
                if fn["kind"] == "func" and TEST_FUNC.match(fn["name"]):
                    tests.add(fn["name"])
                else:
                    helpers.add(fn["name"])
            continue
        for oid in hit:
            reached[oid] = f"{f}: a changed line"
    if helpers:
        d = os.path.dirname(fs[0])
        why, users = tests_reaching(head, d, helpers, objinventory, root)
        if why:
            return why, {}, set()
        tests |= users
    return None, reached, tests


def tests_reaching(
    head: str, d: str, helpers: set[str], objinventory: str, root: str
) -> tuple[str | None, set[str]]:
    """The test functions of package d that reach the changed test helpers, by name and transitively.

    Over the test files of the package at head: a function reaches a name its body names (objinventory -decls refs),
    and whatever reaches a function that reaches a helper reaches it too. By name, so a superset (a method of the
    same name, a shadowed identifier). The whole package instead when a package-level declaration of the test files
    names a reached helper (a var may hold it and hand it to any test), or TestMain reaches one.
    """
    files = [
        f
        for f in git("ls-tree", "--name-only", head, f"{d}/", root=root).splitlines()
        if f.endswith("_test.go") and os.path.dirname(f) == d
    ]
    inv = inventory(objinventory, {f: show(head, f, root) or "" for f in files})
    funcs = [fn for f in files for fn in inv[f]["funcs"]]
    reached = set(helpers)
    grew = True
    while grew:
        grew = False
        for fn in funcs:
            if fn["name"] not in reached and reached & set(fn.get("refs", [])):
                reached.add(fn["name"])
                grew = True
    for f in files:
        for decl in inv[f].get("decls", []):
            named = reached & set(decl.get("refs", []))
            if decl["kind"] != "import" and named:
                return (
                    f"{f}: a package-level {decl['kind']} names {sorted(named)[0]}",
                    set(),
                )
    if "TestMain" in reached:
        return f"{d}: TestMain reaches a changed test helper", set()
    users = {
        fn["name"]
        for fn in funcs
        if fn["kind"] == "func"
        and TEST_FUNC.match(fn["name"])
        and fn["name"] in reached
    }
    return None, users


def select(
    base: str, head: str, module: str, objinventory: str, root: str = "."
) -> dict:
    """The object-diff-selection/1 of base...head."""
    tracked = git("ls-tree", "-r", "--name-only", head, root=root).splitlines()
    module_dirs = {
        (p.rsplit("/", 1)[0] if "/" in p else "")
        for p in tracked
        if p == "go.mod" or p.endswith("/go.mod")
    }
    cwd = os.getcwd()
    os.chdir(root)  # mutation_plan runs git in the current directory
    try:
        files = mplan.changed_files(base, head)
    finally:
        os.chdir(cwd)
    source_dirs = mplan.go_source_dirs(tracked, module_dirs)
    go_full, _, reasons = mplan.full_reasons(files)
    packages: dict[str, str] = {}
    objects: dict[str, str] = {}
    obj_dirs: set[str] = set()
    by_tests: dict[str, list[str]] = {}
    if go_full:
        for p in mplan.go_packages(tracked, module_dirs, source_dirs):
            packages[p.removeprefix("./")] = "escalated: " + "; ".join(reasons)
    else:
        selected = {
            p.removeprefix("./")
            for p in mplan.go_packages(files, module_dirs, source_dirs)
        }
        by_pkg: dict[str, list[str]] = {}
        for f in files:
            parts = f.split("/")
            d = (
                "/".join(parts[: parts.index("testdata")])
                if "testdata" in parts
                else (f.rsplit("/", 1)[0] if "/" in f else "")
            )
            if d in selected:
                by_pkg.setdefault(d, []).append(f)
        for d in sorted(selected):
            why, reached, tests = package_reach(
                base, head, by_pkg.get(d, []), module, objinventory, root
            )
            if why:
                packages[d] = why
                continue
            objects.update(reached)
            if tests:
                by_tests[d] = sorted(tests)
            if reached or tests:
                obj_dirs.add(d)
    dirs = set(packages) | obj_dirs
    include = sorted(f"{d}/*.go" if d else "*.go" for d in dirs)
    return {
        "schema": SCHEMA,
        "base": git("rev-parse", base, root=root).strip(),
        "head": git("rev-parse", head, root=root).strip(),
        "full": go_full,
        "reasons": reasons,
        "packages": packages,
        "objects": dict(sorted(objects.items())),
        "tests": by_tests,
        "include": include,
    }


def main(argv: list[str] | None = None) -> int:
    """Command line: write the selection of --base...--head."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--module", required=True)
    ap.add_argument("--objinventory", required=True)
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        sel = select(a.base, a.head, a.module, a.objinventory, a.root)
    except om.Refused as exc:
        print(f"REFUSED {exc.code}: {exc.detail}", file=sys.stderr)
        return 2
    om.write(a.out, sel)
    print(
        f"{'FULL, ' if sel['full'] else ''}{len(sel['packages'])} whole package(s), "
        f"{len(sel['objects'])} object(s); include {' '.join(sel['include']) or '(nothing)'}"
    )
    for d, why in sel["packages"].items():
        print(f"  package {d}: {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
