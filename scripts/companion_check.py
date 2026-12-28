#!/usr/bin/env python3
"""Check the companion YAMLs of Go files: present, parsable, schema-valid, and declaring exactly the source's objects.

    companion_check.py [--root .] [--scope .companion-scope.json] [--report-only] [--out REPORT.json] [DIR ...]

The companion YAML next to a Go file is the declared semantic model of that file (go.meta.schema.yaml). This check
adds no model of its own: the objects a source declares are read with the existing generator (tools/go.meta.gen.py,
go/ast through tools/goastdump), and a companion is compared with them by (receiver, name), the key the generator's
--merge cannot use when two objects share a name. Only the object SET is compared; descriptions, references, tags and
the other hand-kept fields are not judged.

Findings, one per Go file at most:
  MISSING      no companion next to the Go file
  UNPARSABLE   the companion is not YAML, or not a mapping
  SCHEMA       the companion does not satisfy go.meta.schema.yaml (the first error is reported)
  UNDECLARED   the source has an object the companion does not declare
  STALE        the companion declares an object the source no longer has

The directories come from the arguments, else from the scope file ({"go_dirs": [...]}); a directory covers its own
*.go files, not its subdirectories. Exit 1 on any finding, unless --report-only.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path

import jsonschema
import yaml

SCHEMA = "go.meta.schema.yaml"
REPORT_SCHEMA = "companion-check/1"


def load_generator(root: Path):
    """The tools/go.meta.gen.py module of the checked tree (its generate and go/ast front end)."""
    spec = importlib.util.spec_from_file_location(
        "go_meta_gen", root / "tools" / "go.meta.gen.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("tools/go.meta.gen.py not found")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def object_keys(data: dict) -> set[tuple[str, str]]:
    """The (receiver, name) of every object of a companion (an absent receiver is the empty string)."""
    return {
        (o.get("receiver") or "", o.get("name", ""))
        for o in data.get("objects") or []
        if isinstance(o, dict)
    }


def check_file(go_file: Path, declared_source: dict | None, validator) -> dict | None:
    """The finding for one Go file, or None. declared_source: the generator's data of the source."""
    companion = go_file.with_suffix(".yaml")
    if not companion.is_file():
        return {"file": str(go_file), "code": "MISSING"}
    try:
        data = yaml.safe_load(companion.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        return {
            "file": str(go_file),
            "code": "UNPARSABLE",
            "detail": str(e).splitlines()[0],
        }
    if not isinstance(data, dict):
        return {"file": str(go_file), "code": "UNPARSABLE", "detail": "not a mapping"}
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path))
    if errors:
        first = errors[0]
        where = "/".join(str(p) for p in first.absolute_path)
        return {
            "file": str(go_file),
            "code": "SCHEMA",
            "detail": f"{where}: {first.message}"[:300],
        }
    if declared_source is None:
        return None
    have, want = object_keys(data), object_keys(declared_source)
    if want - have:
        return {
            "file": str(go_file),
            "code": "UNDECLARED",
            "objects": sorted(".".join(filter(None, k)) for k in want - have),
        }
    if have - want:
        return {
            "file": str(go_file),
            "code": "STALE",
            "objects": sorted(".".join(filter(None, k)) for k in have - want),
        }
    return None


def run(root: Path, dirs: list[str]) -> dict:
    """The companion-check/1 report of every Go file in dirs."""
    gen = load_generator(root)
    validator = jsonschema.Draft202012Validator(
        yaml.safe_load((root / SCHEMA).read_text(encoding="utf-8"))
    )
    files = sorted(p for d in dirs for p in (root / d).glob("*.go"))
    dump = gen._ast_dump(files) if files else {}
    findings = []
    for f in files:
        entry = dump.get(f.resolve())
        source = gen.generate(f, entry) if entry is not None else None
        r = check_file(f, source, validator)
        if r:
            r["file"] = str(f.relative_to(root))
            findings.append(r)
    counts: dict[str, int] = {}
    for r in findings:
        counts[r["code"]] = counts.get(r["code"], 0) + 1
    return {
        "schema": REPORT_SCHEMA,
        "dirs": dirs,
        "go_files": len(files),
        "findings": findings,
        "counts": counts,
    }


def main(argv: list[str] | None = None) -> int:
    """Check the companions of the named directories (or the scope file's); exit 1 on any finding."""
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--root", default=".")
    p.add_argument("--scope", default=".companion-scope.json")
    p.add_argument("--report-only", action="store_true")
    p.add_argument("--out")
    p.add_argument("dirs", nargs="*")
    a = p.parse_args(argv)
    root = Path(a.root).resolve()
    dirs = a.dirs or json.loads((root / a.scope).read_text(encoding="utf-8"))["go_dirs"]
    rep = run(root, dirs)
    text = json.dumps(rep, indent=1, sort_keys=True) + "\n"
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    print(json.dumps({"go_files": rep["go_files"], "counts": rep["counts"]}))
    for r in rep["findings"]:
        print(
            f'{r["code"]} {r["file"]} {r.get("detail") or " ".join(r.get("objects", []))}',
            file=sys.stderr,
        )
    return 0 if a.report_only or not rep["findings"] else 1


if __name__ == "__main__":
    sys.exit(main())
