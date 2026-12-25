#!/usr/bin/env python3
"""CIR-01 (research fork): go-mutants results per object.

The object (object-id/1, the key of scripts/object_model.py, from tools/objinventory) is the unit of the result: every
mutant is attributed to the object whose span contains it, by object_model's attribution rule; a mutant that cuts an
object or lies in several is not attributed, and the object's mutation field is then UNVERIFIABLE, never estimated.
The work queue that measures the objects is scripts/object_queue.py.

  costs   --run RUN.json... --out COSTS.json
          seconds per mutant per file, from go-mutants run reports (run-report-v1: duration_ms of every measured mutant)
  objects --merged MERGED.json --inventory INV.json --module MOD --root DIR --out OBJ.json [--markdown]
          per object: mutants, killed, timed out, survived, uncovered, efficacy (a timeout as a kill) and
          efficacy_without_timeouts (a timeout as no kill)
  regions --merged MERGED.json --inventory INV.json (objinventory -regions) --module MOD --root DIR --out R.json
          [--object ID]... [--markdown]
          the same per region INSIDE an object (case clauses, statements of the body and of loop bodies): where in a
          large function the survivors are; the object stays the unit of identity

Efficacy here is (killed + timed out) / (killed + timed out + survived): an uncovered mutant is apart, as gremlins'
NOT COVERED is. Refusals print `REFUSED <CODE>: detail` and exit 2.
"""

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import object_model  # noqa: E402  (unchanged: go_object_id, _attribute)

COSTS_SCHEMA = "object-mutation-costs/1"
MERGED_SCHEMA = "object-mutation-merged/1"
OBJECTS_SCHEMA = "object-mutation-objects/1"
DONE = ("killed", "timed-out", "survived")


def efficacies(c: Counter) -> dict[str, float | None]:
    """Two efficacies of the measured mutants (killed, timed out, survived), never one for the other.

    efficacy: go-mutants' and gremlins' own, a timed-out mutant counted as killed. efficacy_without_timeouts: the
    conservative one, a timed-out mutant counted as not killed. A timeout is not proof that a test caught the
    mutant, so it must not make a result look better than its kills show (the 3x3 study found up to 5.56 points).
    """
    k, t, s = c["killed"], c["timed-out"], c["survived"]
    n = k + t + s
    return {
        "efficacy": round(100 * (k + t) / n, 2) if n else None,
        "efficacy_without_timeouts": round(100 * k / n, 2) if n else None,
    }


class Refused(Exception):
    """A refusal with a stable code."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def digest(obj: object) -> str:
    """sha256 of the canonical JSON form."""
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )


def read(path: str | Path, what: str) -> dict:
    """A JSON object, or a refusal naming what it should have been."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Refused("INPUT", f"{what} {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise Refused("INPUT", f"{what} {path}: not a JSON object")
    return doc


def write(path: str, doc: dict) -> None:
    """Write a JSON document deterministically."""
    Path(path).write_text(
        json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )


def catalogue_mutants(cat: dict) -> list[dict]:
    """The mutants of a catalog-v1 document, checked for shape and unique ids."""
    if cat.get("document_type") != "go-mutants/catalog":
        raise Refused(
            "CATALOGUE",
            f"not a go-mutants catalogue: document_type {cat.get('document_type')!r}",
        )
    ms = cat.get("mutants")
    if not isinstance(ms, list) or not ms:
        raise Refused("CATALOGUE", "no mutants")
    ids = [m.get("id") for m in ms]
    if len(set(ids)) != len(ids) or not all(
        isinstance(i, str) and len(i) == 64 for i in ids
    ):
        raise Refused("CATALOGUE", "mutant ids are not unique 64-hex strings")
    return ms


def costs(runs: list[dict]) -> dict:
    """Seconds per mutant per file from measured mutants (duration_ms), and the mean over all of them."""
    total: Counter = Counter()
    count: Counter = Counter()
    for run in runs:
        for m in run.get("mutants", []):
            if m.get("outcome") in DONE and isinstance(
                m.get("duration_ms"), (int, float)
            ):
                total[m["path"]] += m["duration_ms"] / 1000
                count[m["path"]] += 1
    if not count:
        raise Refused("COSTS", "no measured mutant with a duration")
    files = {
        p: {"mutants": count[p], "seconds_per_mutant": round(total[p] / count[p], 4)}
        for p in sorted(count)
    }
    return {
        "schema": COSTS_SCHEMA,
        "files": files,
        "default_seconds_per_mutant": round(
            sum(total.values()) / sum(count.values()), 4
        ),
    }


def line_col(text: bytes, offset: int) -> tuple[int, int]:
    """1-based line and column (in bytes, as go/token counts) of a byte offset."""
    before = text[:offset]
    line = before.count(b"\n") + 1
    return line, offset - (before.rfind(b"\n") + 1) + 1


def spans(mutants: list[dict], root: str) -> dict[str, list[tuple]]:
    """Per file, (path, line, col, end line, end col, mutant) of every mutant, from its byte span in the source."""
    out: dict[str, list[tuple]] = {}
    sources: dict[str, bytes] = {}
    for m in mutants:
        p = m["path"]
        if p not in sources:
            sources[p] = (Path(root) / p).read_bytes()
        (sl, sc), (el, ec) = line_col(sources[p], m["start_byte"]), line_col(
            sources[p], m["end_byte"]
        )
        out.setdefault(p, []).append((p, sl, sc, el, ec, m))
    return out


def file_objects(fdump: dict, module: str) -> list[tuple]:
    """(object-id/1, start, end) of the functions of one inventory file."""
    if fdump.get("error"):
        raise Refused("INVENTORY", f"{fdump['file']}: {fdump['error']}")
    rel = fdump["file"]
    return [
        (
            object_model.go_object_id(module, rel, fn, fdump.get("build", "")),
            (fn["start"]["line"], fn["start"]["col"]),
            (fn["end"]["line"], fn["end"]["col"]),
        )
        for fn in fdump["funcs"]
    ]


def attribute(
    mutants: list[dict], inventory: dict, module: str, root: str
) -> dict[str, str | None]:
    """{mutant id: its object-id/1}, None for a mutant that lies in no single object (object_model's rule)."""
    by_file = spans(mutants, root)
    out: dict[str, str | None] = {m["id"]: None for m in mutants}
    for fdump in inventory.get("files", []):
        res, _ = object_model._attribute(
            by_file.get(fdump["file"], []), file_objects(fdump, module)
        )
        for oid, blocks in res["blocks"].items():
            for b in blocks:
                out[b[5]["id"]] = oid
    return out


def objects(merged: dict, inventory: dict, module: str, root: str) -> dict:
    """Per object: the attributed mutants by outcome; UNVERIFIABLE when a mutant cuts it."""
    blocks_by_file = {
        p: [
            (*b[:5], "uncovered" if b[5].get("uncovered") else b[5]["outcome"])
            for b in bs
        ]
        for p, bs in spans(merged["mutants"], root).items()
    }
    rows: list[dict] = []
    stats: Counter = Counter()
    for fdump in inventory.get("files", []):
        rel = fdump["file"]
        funcs = file_objects(fdump, module)
        res, st = object_model._attribute(blocks_by_file.get(rel, []), funcs)
        stats.update(st)
        for oid, _, _ in funcs:
            c = Counter(b[5] for b in res["blocks"][oid])
            row: dict[str, Any] = {
                "object": oid,
                "file": rel,
                "mutants": sum(c.values()),
                **{o: c[o] for o in (*DONE, "uncovered")},
            }
            if res["partial"][oid]:
                row["mutation"] = object_model.unverifiable(
                    "MUTANT_SPAN_CUTS_OBJECT", partial=res["partial"][oid]
                )
            elif not row["mutants"]:
                row["mutation"] = object_model.not_applicable("NO_MUTANT")
            else:
                row["mutation"] = object_model.field("MEASURED", **efficacies(c))
            rows.append(row)
    inv_files = {f["file"] for f in inventory.get("files", [])}
    stats["mutants_in_files_not_in_inventory"] = sum(
        len(v) for p, v in blocks_by_file.items() if p not in inv_files
    )
    body = {
        "schema": OBJECTS_SCHEMA,
        "merged_plan_digest": merged.get("plan_digest"),
        "objects": rows,
        "attribution": dict(stats),
    }
    return {**body, "digest": digest(body)}


def regions(
    merged: dict, inventory: dict, module: str, root: str, only: set[str] | None = None
) -> list[dict]:
    """Per region INSIDE an object (tools/objinventory -regions): the mutants by outcome; the object stays the unit.

    A mutant belongs to the smallest region of its object that contains its whole span; one in no region (the
    signature, a span across regions) is counted under "(outside a region)". only: these object ids, else all.
    """
    owner = attribute(merged["mutants"], inventory, module, root)
    by_file = spans(merged["mutants"], root)
    rows: list[dict] = []
    for fdump in inventory.get("files", []):
        for (oid, _, _), fn in zip(file_objects(fdump, module), fdump["funcs"]):
            if only is not None and oid not in only or not fn.get("regions"):
                continue
            regs = [
                (
                    r["label"],
                    (r["start"]["line"], r["start"]["col"]),
                    (r["end"]["line"], r["end"]["col"]),
                    r["kind"],
                )
                for r in fn["regions"]
            ]
            counts: dict[tuple, Counter] = {}
            for b in by_file.get(fdump["file"], []):
                m = b[5]
                if owner[m["id"]] != oid:
                    continue
                s_, e_ = (b[1], b[2]), (b[3], b[4])
                inside = [r for r in regs if r[1] <= s_ and e_ <= r[2]]
                # the smallest: the latest start, then the earliest end
                key = (
                    max(inside, key=lambda r: (r[1], (-r[2][0], -r[2][1])))[:3]
                    if inside
                    else ("(outside a region)", (0, 0), (0, 0))
                )
                counts.setdefault(key, Counter())[
                    "uncovered" if m.get("uncovered") else m["outcome"]
                ] += 1
            for (label, start, end), c in sorted(
                counts.items(), key=lambda kv: (kv[0][1], kv[0][2])
            ):
                rows.append(
                    {
                        "object": oid,
                        "region": label,
                        "lines": [start[0], end[0]],
                        "mutants": sum(c.values()),
                        **{o: c[o] for o in (*DONE, "uncovered")},
                        **efficacies(c),
                    }
                )
    return rows


def regions_markdown(rows: list[dict]) -> str:
    """The regions as a table, in source order."""
    out = [
        "| object | lines | region | mutants | timed out | survived | uncovered | efficacy | without timeouts |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        e = " | ".join(
            f"{r[f]:.2f}%" if r[f] is not None else "-"
            for f in ("efficacy", "efficacy_without_timeouts")
        )
        lines = f"{r['lines'][0]}-{r['lines'][1]}" if r["lines"][0] else "-"
        label = r["region"].replace("|", "\\|")
        out.append(
            f"| `{r['object'].rsplit('.', 1)[-1]}` | {lines} | `{label}` | {r['mutants']} | {r['timed-out']} | {r['survived']} | {r['uncovered']} | {e} |"
        )
    return "\n".join(out)


def markdown(doc: dict, limit: int = 40) -> str:
    """The weakest measured objects first (by the conservative efficacy, a timeout not a kill), as a table."""
    measured = [
        r
        for r in doc["objects"]
        if r["mutation"].get("state") == "MEASURED"
        and r["mutation"].get("efficacy") is not None
    ]
    measured.sort(
        key=lambda r: (
            r["mutation"]["efficacy_without_timeouts"],
            -r["survived"],
            r["object"],
        )
    )
    out = [
        "| object | mutants | timed out | survived | uncovered | efficacy | without timeouts |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in measured[:limit]:
        m = r["mutation"]
        out.append(
            f"| `{r['object']}` | {r['mutants']} | {r['timed-out']} | {r['survived']} | {r['uncovered']} "
            f"| {m['efficacy']:.2f}% | {m['efficacy_without_timeouts']:.2f}% |"
        )
    a = doc["attribution"]
    unv = sum(1 for r in doc["objects"] if r["mutation"].get("state") == "UNVERIFIABLE")
    out.append("")
    out.append(
        f"objects {len(doc['objects'])}, measured {len(measured)}, UNVERIFIABLE {unv}; attribution {json.dumps(a, sort_keys=True)}"
    )
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    """Command line entry; a refusal exits 2."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("costs")
    p.add_argument("--run", nargs="+", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("objects")
    for n in ("merged", "inventory", "module", "root", "out"):
        p.add_argument(f"--{n}", required=True)
    p.add_argument("--markdown", action="store_true")
    p = sub.add_parser("regions")
    for n in ("merged", "inventory", "module", "root", "out"):
        p.add_argument(f"--{n}", required=True)
    p.add_argument(
        "--object",
        action="append",
        help="object id, repeatable; default all objects with regions",
    )
    p.add_argument("--markdown", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "costs":
            write(a.out, costs([read(r, "run report") for r in a.run]))
        elif a.cmd == "regions":
            merged = read(a.merged, "merged")
            merged["mutants"] = [
                m for m in merged["mutants"] if m.get("outcome") != "not-run"
            ]
            rows = regions(
                merged,
                read(a.inventory, "inventory"),
                a.module,
                a.root,
                set(a.object) if a.object else None,
            )
            write(a.out, {"schema": "object-mutation-regions/1", "regions": rows})
            if a.markdown:
                print(regions_markdown(rows))
        else:
            doc = objects(
                read(a.merged, "merged"),
                read(a.inventory, "inventory"),
                a.module,
                a.root,
            )
            write(a.out, doc)
            if a.markdown:
                print(markdown(doc))
    except Refused as exc:
        print(f"REFUSED {exc.code}: {exc.detail}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
