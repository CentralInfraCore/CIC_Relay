"""Tests of scripts/object_mutation.py: costs, the whole-file plan, the completeness check and object attribution."""

import json
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import object_mutation as om  # noqa: E402


def mid(n: int) -> str:
    """A 64-hex mutant id."""
    return f"{n:064x}"


def test_costs_are_seconds_per_measured_mutant_per_file():
    run = {
        "mutants": [
            {"path": "a.go", "outcome": "killed", "duration_ms": 1000},
            {"path": "a.go", "outcome": "survived", "duration_ms": 3000},
            {"path": "b.go", "outcome": "not-run", "duration_ms": 9000},
            {"path": "b.go", "outcome": "timed-out", "duration_ms": 500},
        ]
    }
    c = om.costs([run])
    assert c["files"]["a.go"] == {"mutants": 2, "seconds_per_mutant": 2.0}
    assert c["files"]["b.go"] == {
        "mutants": 1,
        "seconds_per_mutant": 0.5,
    }  # a not-run mutant costs nothing
    assert c["default_seconds_per_mutant"] == pytest.approx(4.5 / 3, abs=1e-4)
    with pytest.raises(om.Refused) as e:
        om.costs(
            [{"mutants": [{"path": "a.go", "outcome": "not-run", "duration_ms": 5}]}]
        )
    assert e.value.code == "COSTS"


def test_line_col_counts_bytes_like_go_token():
    text = "ab\ncdé\nx".encode()
    assert om.line_col(text, 0) == (1, 1)
    assert om.line_col(text, 3) == (2, 1)
    assert om.line_col(text, len("ab\ncdé\n".encode())) == (3, 1)


def test_objects_attribute_mutants_and_mark_a_cut_object_unverifiable(tmp_path):
    src = "package p\n\nfunc A() {\n\tx := 1\n}\n\nfunc B() {\n\ty := 2\n}\n"
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "f.go").write_text(src)
    b = src.encode()
    in_a, in_b = b.index(b"x := 1"), b.index(b"y := 2")

    def m(i: int, start: int, end: int, outcome: str, uncovered: bool = False) -> dict:
        return {
            "id": mid(i),
            "path": "p/f.go",
            "start_byte": start,
            "end_byte": end,
            "outcome": outcome,
            "uncovered": uncovered,
        }

    merged = {
        "plan_digest": "sha256:x",
        "mutants": [
            m(1, in_a, in_a + 6, "killed"),
            m(2, in_a, in_a + 6, "survived"),
            m(3, in_a, in_a + 6, "survived", uncovered=True),
            m(4, in_b, in_b + 6, "killed"),
            m(5, in_a, in_b + 6, "survived"),  # spans A and B: attributed to neither
        ],
    }
    inv = {
        "files": [
            {
                "file": "p/f.go",
                "funcs": [
                    {
                        "kind": "func",
                        "name": "A",
                        "start": {"line": 3, "col": 1},
                        "end": {"line": 5, "col": 2},
                    },
                    {
                        "kind": "func",
                        "name": "B",
                        "start": {"line": 7, "col": 1},
                        "end": {"line": 9, "col": 2},
                    },
                ],
            }
        ]
    }
    doc = om.objects(merged, inv, "mod", str(tmp_path))
    rows = {r["object"]: r for r in doc["objects"]}
    a, bb = rows["go:mod/p.A"], rows["go:mod/p.B"]
    assert (a["killed"], a["survived"], a["uncovered"]) == (1, 1, 1)
    assert (
        a["mutation"]["state"] == "UNVERIFIABLE"
        and bb["mutation"]["state"] == "UNVERIFIABLE"
    )
    assert doc["attribution"]["partial"] == 1
    merged["mutants"].pop()
    doc = om.objects(merged, inv, "mod", str(tmp_path))
    rows = {r["object"]: r for r in doc["objects"]}
    assert rows["go:mod/p.A"]["mutation"] == {
        "state": "MEASURED",
        "efficacy": 50.0,
        "efficacy_without_timeouts": 50.0,
    }  # the uncovered one is apart
    assert rows["go:mod/p.B"]["mutation"] == {
        "state": "MEASURED",
        "efficacy": 100.0,
        "efficacy_without_timeouts": 100.0,
    }
    assert "go:mod/p.A" in om.markdown(doc)


def test_a_timeout_raises_only_the_tools_efficacy_and_never_the_conservative_one():
    c = Counter({"killed": 1, "timed-out": 1, "survived": 2, "uncovered": 5})
    assert om.efficacies(c) == {"efficacy": 50.0, "efficacy_without_timeouts": 25.0}
    assert om.efficacies(Counter({"timed-out": 3})) == {
        "efficacy": 100.0,
        "efficacy_without_timeouts": 0.0,
    }
    assert om.efficacies(Counter({"uncovered": 2})) == {
        "efficacy": None,
        "efficacy_without_timeouts": None,
    }


def test_attribute_names_the_object_of_each_mutant(tmp_path):
    src = "package p\n\nvar v = 1 + 2\n\nfunc A() {\n\tx := 1\n}\n"
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "f.go").write_text(src)
    b = src.encode()
    in_a, in_var = b.index(b"x := 1"), b.index(b"1 + 2")
    muts = [
        {"id": mid(1), "path": "p/f.go", "start_byte": in_a, "end_byte": in_a + 6},
        {"id": mid(2), "path": "p/f.go", "start_byte": in_var, "end_byte": in_var + 5},
    ]
    inv = {
        "files": [
            {
                "file": "p/f.go",
                "funcs": [
                    {
                        "kind": "func",
                        "name": "A",
                        "start": {"line": 5, "col": 1},
                        "end": {"line": 7, "col": 2},
                    }
                ],
            }
        ]
    }
    assert om.attribute(muts, inv, "mod", str(tmp_path)) == {
        mid(1): "go:mod/p.A",
        mid(2): None,
    }
    with pytest.raises(om.Refused) as e:
        om.attribute(
            muts,
            {"files": [{"file": "p/f.go", "error": "parse"}]},
            "mod",
            str(tmp_path),
        )
    assert e.value.code == "INVENTORY"


def test_main_costs_and_objects(tmp_path, capsys):
    (tmp_path / "run.json").write_text(
        json.dumps(
            {"mutants": [{"path": "a.go", "outcome": "killed", "duration_ms": 500}]}
        )
    )
    assert (
        om.main(
            [
                "costs",
                "--run",
                str(tmp_path / "run.json"),
                "--out",
                str(tmp_path / "c.json"),
            ]
        )
        == 0
    )
    assert (
        json.loads((tmp_path / "c.json").read_text())["files"]["a.go"][
            "seconds_per_mutant"
        ]
        == 0.5
    )
    (tmp_path / "bad.json").write_text("[]")
    assert (
        om.main(
            [
                "costs",
                "--run",
                str(tmp_path / "bad.json"),
                "--out",
                str(tmp_path / "c2.json"),
            ]
        )
        == 2
    )
    assert "REFUSED INPUT" in capsys.readouterr().err


def test_regions_put_each_mutant_in_the_smallest_region_of_its_object(tmp_path):
    src = "package p\n\nfunc A(x int) int {\n\tswitch x {\n\tcase 1:\n\t\treturn 2\n\t}\n\treturn 3\n}\n"
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "f.go").write_text(src)
    b = src.encode()

    def m(n: int, text: str, outcome: str, uncovered: bool = False) -> dict:
        s = b.index(text.encode())
        return {
            "id": mid(n),
            "path": "p/f.go",
            "start_byte": s,
            "end_byte": s + len(text),
            "outcome": outcome,
            "uncovered": uncovered,
        }

    merged = {
        "mutants": [
            m(1, "return 2", "survived"),
            m(2, "return 3", "killed"),
            m(3, "x int", "killed"),
            m(4, "1:", "killed"),
        ]
    }
    span = {"start": {"line": 3, "col": 1}, "end": {"line": 9, "col": 2}}
    regs = [
        {
            "kind": "stmt",
            "label": "switch x",
            "start": {"line": 4, "col": 2},
            "end": {"line": 7, "col": 3},
        },
        {
            "kind": "case",
            "label": "case 1",
            "start": {"line": 5, "col": 2},
            "end": {"line": 6, "col": 11},
        },
        {
            "kind": "stmt",
            "label": "return",
            "start": {"line": 8, "col": 2},
            "end": {"line": 8, "col": 10},
        },
    ]
    inv = {
        "files": [
            {
                "file": "p/f.go",
                "funcs": [{"kind": "func", "name": "A", **span, "regions": regs}],
            }
        ]
    }
    rows = om.regions(merged, inv, "mod", str(tmp_path))
    got = {r["region"]: (r["mutants"], r["survived"], r["efficacy"]) for r in rows}
    assert got == {
        "(outside a region)": (1, 0, 100.0),  # the parameter list
        "case 1": (
            2,
            1,
            50.0,
        ),  # its label and its body: the smallest region containing them
        "return": (1, 0, 100.0),
    }
    assert om.regions(merged, inv, "mod", str(tmp_path), only={"go:mod/p.B"}) == []
    assert "`case 1`" in om.regions_markdown(rows)
