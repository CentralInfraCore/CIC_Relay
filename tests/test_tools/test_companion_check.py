"""Tests for scripts/companion_check.py: every finding has a control, and the enforced scope is clean.

The tests read Go through tools/goastdump; they skip without a Go toolchain, unless GO_META_REQUIRE_GO=1 (set in CI),
as in test_go_meta_gen: then a missing toolchain is a failure.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
from pathlib import Path

import jsonschema
import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "companion_check", REPO / "scripts" / "companion_check.py"
)
assert _spec is not None and _spec.loader is not None
cc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cc)

GO_SRC = """// Package demo is a fixture of the companion check.
package demo

// A is one receiver.
type A struct{}

// B is another receiver.
type B struct{}

// Read of A.
func (A) Read() int { return 1 }

// Read of B: the same name on another receiver.
func (B) Read() int { return 2 }

// Free is a function.
func Free() {}
"""


def needs_go(fn):
    """Skip without a Go toolchain, unless GO_META_REQUIRE_GO=1 makes a missing toolchain a failure."""
    if os.environ.get("GO_META_REQUIRE_GO") == "1":
        return fn
    return pytest.mark.skipif(shutil.which("go") is None, reason="no Go toolchain")(fn)


@pytest.fixture(scope="module")
def gen():
    """The generator module of this repository."""
    return cc.load_generator(REPO)


@pytest.fixture(scope="module")
def validator():
    """The companion schema of this repository."""
    return jsonschema.Draft202012Validator(
        yaml.safe_load((REPO / cc.SCHEMA).read_text(encoding="utf-8"))
    )


@pytest.fixture()
def demo(tmp_path, gen):
    """A Go file with its generated companion and the generator's data of its source."""
    go = tmp_path / "demo.go"
    go.write_text(GO_SRC, encoding="utf-8")
    source = gen.generate(go, gen._ast_dump([go])[go.resolve()])
    go.with_suffix(".yaml").write_text(
        yaml.safe_dump(source, sort_keys=False), encoding="utf-8"
    )
    return go, source


@needs_go
def test_generated_companion_passes(demo, validator):
    go, source = demo
    assert cc.check_file(go, source, validator) is None
    assert ("A", "Read") in cc.object_keys(source) and ("B", "Read") in cc.object_keys(
        source
    )


@needs_go
def test_missing(demo, validator):
    go, source = demo
    go.with_suffix(".yaml").unlink()
    assert cc.check_file(go, source, validator)["code"] == "MISSING"


@needs_go
def test_unparsable(demo, validator):
    go, source = demo
    go.with_suffix(".yaml").write_text("objects: [unclosed\n", encoding="utf-8")
    assert cc.check_file(go, source, validator)["code"] == "UNPARSABLE"
    go.with_suffix(".yaml").write_text("- a list\n", encoding="utf-8")
    assert cc.check_file(go, source, validator)["code"] == "UNPARSABLE"


@needs_go
def test_schema(demo, validator):
    go, source = demo
    bad = copy.deepcopy(source)
    del bad["tags"]
    go.with_suffix(".yaml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    assert cc.check_file(go, source, validator)["code"] == "SCHEMA"


@needs_go
def test_undeclared_by_receiver(demo, validator):
    """Dropping B.Read is seen although an object named Read is still declared (the --merge blind spot)."""
    go, source = demo
    bad = copy.deepcopy(source)
    bad["objects"] = [
        o
        for o in bad["objects"]
        if not (o["name"] == "Read" and o.get("receiver") == "B")
    ]
    go.with_suffix(".yaml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    r = cc.check_file(go, source, validator)
    assert r["code"] == "UNDECLARED" and r["objects"] == ["B.Read"]


@needs_go
def test_stale(demo, validator):
    go, source = demo
    bad = copy.deepcopy(source)
    bad["objects"].append(dict(bad["objects"][-1], name="Gone", receiver=""))
    go.with_suffix(".yaml").write_text(yaml.safe_dump(bad), encoding="utf-8")
    r = cc.check_file(go, source, validator)
    assert r["code"] == "STALE" and r["objects"] == ["Gone"]


@needs_go
def test_enforced_scope_is_clean():
    """The directories of .companion-scope.json have complete, valid companions."""
    dirs = json.loads((REPO / ".companion-scope.json").read_text(encoding="utf-8"))[
        "go_dirs"
    ]
    rep = cc.run(REPO, dirs)
    assert rep["go_files"] > 0
    assert rep["findings"] == [], rep["findings"]
