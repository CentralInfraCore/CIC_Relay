"""The Python mutation tester (scripts/py_mutation.py): a seeded defect is caught by a good test and reported when the test is weak."""

import os
import subprocess
import sys

SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../scripts"))
sys.path.insert(0, SCRIPTS)

import py_mutation as pm  # noqa: E402

MODULE = '''
def gate(n):
    """Fail a count of 3 or more."""
    if n >= 3:
        raise ValueError("too many")
    return n + 1
'''

STRONG = """
import pytest
from scripts.toy import gate

def test_below():
    assert gate(2) == 3

def test_boundary():
    with pytest.raises(ValueError):
        gate(3)

def test_above():
    with pytest.raises(ValueError):
        gate(10)
"""

WEAK = """
from scripts.toy import gate

def test_below():
    assert gate(0) == 1
"""


def run(tmp_path, tests):
    """Run the mutation tester on the toy module with the given tests; (exit status, output)."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "__init__.py").write_text("")
    (tmp_path / "scripts" / "toy.py").write_text(MODULE)
    (tmp_path / "scripts" / "gremlins_gate.py").write_text("")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_toy.py").write_text(tests)
    r = subprocess.run(
        [
            sys.executable,
            os.path.join(SCRIPTS, "py_mutation.py"),
            "--module",
            "scripts/toy.py",
            "--tests",
            "tests/test_toy.py",
            "--root",
            str(tmp_path),
            "--workers",
            "2",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return r.returncode, r.stdout


def test_a_strong_test_kills_every_mutant(tmp_path):
    code, out = run(tmp_path, STRONG)
    assert code == 0 and "survived 0" in out


def test_a_weak_test_leaves_survivors_and_the_exit_status_says_so(tmp_path):
    code, out = run(tmp_path, WEAK)
    assert (
        code == 1
        and "SURVIVED gate:4 cmp0:GtE->Gt" in out
        and "SURVIVED gate:5 raise-removed" in out
    )


def test_the_sites_are_found_and_applied():
    src = MODULE
    assert [s[3] for s in pm.sites(pm.ast.parse(src), None)] == [
        "cmp0:GtE->Gt",
        "raise-removed",
        "arith:Add",
        "int 3->4",
        "int 1->2",
    ]
    mutated, desc = pm.mutate_source(src, None, 0)
    assert "n > 3" in mutated and desc == "gate:4 cmp0:GtE->Gt"
    assert (
        "pass" in pm.mutate_source(src, None, 1)[0]
        and "raise" not in pm.mutate_source(src, None, 1)[0]
    )
    assert "n - 1" in pm.mutate_source(src, None, 2)[0]
    assert "n >= 4" in pm.mutate_source(src, None, 3)[0]
    assert "n + 2" in pm.mutate_source(src, None, 4)[0]
