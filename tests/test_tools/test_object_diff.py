"""Tests of scripts/object_diff.py: which objects a diff reaches, on a real git repository and the real objinventory."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import object_diff as od  # noqa: E402

pytestmark = pytest.mark.skipif(
    shutil.which("go") is None, reason="the Go toolchain is not installed"
)

ROOT = Path(__file__).resolve().parents[2]

SRC = """package p

import "fmt"

// Limit is the largest value.
const Limit = 3

var greeting = "hi"

// A says hello.
func A() string { return fmt.Sprint(greeting) }

// B checks.
func B(x int) bool {
	return x < Limit
}
"""

TEST = """package p

import "testing"

func helper() int { return 1 }

func TestA(t *testing.T) {
	if A() == "" {
		t.Fatal("empty")
	}
}

func TestB(t *testing.T) {
	if !B(helper()) {
		t.Fatal("no")
	}
}
"""


@pytest.fixture(scope="module")
def objinventory(tmp_path_factory) -> str:
    """The real tools/objinventory, built once."""
    out = tmp_path_factory.mktemp("bin") / "objinventory"
    subprocess.run(
        ["go", "build", "-o", str(out), "."],
        cwd=ROOT / "tools" / "objinventory",
        check=True,
    )
    return str(out)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path) -> Path:
    """A module with one package p (source and tests), committed as the base."""
    r = tmp_path / "r"
    (r / "p").mkdir(parents=True)
    git(r.parent, "init", "-q", str(r))
    git(r, "config", "user.email", "t@t")
    git(r, "config", "user.name", "t")
    (r / "go.mod").write_text("module mod\n\ngo 1.22\n")
    (r / "p" / "p.go").write_text(SRC)
    (r / "p" / "p_test.go").write_text(TEST)
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "base")
    return r


def change(repo: Path, path: str, old: str, new: str) -> dict:
    """Commit one replacement and return nothing; the caller selects base...HEAD."""
    p = repo / path
    text = p.read_text()
    assert old in text
    p.write_text(text.replace(old, new))
    git(repo, "commit", "-q", "-am", "change")
    return {}


def sel(repo: Path, objinventory: str) -> dict:
    return od.select("HEAD~1", "HEAD", "mod", objinventory, str(repo))


def test_a_changed_body_reaches_its_object_only(repo, objinventory):
    change(repo, "p/p.go", "return x < Limit", "return x <= Limit")
    s = sel(repo, objinventory)
    assert s["packages"] == {} and list(s["objects"]) == ["go:mod/p.B"]
    assert s["include"] == ["p/*.go"] and not s["full"]


def test_a_new_declaration_reaches_only_what_uses_it(repo, objinventory):
    change(
        repo,
        "p/p.go",
        "const Limit = 3\n",
        "const Limit = 3\n\n// Floor is the smallest value.\nconst Floor = 0\n",
    )
    git(repo, "reset", "-q", "--soft", "HEAD~1")
    change(repo, "p/p.go", "return x < Limit", "return x < Limit && x >= Floor")
    git(repo, "reset", "-q", "--soft", "HEAD~1")
    git(repo, "commit", "-q", "-m", "both")
    s = sel(repo, objinventory)
    assert s["packages"] == {} and list(s["objects"]) == ["go:mod/p.B"]


def test_a_modified_declaration_reaches_the_whole_package(repo, objinventory):
    change(repo, "p/p.go", "const Limit = 3", "const Limit = 4")
    s = sel(repo, objinventory)
    assert (
        list(s["packages"]) == ["p"] and "outside every function" in s["packages"]["p"]
    )


def test_comments_and_imports_reach_nothing(repo, objinventory):
    change(repo, "p/p.go", "// Limit is the largest value.\n", "// Limit is the top.\n")
    s = sel(repo, objinventory)
    assert s["packages"] == {} and s["objects"] == {} and s["include"] == []


def test_a_build_directive_reaches_the_whole_package(repo, objinventory):
    change(repo, "p/p.go", "package p\n", "//go:build linux\n\npackage p\n")
    assert list(sel(repo, objinventory)["packages"]) == ["p"]


def test_a_removed_function_reaches_the_whole_package(repo, objinventory):
    change(
        repo,
        "p/p.go",
        "// A says hello.\nfunc A() string { return fmt.Sprint(greeting) }\n",
        "",
    )
    s = sel(repo, objinventory)
    assert "go:mod/p.A is gone" in s["packages"]["p"]


def test_a_changed_test_function_is_named_for_the_covering_map(repo, objinventory):
    change(repo, "p/p_test.go", 't.Fatal("no")', 't.Fatalf("no: %d", helper())')
    s = sel(repo, objinventory)
    assert s["packages"] == {} and s["tests"] == {"p": ["TestB"]}
    assert s["include"] == ["p/*.go"]


def test_a_changed_test_helper_stands_for_the_tests_that_reach_it(repo, objinventory):
    change(repo, "p/p_test.go", "return 1", "return 2")
    s = sel(repo, objinventory)
    assert s["packages"] == {} and s["tests"] == {
        "p": ["TestB"]
    }  # TestA does not call helper


def test_a_helper_held_by_a_package_level_var_reaches_the_whole_package(
    repo, objinventory
):
    change(
        repo,
        "p/p_test.go",
        "func helper() int",
        "var pick = helper\n\nfunc helper() int",
    )
    git(repo, "reset", "-q", "--soft", "HEAD~1")
    git(repo, "commit", "-q", "-m", "a var holds the helper")
    change(repo, "p/p_test.go", "return 1", "return 2")
    assert "package-level var names helper" in sel(repo, objinventory)["packages"]["p"]


def test_testmain_reaches_the_whole_package(repo, objinventory):
    change(
        repo,
        "p/p_test.go",
        "func helper() int",
        "func TestMain(m *testing.M) { m.Run() }\n\nfunc helper() int",
    )
    git(repo, "reset", "-q", "--soft", "HEAD~1")
    git(repo, "commit", "-q", "-m", "TestMain")
    change(repo, "p/p_test.go", "{ m.Run() }", "{ _ = m.Run() }")
    assert "TestMain changed" in sel(repo, objinventory)["packages"]["p"]


def test_a_dependency_change_escalates_to_every_package(repo, objinventory):
    change(repo, "go.mod", "go 1.22\n", "go 1.23\n")
    s = sel(repo, objinventory)
    assert s["full"] and list(s["packages"]) == ["p"]
    assert s["packages"]["p"].startswith("escalated: go.mod")


def test_main_writes_the_selection(repo, objinventory, tmp_path, capsys):
    change(repo, "p/p.go", "return x < Limit", "return x <= Limit")
    out = tmp_path / "sel.json"
    args = ["--base", "HEAD~1", "--head", "HEAD", "--module", "mod"]
    args += ["--objinventory", objinventory, "--root", str(repo), "--out", str(out)]
    assert od.main(args) == 0
    assert "0 whole package(s), 1 object(s); include p/*.go" in capsys.readouterr().out
    assert '"schema": "object-diff-selection/1"' in out.read_text()
