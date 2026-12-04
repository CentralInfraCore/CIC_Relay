"""The cargo-deny probe accepts a refusal only for the withdrawn dependency."""

import json
import os
import sys

import pytest

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../scripts"))
)

import cargo_deny_probe_reason as PROBE  # noqa: E402

CRATE = ("pin-project-lite", "0.2.17")


def diagnostic(code="yanked", name=CRATE[0], version=CRATE[1]):
    """One error diagnostic in the shape cargo-deny 0.22.2 writes."""
    graph = {"Krate": {"name": name, "version": version}}
    fields = {"code": code, "severity": "error", "graphs": [graph]}
    return {"type": "diagnostic", "fields": fields}


def summary(errors):
    """The closing record of the advisory check."""
    return {"type": "summary", "fields": {"advisories": {"errors": errors}}}


def problems(exit_code, *records):
    """Run the check on a recorded output."""
    text = "\n".join(json.dumps(r) for r in records)
    return PROBE.refusal_problems(exit_code, text, *CRATE)


def test_refusal_for_the_withdrawn_dependency_is_accepted():
    """The one acceptable outcome: refused, and only because of the yanked crate."""
    assert problems(1, diagnostic(), summary(1)) == []


@pytest.mark.parametrize(
    "exit_code, records",
    [
        (0, [summary(0)]),
        (2, []),
        (1, [{"type": "log", "fields": {"level": "ERROR"}}]),
        (1, [diagnostic()]),
        (1, [diagnostic(code="vulnerability"), summary(1)]),
        (1, [diagnostic(name="other"), summary(1)]),
        (1, [diagnostic(version="0.2.19"), summary(1)]),
        (1, [diagnostic(), diagnostic(code="unmaintained"), summary(2)]),
        (1, [diagnostic(), summary(2)]),
        (2, [diagnostic(), summary(1)]),
    ],
)
def test_any_other_failure_is_not_a_proof(exit_code, records):
    """A failure with another cause, or an incomplete run, is rejected."""
    assert problems(exit_code, *records)


def test_main_reports_the_outcome(tmp_path, capsys):
    """The command line entry point turns the problems into its exit code."""
    path = tmp_path / "deny.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in (diagnostic(), summary(1))))
    assert PROBE.main(["1", str(path), *CRATE]) == 0
    assert PROBE.main(["2", str(path), *CRATE]) == 1
    assert "NOT PROVEN" in capsys.readouterr().out
