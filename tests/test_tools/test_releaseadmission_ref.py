"""The Python reference model of release admission is executable code: its output IS the checked-in oracle of the Go package."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.releaseadmission_ref import strict_yaml
from tools.releaseadmission_ref.generate_results import generate

DATA = Path(__file__).resolve().parents[2] / "pkg" / "releaseadmission" / "testdata"


def test_reference_results_are_exactly_what_the_reference_model_produces() -> None:
    """Regenerating the oracle gives the checked-in reference-results.json, so the Go differential compares against live code."""
    checked_in = json.loads(
        (DATA / "reference-results.json").read_text(encoding="utf-8")
    )
    assert generate(DATA) == checked_in
    assert (
        len(checked_in["status"]),
        len(checked_in["admission"]),
        len(checked_in["rotation"]),
    ) == (21, 37, 9)


def test_strict_yaml_results_are_exactly_what_the_python_profile_produces() -> None:
    """The checked-in Python outcome of the CICYAMLv1 corpus is regenerated, case by case."""
    corpus = json.loads((DATA / "yaml-corpus.json").read_text(encoding="utf-8"))[
        "cases"
    ]
    expected = json.loads(
        (DATA / "yaml-corpus-python-results.json").read_text(encoding="utf-8")
    )
    got = []
    for c in corpus:
        try:
            got.append({"id": c["id"], "digest": strict_yaml.content_digest(c["yaml"])})
        except strict_yaml.Refused as e:
            got.append({"id": c["id"], "refused": e.code})
    assert got == expected


@pytest.mark.parametrize(
    "payload,code",
    [
        ("spec:\n  a: yes\n", "AMBIGUOUS_SCALAR"),
        ("spec:\n  a: 1\n  a: 2\n", "DUPLICATE_KEY"),
        ("spec:\n  a: &x 1\n", "ANCHOR"),
        ("spec:\n  1: a\n", "NON_STRING_KEY"),
        ("a: 1\n", "NO_SPEC"),
    ],
)
def test_strict_yaml_refuses_with_a_named_category(payload: str, code: str) -> None:
    """Each refusal carries its profile category."""
    with pytest.raises(strict_yaml.Refused) as e:
        strict_yaml.content_digest(payload)
    assert e.value.code == code
