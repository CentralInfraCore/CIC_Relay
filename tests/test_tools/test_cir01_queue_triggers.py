"""The automatic triggers of the CIR-01 object queue: a DIFF per pull request into main, a FULL after each nightly."""

import os

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


def load(name):
    with open(os.path.join(ROOT, ".github/workflows", name)) as fh:
        doc = yaml.safe_load(fh)
    return doc.get("on") or doc.get(True), doc


def test_every_pull_request_into_main_gets_the_go_and_rust_diff():
    for name in ("cir01-objqueue.yml", "cir01-rustqueue.yml"):
        on, _ = load(name)
        assert on["pull_request"]["branches"] == [
            "main",
            "research/cir-01-diffdemo-base*",
        ]
        assert (
            "pull_request_target" not in on
        )  # the diff runs the change's code without the base's secrets
        assert "schedule" not in on


def test_the_queue_full_runs_after_the_production_nightly_completes_on_main_only():
    on, doc = load("cir01-nightly-queue.yml")
    assert set(on) == {"workflow_run", "workflow_dispatch"}
    assert on["workflow_run"] == {
        "workflows": ["nightly"],
        "types": ["completed"],
        "branches": ["main"],
    }
    assert (
        load("nightly.yml")[1]["name"] == "nightly"
    )  # the name workflow_run refers to
    assert (
        "pull_request" not in load("nightly.yml")[0]
    )  # so no run of a change's code can start the FULL
    assert (
        doc["jobs"]["go"]["if"]
        == doc["jobs"]["rust"]["if"]
        == "${{ needs.changed.outputs.run == 'true' }}"
    )


def test_no_cache_is_carried_into_a_pull_request_or_the_nightly():
    for name, arm in (
        ("cir01-objqueue.yml", "GOCACHE_ARM"),
        ("cir01-rustqueue.yml", "CACHE_ARM"),
    ):
        _, doc = load(name)
        # only a -nosandbox research arm restores or saves a cache; a pull request's ref is "<n>/merge", the nightly's main
        assert "-nosandbox" in doc["env"][arm]
        for job in doc["jobs"].values():
            for st in job.get("steps", []):
                if st.get("uses", "").startswith("actions/setup-go@"):
                    assert st["with"]["cache"] is False
                if st.get("uses", "").startswith("actions/cache/"):
                    assert (
                        arm in st["if"]
                        or "steps.gosave" in st["if"]
                        or "steps.rsave" in st["if"]
                    )


def test_the_queue_arms_are_not_required_by_anything():
    for name in os.listdir(os.path.join(ROOT, ".github/workflows")):
        if name.startswith("cir01-"):
            continue
        text = open(os.path.join(ROOT, ".github/workflows", name)).read()
        assert "cir01-objqueue" not in text and "cir01-rustqueue" not in text, name
