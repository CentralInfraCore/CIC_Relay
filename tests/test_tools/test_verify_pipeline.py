"""verify.yml is the pull request pipeline: one workflow, a cheap first stage, the required check names unchanged."""

import os

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
WORKFLOWS = os.path.join(ROOT, ".github/workflows")

# The checks the main ruleset requires that this workflow reports. A check of a job is named after the job (its `name:`,
# else its id), not after the workflow, so a job may move between workflows only under the same name.
REQUIRED_HERE = {
    "verify",
    "coverage",
    "python",
    "rust",
    "ffi",
    "manifest",
    "wp4-acceptance",
}

# The workflows folded into verify.yml on 2026-12-22, and the job each became.
FOLDED = {
    "manifest-check.yml": "manifest",
    "docgate.yml": "docgate",
    "wp4-acceptance.yml": "wp4-acceptance",
    "engine-cross-repo.yml": "evaluator-boundary",
    "engine-cross-repo-v2.yml": "evaluator-boundary-v2",
    "o1-cross-repo.yml": "producer-to-admission",
}


def load(name="verify.yml"):
    with open(os.path.join(WORKFLOWS, name)) as fh:
        return yaml.safe_load(fh)


def check_names(doc):
    return {job.get("name", jid) for jid, job in doc["jobs"].items()}


def needs(job):
    n = job.get("needs", [])
    return [n] if isinstance(n, str) else n


def test_the_required_checks_keep_their_names():
    assert REQUIRED_HERE <= check_names(load())


def test_no_other_workflow_reports_a_required_check_of_this_pipeline():
    # two jobs with one name would report one check twice, and the ruleset would read whichever came last
    for name in os.listdir(WORKFLOWS):
        if name.endswith(".yml") and name != "verify.yml":
            assert not (REQUIRED_HERE & check_names(load(name))), name


def test_the_folded_workflows_are_gone_and_their_jobs_are_here():
    jobs = load()["jobs"]
    for name, job in FOLDED.items():
        assert not os.path.exists(os.path.join(WORKFLOWS, name)), name
        assert job in jobs, job


def test_manifest_is_the_first_stage_and_everything_else_waits_for_it():
    jobs = load()["jobs"]
    assert needs(jobs["manifest"]) == []
    for jid, job in jobs.items():
        if jid != "manifest":
            assert needs(job) == ["manifest"], jid


def test_a_newer_push_cancels_the_older_run_of_a_pull_request_but_never_of_main():
    doc = load()
    assert "github.event.pull_request.number" in doc["concurrency"]["group"]
    assert (
        doc["concurrency"]["cancel-in-progress"]
        == "${{ github.event_name == 'pull_request' }}"
    )


def test_it_runs_where_the_gate_ran_and_only_reads():
    doc = load()
    on = doc.get("on") or doc.get(True)
    assert set(on) == {"push", "pull_request"}
    assert on["push"]["branches"] == ["main"]
    assert doc["permissions"] == {"contents": "read", "pull-requests": "read"}


def test_the_rust_jobs_cache_their_build_after_the_toolchain_is_installed():
    for jid in ("rust", "ffi"):
        steps = load()["jobs"][jid]["steps"]
        uses = [s.get("uses", "") for s in steps]
        cache = next(
            i for i, u in enumerate(uses) if u.startswith("Swatinem/rust-cache@")
        )
        toolchain = next(
            i for i, s in enumerate(steps) if "toolchain" in s.get("name", "").lower()
        )
        assert toolchain < cache, jid
        assert len(uses[cache].split("@")[1]) == 40, jid  # pinned to a commit


def test_the_acceptance_pins_stay_with_their_own_job():
    # protocol 1 keeps its older Engine pin on purpose; the two must not share one workflow-level value
    jobs = load()["jobs"]
    assert "env" not in load() or "ENGINE_COMMIT" not in load()["env"]
    assert (
        jobs["evaluator-boundary"]["env"]["ENGINE_COMMIT"]
        == "1501043eb15921de6fdf9c7d9a15d493e5fb1531"
    )
    assert (
        jobs["evaluator-boundary-v2"]["env"]["ENGINE_COMMIT"]
        == jobs["wp4-acceptance"]["env"]["ENGINE_COMMIT"]
    )
    assert (
        jobs["wp4-acceptance"]["env"]["MODULE_COMMIT"]
        == jobs["producer-to-admission"]["env"]["MODULE_COMMIT"]
    )
