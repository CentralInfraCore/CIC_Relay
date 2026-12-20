#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
"""Judge the exported WP4 acceptance packages with the o1verify command, each in a process of its own.

usage: wp4_verify_packages.py <packages-dir> <o1verify-binary> <image>

Every package is verified in a container without network that sees the package and the verifier read-only. It fails if a
required package is missing, if a verification does not reach the expected result, if a damaged copy is accepted, or if a
reused execution identity passes.
"""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REQUIRED = [
    "conformant",
    "drift",
    "ungranted-module",
    "same-input-0",
    "same-input-1",
    "second-evaluator",
    "second-evaluator-refused",
    "observed",
    "observed-foreign",
    "composed-conformant",
    "composed-drift",
    "mapped-conformant",
    "mapped-drift",
    "full-general-conformant",
    "full-general-drift",
    "full-oracle-conformant",
    "full-oracle-drift",
]
# the packages of the combined measurement: a published network schema with everything signed for it synthetically
FULL = (
    "full-general-conformant",
    "full-general-drift",
    "full-oracle-conformant",
    "full-oracle-drift",
)
# what observation_response_binding must say where the operator pins are given
BOUND = {
    "observed": ("ESTABLISHED", None),
    "observed-foreign": ("NOT_ESTABLISHED", "STATE_MISMATCH"),
    "composed-conformant": ("ESTABLISHED", None),
    "composed-drift": ("ESTABLISHED", None),
    "mapped-conformant": ("ESTABLISHED", None),
    "mapped-drift": ("ESTABLISHED", None),
    "full-general-conformant": ("ESTABLISHED", None),
    "full-general-drift": ("ESTABLISHED", None),
    "full-oracle-conformant": ("ESTABLISHED", None),
    "full-oracle-drift": ("ESTABLISHED", None),
}
# the packages of a run with composed inputs: the real Oracle module's answer, composed into the evaluated input
COMPOSED = (
    "composed-conformant",
    "composed-drift",
    "mapped-conformant",
    "mapped-drift",
) + FULL
POLICY = "sha256:" + hashlib.sha256(b"cic-wp4-acceptance-policy/1").hexdigest()


def pins(package):
    """The operator pins of a package and the signed inputs that go with them, where the package has them."""
    path = package / "pins.json"
    if not path.is_file():
        return []
    given = json.loads(path.read_text())
    flags = [
        "--accept-send-policy",
        ",".join(given["send_policies"]),
        "--accept-realization-context",
        ",".join(given["realization_contexts"]),
    ]
    if "step_texts" in given:
        flags += ["--accept-step-text", ",".join(given["step_texts"])]
    if "release_policy" in given:
        flags += [
            "--release-policy",
            "/p/release-policy.json",
            "--release-policy-digest",
            given["release_policy"],
        ]
    if "materialization_trust" in given:
        flags += [
            "--materialization-manifest",
            "/p/materialization-manifest.json",
            "--materialization-signature",
            "/p/materialization-signature.json",
            "--authored-document",
            "/p/authored-document.yaml",
            "--materialization-trust",
            "/p/materialization-trust.json",
            "--materialization-trust-digest",
            given["materialization_trust"],
        ]
    if "reference_policy" in given:
        flags += [
            "--reference-policy",
            "/p/reference-policy.json",
            "--reference-policy-digest",
            given["reference_policy"],
        ]
    if "primitive_release_policy" in given:
        flags += [
            "--primitive-release",
            "/p/primitive-release.yaml",
            "--grammar-dir",
            "/p/grammar",
            "--primitive-release-policy",
            "/p/primitive-release-policy.json",
            "--primitive-release-policy-digest",
            given["primitive_release_policy"],
        ]
    return flags


def verify(package, binary, image, extra=(), pinned=True):
    """Run o1verify over one package; return its exit code and result."""
    files = [
        "--artifact",
        "artifact.json",
        "--interactions",
        "interactions.json",
        "--decisions",
        "decisions.json",
        "--contexts",
        "contexts.json",
        "--persistence",
        "persistence.json",
        "--attestation-material",
        "attestation.json",
        "--bundle",
        "bundle.json",
        "--evidence",
        "objects",
    ]
    args = [a if a.startswith("--") else "/p/" + a for a in files]
    command = [
        "docker",
        "run",
        "--rm",
        "--log-driver",
        "none",
        "--network",
        "none",
        "--read-only",
        "-u",
        f"{os.getuid()}:{os.getgid()}",
        "-v",
        f"{package}:/p:ro",
        "-v",
        f"{binary}:/o1verify:ro",
        image,
        "/o1verify",
        *args,
        "--bundle-pin",
        (package / "bundle.pin").read_text(),
        "--require-persistence",
        "--policy-digest",
        POLICY,
        *(pins(package) if pinned else []),
        *extra,
    ]
    if image is None:
        # the static verifier on this host: no container, so no copy of its report outside the caller's directory
        command = [
            a.replace("/p/", f"{package}/", 1) if a.startswith("/p/") else a
            for a in command[command.index("/o1verify") + 1 :]
        ]
        command.insert(0, str(binary))
    run = subprocess.run(command, capture_output=True, text=True, check=False)
    if run.returncode not in (0, 1):
        sys.exit(
            f"FAIL: {package.name}: o1verify exited {run.returncode}: {run.stderr}"
        )
    return run.returncode, json.loads(run.stdout)


EVALUATION = ("proof_chain_integrity", "evaluator_authorization", "evaluation_binding")
ORIGIN = (
    "intent_origin",
    "forms_materialization",
    "schema_release_admission",
    "expected_schema_release",
    "observation_response_binding",
    "workflow_input_origin",
    "provider_correspondence",
    "grammar_release_identity",
)
# what the signed materialisation inputs of a composed package establish, under the operator's pinned trust
AUTHORED = (
    "intent_origin",
    "forms_materialization",
    "expected_schema_release",
    "provider_correspondence",
    "workflow_input_origin",
)


def expect(what, ok, detail):
    """Print one judged line; stop at the first failure."""
    if not ok:
        sys.exit(f"FAIL: {what}: {detail}")
    print(f"PASS: {what}")


def refuse_grammar(package, binary, image):
    """A full package loses its full acceptance with a changed grammar file, and with the published record, which the
    synthetic trust does not admit."""
    published = (
        pathlib.Path(__file__).resolve().parents[1]
        / "pkg/grammarrelease/testdata/cic-primitives-73ae469/primitives-v0.2.1.yaml.fixture"
    )
    changes = {
        "a grammar file changed by one byte": (
            "grammar/schemas/atomic/role.yaml",
            lambda raw: raw + b"\n",
            "GRAMMAR_FILES_MISMATCH",
        ),
        "the published primitive release under the synthetic trust": (
            "primitive-release.yaml",
            lambda raw: published.read_bytes(),
            "PRIMITIVE_RELEASE_REFUSED",
        ),
    }
    for what, (file, change, reason) in changes.items():
        with tempfile.TemporaryDirectory() as work:
            changed = pathlib.Path(work) / "changed"
            shutil.copytree(package, changed)
            (changed / file).write_bytes(change((changed / file).read_bytes()))
            code, doc = verify(changed, binary, image)
            result = doc["result"]
            claim = next(
                c for c in result["claims"] if c["id"] == "grammar_release_identity"
            )
            expect(
                f"{package.name}: {what} refuses the full acceptance",
                (claim["status"], claim.get("reason"), result["full_acceptance"])
                == ("NOT_ESTABLISHED", reason, "NOT_ACCEPTED"),
                (code, result),
            )


def main():
    """Judge every package, then the damaged copy and the claims."""
    root, binary, image = (
        pathlib.Path(sys.argv[1]).resolve(),
        pathlib.Path(sys.argv[2]).resolve(),
        sys.argv[3],
    )
    missing = [n for n in REQUIRED if not (root / n / "artifact.json").is_file()]
    expect("every required package was exported", not missing, f"missing {missing}")
    claims = {}
    for name in REQUIRED:
        package = root / name
        code, doc = verify(package, binary, image)
        result = doc["result"]
        want = (package / "expect").read_text()
        got = (code, result["evidence_verdict"], result["acceptance"])
        expect(
            f"{name}: verified, {want}",
            got == (0, "VERIFIED", want),
            f"{got} {result.get('problems')}",
        )
        claim = {c["id"]: c["status"] for c in result["claims"]}
        proven = set()
        if BOUND.get(name, ("",))[0] == "ESTABLISHED":
            proven.add("observation_response_binding")
        if name in COMPOSED:
            proven.add("schema_release_admission")
            proven.update(AUTHORED)
        if name in FULL:
            mandatory = [c for c in result["claims"] if c["mandatory"]]
            expect(
                f"{name}: every mandatory claim is established and the full acceptance holds",
                result["full_acceptance"] == "ACCEPTED"
                and set(ORIGIN) | set(EVALUATION) <= {c["id"] for c in mandatory}
                and all(c["status"] == "ESTABLISHED" for c in mandatory),
                result,
            )
            refuse_grammar(package, binary, image)
        else:
            unproven = [i for i in ORIGIN if i not in proven]
            expect(
                f"{name}: the unproven origins stay open and the full acceptance is refused",
                result["full_acceptance"] == "NOT_ACCEPTED"
                and all(claim[i] == "NOT_ESTABLISHED" for i in unproven),
                result,
            )
        if name in BOUND:
            bound = next(
                c for c in result["claims"] if c["id"] == "observation_response_binding"
            )
            expect(
                f"{name}: the observation binding is {BOUND[name][0]}",
                (bound["status"], bound.get("reason")) == BOUND[name],
                bound,
            )
        if name in COMPOSED:
            expect(
                f"{name}: the composition of the evaluated input is established",
                claim["step_input_composition"] == "ESTABLISHED",
                result,
            )
            expect(
                f"{name}: the evaluated schema is an admitted synthetic release",
                claim["schema_release_admission"] == "ESTABLISHED",
                result,
            )
            expect(
                f"{name}: the authored intent, the expected schema, the materialisation and the workflow input are established",
                all(claim[i] == "ESTABLISHED" for i in AUTHORED),
                result,
            )
            _, unpinned = verify(package, binary, image, pinned=False)
            reasons = {c["id"]: c.get("reason") for c in unpinned["result"]["claims"]}
            expect(
                f"{name}: without the operator's pins none is established",
                (
                    reasons["step_input_composition"],
                    reasons["schema_release_admission"],
                    reasons["forms_materialization"],
                )
                == (
                    "STEP_TEXT_NOT_PINNED",
                    "NO_RELEASE_POLICY",
                    "NO_MATERIALIZATION_TRUST",
                ),
                reasons,
            )
        if want == "ACCEPTED":
            expect(
                f"{name}: the evaluation is established",
                all(claim[i] == "ESTABLISHED" for i in EVALUATION),
                result,
            )
        claims[name] = doc["execution_claim"]
    with tempfile.TemporaryDirectory() as work:
        damaged = pathlib.Path(work) / "damaged"
        shutil.copytree(root / "conformant", damaged)
        step = json.loads((damaged / "artifact.json").read_text())["steps"][0]
        (damaged / "objects" / step["output_digest"].removeprefix("sha256:")).unlink()
        code, doc = verify(damaged, binary, image)
        expect(
            "a package without its step output is refused",
            code == 1
            and any(
                p.startswith("EVIDENCE_MISSING") for p in doc["result"]["problems"]
            ),
            doc["result"],
        )
        reused = pathlib.Path(work) / "reused"
        shutil.copytree(root / "same-input-1", reused)
        (reused / "claims.json").write_text(
            json.dumps(
                [
                    {
                        "execution_id": claims["same-input-1"]["execution_id"],
                        "chain_hash": claims["same-input-0"]["chain_hash"],
                    }
                ]
            )
        )
        code, doc = verify(reused, binary, image, ["--claims", "/p/claims.json"])
        expect(
            "a reused execution identity is refused",
            code == 1
            and any("EXECUTION_ID_REUSED" in p for p in doc["result"]["problems"]),
            doc["result"],
        )
        (reused / "claims.json").write_text(json.dumps([claims["same-input-0"]]))
        code, doc = verify(reused, binary, image, ["--claims", "/p/claims.json"])
        expect(
            "two executions of one input claim different identities",
            code == 0,
            doc["result"],
        )


if __name__ == "__main__":
    main()
