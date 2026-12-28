# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
"""Acceptance material of the VCN of the real-OCI demonstration, on the published signed releases.

Unlike demo_kind_vectors.py, nothing of the schema, the correspondence, the release policy or the primitive release record is signed here:
the schema and the correspondence are signed release files (the 2027 chain) read byte for byte, the policy is the operator's combined
release policy, the primitive record is the real primitive release. Only the manifest signer, its trust bundle and the forms identity stay
the demonstration's own (accepted, documented). There is no fallback: a missing or unadmitted input stops the writer.

usage: real_vcn_vectors.py <vcn-target.json> <signed-schema.yaml> <signed-correspondence.yaml> <release-policy.json> <primitive-record.yaml> <new-vectors.json>
"""

import base64
import json
import os
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pkg/materialization/testdata"))
sys.path.insert(1, str(ROOT / "pkg/registryrelease/testdata"))
sys.path.insert(2, str(ROOT / "scripts"))
sys.dont_write_bytecode = True


def main(argv):
    """Write the vectors of the real VCN case to the new file the last argument names."""
    if len(argv) != 7:
        sys.exit(__doc__)
    target, schema_f, corr_f, policy_f, record_f, out_path = argv[1:7]
    import m1_real_input as vcn_input  # pylint: disable=import-outside-toplevel
    import make_acceptance_vectors as acceptance  # pylint: disable=import-outside-toplevel

    m = acceptance.m
    schema = pathlib.Path(schema_f).read_bytes()
    mapping = pathlib.Path(corr_f).read_bytes()
    policy = pathlib.Path(policy_f).read_text()
    record = pathlib.Path(record_f).read_bytes()
    for name, raw in (
        ("schema", schema),
        ("correspondence", mapping),
        ("primitive record", record),
    ):
        if b"\ncic_countersign:" not in raw or b"\nrelease:" not in raw:
            sys.exit("STOP: the %s is not a signed release file" % name)
    parsed = yaml.safe_load(record)
    files = {f["path"]: f["digest"] for f in parsed["artifacts"]["files"]}
    members = {
        "primitive_release": "v" + parsed["version"],
        "primitive_source_commit": parsed["provenance"]["source_commit"],
        "primitive_build_hash": "sha256:"
        + base64.b64decode(parsed["release"]["build_hash"]).hex(),
        "grammar_sha256": files[acceptance.CHECKER],
        "grammar_schema_sha256": files[acceptance.INSTANCE],
    }
    m.TARGET = vcn_input.target_of(json.loads(pathlib.Path(target).read_text()))
    author = m.Signer(b"author")
    trust = m.bundle(
        [
            {
                "key_id": author.key_id,
                "roles": ["artifact:sign"],
                "approves": ["cic-materialization-manifest/2"],
            }
        ]
    )
    case = m.case(
        schema,
        acceptance.DOCUMENT,
        {f: "implemented" for f in acceptance.FIELDS},
        author,
        mapping,
        members_of_release=members,
    )
    case["correspondence"] = mapping.decode()
    out = {
        "forms": m.forms_identity(),
        "bundle": trust.decode(),
        "policy": policy,
        "primitive_record": record.decode(),
        "cases": {"oracle": case},
    }
    handle = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as stream:
        stream.write(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(
        "VCN case: real schema, correspondence, primitive release and release policy; synthetic manifest signer, trust bundle and forms identity"
    )


if __name__ == "__main__":
    main(sys.argv)
