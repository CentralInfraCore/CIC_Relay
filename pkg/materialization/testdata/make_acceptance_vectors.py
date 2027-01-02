#!/usr/bin/env python3
"""Vectors of the combined acceptance measurement over the published network schemas, built without Forms and without Go.

What is published is taken byte for byte: the content of the two network schema releases, the artifact list and the
provenance of the cic-primitives v0.2.1 release record, and through it the twelve grammar files. What is synthetic is the
trust: every signature is made again under the synthetic PKI of make_release_vectors.py, because the combined measurement
admits no real release. The re-signed records are separate fixtures; the published ones stay unchanged. The
correspondences, the authored documents and the manifests are written for the measurement.
Run it to write new keys, certificates and vectors into acceptance_vectors.json.
"""

import base64
import hashlib
import json
import pathlib
import re
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "pkg/registryrelease/testdata"))

import make_materialization_vectors as m  # noqa: E402
import make_release_vectors as r  # noqa: E402

NETWORK = ROOT / "pkg/boundrecord/testdata/network-space"
GRAMMAR = ROOT / "pkg/grammarrelease/testdata/cic-primitives-73ae469"
CHECKER = "proposals/atom-grammar/check_grammar.py"
INSTANCE = "proposals/atom-grammar/instance-grammar.schema.yaml"
SCHEMAS = {
    "general": ("schema.yaml", "NetworkSpace"),
    "oracle": ("oracle-cloud.schema.yaml", "NetworkSpaceOracleCloud"),
}
# The authorisation window of the synthetic signers ends with the validity of the synthetic certificates (2046). With the
# default window of make_release_vectors.py (to 2027-01-01) the combined measurement stopped admitting its own synthetic
# releases on 2027-01-01, although nothing about the releases had changed.
WINDOW_END = "2046-01-01T00:00:00Z"
DOCUMENT = (
    b"cidr_block: 10.0.0.0/16\ndns_label: prod\n"
    b"secondary_cidr_blocks:\n  - cidr: 10.1.0.0/16\n"
    b"tags:\n  - key: team\n    value: net\n  - key: env\n    value: prod\n"
)
FIELDS = ("cidr_block", "dns_label", "secondary_cidr_blocks", "tags")


def published_content(raw):
    """The bytes of a published signed file that its signatures cover."""
    return raw[: re.search(rb"(?m)^release:", raw).start()]


def correspondence(kind):
    """The synthetic correspondence of one network kind, signed under the synthetic PKI."""
    text = (NETWORK / "correspondence.yaml").read_text()
    changed = text.replace("cic:network:NetworkSpace\n", f"cic:network:{kind}\n")
    assert kind == "NetworkSpace" or changed != text
    body = changed.encode()
    if not body.endswith(b"\n"):
        body += b"\n"
    return r.signed_file(body)


def resigned_record():
    """The published primitive release record with its trust replaced: the same members, signed synthetically."""
    record = yaml.safe_load((GRAMMAR / "primitives-v0.2.1.yaml.fixture").read_bytes())
    del record["cic_countersign"]
    release = dict(
        record["release"], createdBy={"name": "synthetic", "certificate": r.author.pem}
    )
    del release["build_hash"], release["sign"]
    record["release"] = release
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(canonical).digest()
    blocks = r.blocks(canonical)
    release["build_hash"] = base64.b64encode(digest).decode()
    release["sign"] = r.author.sign(digest)
    record["cic_countersign"] = blocks["cic_countersign"]
    record["cic_countersign"]["sign"] = r.source.sign(digest)
    released = {f["path"]: f["digest"] for f in record["artifacts"]["files"]}
    members = {
        "primitive_release": "v" + record["version"],
        "primitive_source_commit": record["provenance"]["source_commit"],
        "primitive_build_hash": "sha256:" + digest.hex(),
        "grammar_sha256": released[CHECKER],
        "grammar_schema_sha256": released[INSTANCE],
    }
    return yaml.safe_dump(record, sort_keys=False, allow_unicode=False), members


def build():
    """The vectors, for the provider object named by make_materialization_vectors.TARGET."""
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
    record, members = resigned_record()
    cases = {}
    for name, (file, kind) in SCHEMAS.items():
        schema = r.signed_file(published_content((NETWORK / file).read_bytes()))
        mapping = correspondence(kind)
        cases[name] = m.case(
            schema,
            DOCUMENT,
            {field: "implemented" for field in FIELDS},
            author,
            mapping,
            members_of_release=members,
        )
        cases[name]["correspondence"] = mapping.decode()
    return {
        "forms": m.forms_identity(),
        "bundle": trust.decode(),
        "policy": r.policy(
            signers=[
                r.entry(r.author, "release", not_after=WINDOW_END),
                r.entry(r.source, "countersign", not_after=WINDOW_END),
            ]
        ),
        "primitive_record": record,
        "cases": cases,
    }


def main():
    """Write the vectors."""
    path = HERE / "acceptance_vectors.json"
    path.write_text(json.dumps(build(), indent=1, sort_keys=True) + "\n")
    print("vectors written")


if __name__ == "__main__":
    main()
