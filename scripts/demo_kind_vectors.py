# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
"""Sign the acceptance material of the resource kinds of the local demonstration (the VCN and the subnet), with the synthetic signers.

The schema is taken byte for byte from the pinned commit of the schema registry (the content a published release's signature covers); only
the trust is synthetic: the schema is signed again under the synthetic PKI of the vector writers, and the manifest under the demonstration's
author key. The correspondence and the authored document are the demonstration's own files. Nothing here reads a secret.

Both kinds are signed in one run, so that they share the one release policy and the one primitive release record the verifier is given.

usage: demo_kind_vectors.py <vcn-target.json> <subnet-target.json> <registry-tree> <registry-commit> <new-vectors.json> [<instance-target.json>]
  vcn-target.json: as m1_real_input.py takes it; subnet-target.json: the same with the subnet's "resource_id" and a "binding_digest"
"""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pkg/materialization/testdata"))
sys.path.insert(1, str(ROOT / "pkg/registryrelease/testdata"))
sys.path.insert(2, str(ROOT / "scripts"))
sys.dont_write_bytecode = True

FORMS = {
    "region": r"[a-z]{2}-[a-z]+-[1-9]",
    "scope_id": r"ocid1\.compartment\.oc1\.\.[a-z0-9]{8,}",
    "tenancy_id": r"ocid1\.tenancy\.oc1\.\.[a-z0-9]{8,}",
    "user_id": r"ocid1\.user\.oc1\.\.[a-z0-9]{8,}",
    "fingerprint": r"[0-9a-f]{2}(:[0-9a-f]{2}){15}",
    "binding_digest": r"sha256:[0-9a-f]{64}",
}

# the kinds: the schema file of the pinned registry commit, the correspondence, the form of the object's identifier, the observed kind and the
# authored document (the parent is named by its role, never by an identifier: the relay's ledger resolves it)
KINDS = {
    "subnet": {
        "schema": "providers/oracle-cloud/network/subnet/subnet.v0.1.0-src2026.yaml",
        "correspondence": "pkg/materialization/testdata/demo-kinds/subnet.correspondence.yaml",
        "resource_id": r"ocid1\.subnet\.oc1\.[a-z0-9-]*\.[a-z0-9]{8,}",
        "observed_kind": "cic:network:subnet",
        "document": "network_space_ref: cic-ref:{scope}:prod-vcn\ncidr_block: 10.0.1.0/24\npublic_access: false\ntags:\n  - key: env\n    value: prod\n",
        "fields": ("network_space_ref", "cidr_block", "public_access", "tags"),
    },
    "instance": {
        # the original schema of the instance is a working copy in the registry (no release file exists): its content at the pinned commit
        "schema": "providers/oracle-cloud/compute/compute-resource/compute-resource.yaml",
        "correspondence": "pkg/materialization/testdata/demo-kinds/instance.correspondence.yaml",
        "resource_id": r"ocid1\.instance\.oc1\.[a-z0-9-]*\.[a-z0-9]{8,}",
        "observed_kind": "cic:compute:instance",
        "document": (
            "cpu_cores: 4\nmemory_mb: 16384\ndisk_gb: 50\nos_image: ocid1.image.oc1.eu-frankfurt-1.demoimage00000001\n"
            "availability_zone: AD-1\ntags:\n  - key: env\n    value: prod\n"
        ),
        "fields": (
            "cpu_cores",
            "memory_mb",
            "disk_gb",
            "os_image",
            "availability_zone",
            "tags",
        ),
    },
}


def target_of(kind, given):
    """The provider object of the approved input; refuses anything that is not exactly the seven values in their forms."""
    forms = dict(FORMS, resource_id=KINDS[kind]["resource_id"])
    if set(given) != set(forms) | {"region", "tenancy_id", "user_id", "fingerprint"}:
        sys.exit("FAIL: the target has to hold exactly: " + ", ".join(sorted(forms)))
    for name, form in forms.items():
        if not isinstance(given.get(name), str) or not re.fullmatch(form, given[name]):
            sys.exit("FAIL: %s does not have the form %s" % (name, form))
    return {
        "host": "iaas.%s.oraclecloud.com" % given["region"],
        "base_path": "/20160918",
        "resource_id": given["resource_id"],
        "scope_id": given["scope_id"],
        "key_id": "%s/%s/%s"
        % (given["tenancy_id"], given["user_id"], given["fingerprint"]),
        "binding_digest": given["binding_digest"],
        "observed_kind": KINDS[kind]["observed_kind"],
        # a correspondence of version 3 reads a reference: its approved input names the verifier of the reference resolution
        "references": True,
    }


def main(argv):
    """Write the vectors of the VCN and of the subnet."""
    if len(argv) not in (6, 7):
        sys.exit(__doc__)
    vcn_file, subnet_file, registry, commit, out_path = argv[1:6]
    instance_file = argv[6] if len(argv) == 7 else None
    import make_acceptance_vectors as acceptance  # pylint: disable=import-outside-toplevel
    import m1_real_input as vcn_input  # pylint: disable=import-outside-toplevel

    author = acceptance.m.Signer(b"author")
    trust = acceptance.m.bundle(
        [
            {
                "key_id": author.key_id,
                "roles": ["artifact:sign"],
                "approves": ["cic-materialization-manifest/2"],
            }
        ]
    )
    record, members = acceptance.resigned_record()
    cases = {}
    # the VCN: the published network schema, exactly as the acceptance vectors build it
    acceptance.m.TARGET = vcn_input.target_of(
        json.loads(pathlib.Path(vcn_file).read_text())
    )
    schema = acceptance.r.signed_file(
        acceptance.published_content(
            (acceptance.NETWORK / "oracle-cloud.schema.yaml").read_bytes()
        )
    )
    mapping = acceptance.correspondence("NetworkSpaceOracleCloud")
    cases["oracle"] = acceptance.m.case(
        schema,
        acceptance.DOCUMENT,
        {f: "implemented" for f in acceptance.FIELDS},
        author,
        mapping,
        members_of_release=members,
    )
    cases["oracle"]["correspondence"] = mapping.decode()
    # the subnet: the schema of the pinned registry commit
    spec = KINDS["subnet"]
    acceptance.m.TARGET = target_of(
        "subnet", json.loads(pathlib.Path(subnet_file).read_text())
    )
    raw = subprocess.run(
        ["git", "-C", registry, "show", "%s:%s" % (commit, spec["schema"])],
        check=True,
        capture_output=True,
    ).stdout
    schema = acceptance.r.signed_file(acceptance.published_content(raw))
    mapping = acceptance.r.signed_file(
        pathlib.Path(ROOT / spec["correspondence"]).read_bytes()
    )
    document = spec["document"].format(scope=acceptance.m.TARGET["scope_id"]).encode()
    cases["subnet"] = acceptance.m.case(
        schema,
        document,
        {f: "implemented" for f in spec["fields"]},
        author,
        mapping,
        members_of_release=members,
    )
    cases["subnet"]["correspondence"] = mapping.decode()
    if instance_file:
        spec = KINDS["instance"]
        acceptance.m.TARGET = target_of(
            "instance", json.loads(pathlib.Path(instance_file).read_text())
        )
        raw = subprocess.run(
            ["git", "-C", registry, "show", "%s:%s" % (commit, spec["schema"])],
            check=True,
            capture_output=True,
        ).stdout
        # a working copy carries no release block: the whole file is the content that is signed again
        schema = acceptance.r.signed_file(raw)
        mapping = acceptance.r.signed_file(
            pathlib.Path(ROOT / spec["correspondence"]).read_bytes()
        )
        document = spec["document"].encode()
        import yaml  # pylint: disable=import-outside-toplevel

        nodes = [
            n["name"]
            for n in yaml.safe_load(raw)["spec"]["config_surface"]["nodes"]
            if n["name"] in spec["fields"] or "default" in n
        ]
        cases["instance"] = acceptance.m.case(
            schema,
            document,
            {f: "implemented" for f in nodes},
            author,
            mapping,
            members_of_release=members,
        )
        cases["instance"]["correspondence"] = mapping.decode()
    out = {
        "forms": acceptance.m.forms_identity(),
        "bundle": trust.decode(),
        "policy": acceptance.r.policy(),
        "primitive_record": record,
        "cases": cases,
    }
    handle = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as stream:
        stream.write(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(
        "signed for the VCN and the subnet, synthetic signers; subnet schema %s@%s sha256 %s"
        % (spec["schema"], commit, hashlib.sha256(raw).hexdigest()[:16])
    )


if __name__ == "__main__":
    main(sys.argv)
