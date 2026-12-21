#!/usr/bin/env python3
"""Reference vectors of the materialisation manifest and the recompute, built without Forms and without Go.

The receipt, the object projection and the element evidence of a flat scalar document are written here from the Forms
contract (canonical JSON, sha256 digests), so a difference between this and the Forms module is a finding and not a
self-comparison. The signing key is synthetic and derived from a fixed text: it admits nothing real. Covered: authored
scalar fields, a top-level schema default, a keyed list with a string key (elements written out of order, a schema default
inside an element), an explicitly empty list, and the authored absence of a scalar and of a list. Not covered: lists with
several key members, non-string keys, keys that need escaping, item choices.
"""

import base64
import hashlib
import json
import pathlib
import re

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
FORMS = "github.com/CentralInfraCore/cic-primitive-forms/go"
GRAMMAR = "cic-primitives-73ae469-6a188078"
ACCESS = ["value", "access", "modify", "inherit", "default_injection", "conformance"]


def canonical(value):
    """The canonical JSON text of a value, as bytes."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def digest(data):
    """sha256:<hex> of bytes."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def forms_identity():
    """The Forms module as go.mod and go.sum of this repository pin it."""
    gosum = (ROOT / "go.sum").read_text()
    match = re.search(
        rf"^{re.escape(FORMS)} (\S+) (h1:\S+)$", gosum, flags=re.MULTILINE
    )
    return {"module": FORMS, "version": match.group(1), "sum": match.group(2)}


def release_vector(name):
    """One signed synthetic release file, from the release vectors."""
    vectors = json.loads(
        (ROOT / "pkg/registryrelease/testdata/vectors.json").read_text()
    )["vectors"]
    return next(v["file"] for v in vectors if v["name"] == name).encode()


class Signer:
    """A synthetic ed25519 key."""

    def __init__(self, label):
        seed = hashlib.sha256(b"synthetic materialisation signer " + label).digest()
        self.key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        self.spki = self.key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.key_id = digest(self.spki)

    def envelope(self, manifest, role="artifact:sign"):
        """The signature carrier over the manifest bytes in a role."""
        message = (
            f"CICRELSIGv1\nartifact_sha256={digest(manifest)}\nrole={role}\n"
            f"signer_key_id={self.key_id}\nsigner_alg=ed25519\n"
        ).encode()
        return canonical(
            {
                "version": "cic-materialization-signature/1",
                "manifest_digest": digest(manifest),
                "role": role,
                "signer_key_id": self.key_id,
                "signer_alg": "ed25519",
                "spki_b64": base64.b64encode(self.spki).decode(),
                "signature_b64": base64.b64encode(self.key.sign(message)).decode(),
            }
        )


def bundle(authorities):
    """A release admission trust bundle with the given authority entries."""
    return canonical(
        {
            "version": 1,
            "anchors": ["synthetic"],
            "authorities": authorities,
            "required_roles": ["artifact:sign"],
            "initial_checkpoint": {"min_head_sequence": 1},
        }
    )


def elements(name, node, records):
    """The value of a keyed list field and the schema defaults inside its elements, as evidence entries."""
    (key,) = [f["name"] for f in node["item_fields"] if f.get("role") == "key"]
    built, applied = [], []
    for record in records:
        # the element identity path of a string key: the byte order of these texts is the order of the object
        path = f"$.{name}[{{{key}={json.dumps(record[key])}}}]"
        filled = dict(record)
        for item in node["item_fields"]:
            if item["name"] not in record and "default" in item:
                filled[item["name"]] = item["default"]
                applied.append(
                    {
                        "path": f"{path}.{item['name']}",
                        "rule": "schema-default",
                        "value_digest": digest(canonical(item["default"])),
                    }
                )
        built.append((path, filled))
    return [record for _, record in sorted(built)], applied


def materialise(schema, document, release, forms, capabilities):
    """The projection, receipt and element evidence of a document of scalars and keyed lists."""
    spec = yaml.safe_load(schema)["spec"]
    authored = yaml.safe_load(document)
    absent = authored.get("authored_absent", [])
    fields, applied, inside = [], [], []
    for node in spec["config_surface"]["nodes"]:
        name = node["name"]
        field = {"key": name, "provenance": "authored"}
        if name in absent:
            pass  # declared absent by the author: present, without a value
        elif node["shape_type"] == "collection":
            if name not in authored:
                continue
            field["value"], entries = elements(name, node, authored[name])
            inside += entries
        elif name in authored:
            field["value"] = authored[name]
        elif "default" in node:
            field["value"], field["provenance"] = node["default"], "schema_default"
            applied.append(
                {
                    "path": "$." + name,
                    "rule": "schema-default",
                    "value_digest": digest(canonical(node["default"])),
                }
            )
        else:
            continue
        fields.append({"capability": capabilities[name], **field})
    projection = canonical({"fields": sorted(fields, key=lambda f: f["key"])})
    identity = spec["identity"]
    receipt = canonical(
        {
            "materialization": {
                "receipt_schema_version": 1,
                **release,
                "schema_name": identity["namespace"] + ":" + identity["kind"],
                "schema_version": identity["version"],
                "schema_digest": digest(schema),
                "engine_identity": forms["module"],
                "engine_version": forms["version"],
                "input_digest": digest(canonical(authored)),
                "output_digest": digest(projection),
                "applied_defaults": sorted(applied, key=lambda a: a["path"]),
                "derived_values": [],
            }
        }
    )
    evidence = canonical(
        {
            "element_evidence": {
                "evidence_schema_version": 1,
                "output_digest": digest(projection),
                "receipt_digest": digest(receipt),
                "applied_defaults": sorted(inside, key=lambda a: a["path"]),
            }
        }
    )
    return projection, receipt, evidence


def relay_canonical(value):
    """The canonical bytes of a workflow input as the proof chain hashes them: sorted keys, no spaces, and the five
    characters the Go encoder escapes."""
    text = canonical(value).decode()
    for character in ("<", ">", "&", "\u2028", "\u2029"):
        text = text.replace(character, f"\\u{ord(character):04x}")
    return text.encode()


# the provider object the approved input names: placeholders, which a run against a real tenancy replaces
TARGET = {
    "host": "iaas.eu-frankfurt-1.oraclecloud.com",
    "base_path": "/20160918",
    "resource_id": "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexample",
    "scope_id": "ocid1.compartment.oc1..bbbbbbbbexample",
    "binding_digest": "sha256:" + "ab" * 32,
}


def workflow_input(schema, products, correspondence):
    """The whole workflow input of the composed acceptance run, as the author knows it before the run."""
    sample = ROOT / "cmd/relay/testdata/provider-schemas/sample-observe-request.json"
    binding = json.loads(sample.read_text())["binding"]
    resource = TARGET["resource_id"]
    binding.update(
        {
            name: TARGET[name]
            for name in ("host", "base_path", "resource_id", "binding_digest")
        }
    )
    if "key_id" in TARGET:
        binding["key_id"] = TARGET["key_id"]
    links = (
        "schema",
        "object",
        "receipt",
        "evidence",
        "map",
        "request",
        "observation",
    ) + (("references",) if TARGET.get("references") else ())
    members = {
        "schema_b64": schema,
        **{f"{name}_b64": value for name, value in products.items()},
    }
    if correspondence is not None:
        members["correspondence_b64"] = correspondence
    return {
        **{name: base64.b64encode(value).decode() for name, value in members.items()},
        "binding": binding,
        "scope_id": TARGET["scope_id"],
        "observed_kind": TARGET.get("observed_kind", "cic:network:vcn"),
        "requested_resource_id": resource,
        "registry_commit": "6db77d4",
        "verifiers": {
            link: {"id": "test", "version": "1", "source_pin": "test@1"}
            for link in links
        },
    }


def case(
    schema,
    document,
    capabilities,
    signer,
    correspondence=None,
    approve=False,
    members_of_release=None,
):
    """A whole consistent case: manifest, signature, document, schema and the three products."""
    forms = forms_identity()
    release = members_of_release or {
        "primitive_release": "v0.2.0",
        "primitive_source_commit": "73ae469",
        "primitive_build_hash": digest(b"synthetic primitive build"),
        "grammar_sha256": digest(b"synthetic grammar"),
        "grammar_schema_sha256": digest(b"synthetic grammar schema"),
    }
    identity = yaml.safe_load(schema)["spec"]["identity"]
    projection, receipt, evidence = materialise(
        schema, document, release, forms, capabilities
    )
    members = {
        "authored_document_digest": digest(document),
        "schema": {
            "digest": digest(schema),
            "name": identity["namespace"] + ":" + identity["kind"],
            "version": identity["version"],
        },
        "grammar": GRAMMAR,
        "access_keys": ACCESS,
        "capabilities": capabilities,
        "release": release,
        "forms": forms,
        "correspondence_digest": correspondence and digest(correspondence),
    }
    version, approved = 1, {}
    if approve or correspondence is not None:
        # version 2 approves the whole workflow input
        products = {
            "object_projection": projection,
            "receipt": receipt,
            "evidence": evidence,
        }
        given = workflow_input(schema, products, correspondence)
        version = 2
        members["workflow_input_digest"] = digest(relay_canonical(given))
        approved = {"workflow_input": relay_canonical(given).decode()}
    manifest = canonical(
        {"version": f"cic-materialization-manifest/{version}", **members}
    )
    return {
        "schema": schema.decode(),
        "document": document.decode(),
        "manifest": manifest.decode(),
        "signature": signer.envelope(manifest).decode(),
        "projection": projection.decode(),
        "receipt": receipt.decode(),
        "evidence": evidence.decode(),
        **approved,
    }


DEFAULTED = (
    b"spec:\n  identity:\n    kind: SyntheticDefaulted\n    namespace: cic:synthetic\n    version: v0.2.0\n"
    b"  config_surface:\n    nodes:\n"
    b"      - name: displayName\n        shape_type: scalar\n        scalar_type: string\n        mandatory: true\n"
    b"      - name: tier\n        shape_type: scalar\n        scalar_type: string\n        optional: true\n        default: standard\n"
)


def mapped(correspondence, document, state):
    """cic-object-request-map/2 of a document of authored scalars, and the observed side read from a provider state."""
    mappings = {
        f["source"]: f for f in yaml.safe_load(correspondence)["spec"]["fields"]
    }
    authored = yaml.safe_load(document)
    paths = ["$." + name for name in sorted(authored)]
    request_map = canonical(
        {
            "correspondence_digest": digest(correspondence),
            "intent": authored,
            "leaf_paths": paths,
            "plan": {
                "collections": [],
                "scalars": [{"compare": "exact", "path": path} for path in paths],
            },
            "plan_paths": paths,
        }
    )
    observed = {}
    for name in authored:
        value = state[mappings[name]["target"]]
        first = mappings[name]["operation"] == "first-element"
        observed[name] = value[0] if first else value
    return request_map, canonical(observed)


def mapped_case(signer):
    """A network object in the schema's own names, reaching the provider through a correspondence."""
    correspondence = release_vector("an accepted release of the network correspondence")
    document = b"cidr_block: 10.0.0.0/16\ndns_label: prod\n"
    built = case(
        release_vector("an accepted release of the network schema"),
        document,
        {"cidr_block": "implemented", "dns_label": "implemented"},
        signer,
        correspondence,
    )
    # the further element is neither compared nor asserted by first-element
    state = {"cidrBlocks": ["10.0.0.0/16", "10.1.0.0/16"], "dnsLabel": "prod"}
    request_map, observed = mapped(correspondence, document, state)
    return {
        **built,
        "correspondence": correspondence.decode(),
        "state": canonical(state).decode(),
        "mapped": request_map.decode(),
        "observed": observed.decode(),
    }


KEYED = (
    b"spec:\n  identity:\n    kind: SyntheticKeyed\n    namespace: cic:synthetic\n    version: v0.3.0\n"
    b"  config_surface:\n    nodes:\n"
    b"      - name: displayName\n        shape_type: scalar\n        scalar_type: string\n        mandatory: true\n"
    b"      - name: note\n        shape_type: scalar\n        scalar_type: string\n        optional: true\n"
    b"      - name: routes\n        shape_type: collection\n        collection_variant: list\n        optional: true\n"
    b"        item_fields:\n"
    b"          - name: to\n            shape_type: scalar\n            scalar_type: string\n            role: key\n"
    b"          - name: via\n            shape_type: scalar\n            scalar_type: string\n            optional: true\n"
    b"          - name: metric\n            shape_type: scalar\n            scalar_type: integer\n"
    b"            optional: true\n            default: 100\n"
)


def keyed_cases(signer):
    """The keyed list and authored absence cases of one schema."""
    documents = {
        # written in the reverse of the identity order, one element with the default left out
        "keyed": (
            b"displayName: d\nroutes:\n  - to: 192.168.0.0/16\n  - to: 10.0.0.0/8\n    via: g\n    metric: 7\n  - to: 172.16.0.0/12\n",
            ("displayName", "routes"),
        ),
        "empty": (b"displayName: d\nroutes: []\n", ("displayName", "routes")),
        "absent": (
            b"displayName: d\nauthored_absent:\n  - routes\n  - note\n",
            ("displayName", "note", "routes"),
        ),
    }
    return {
        name: case(KEYED, document, {f: "implemented" for f in fields}, signer)
        for name, (document, fields) in documents.items()
    }


def main():
    """Write the vectors."""
    author, plain, outsider = Signer(b"author"), Signer(b"plain"), Signer(b"outsider")
    trust = bundle(
        [
            {
                "key_id": author.key_id,
                "roles": ["artifact:sign"],
                "approves": [
                    "cic-materialization-manifest/1",
                    "cic-materialization-manifest/2",
                ],
            },
            {"key_id": plain.key_id, "roles": ["artifact:sign"]},
        ]
    )
    binding = case(
        release_vector("an accepted release of the binding schema"),
        b"displayName: prod-vcn\ndnsLabel: prod\n",
        {"displayName": "implemented", "dnsLabel": "implemented"},
        author,
    )
    # the same object, with the whole workflow input approved and no correspondence
    approved = case(
        release_vector("an accepted release of the binding schema"),
        b"displayName: prod-vcn\ndnsLabel: prod\n",
        {"displayName": "implemented", "dnsLabel": "implemented"},
        author,
        approve=True,
    )
    defaulted = case(
        DEFAULTED,
        b"displayName: prod-vcn\n",
        {"displayName": "implemented", "tier": "implemented"},
        author,
    )
    manifest = binding["manifest"].encode()
    signatures = {
        "plain": plain.envelope(manifest).decode(),
        "outsider": outsider.envelope(manifest).decode(),
        "countersign": author.envelope(manifest, "artifact:countersign").decode(),
    }
    out = {
        "forms": forms_identity(),
        "bundle": trust.decode(),
        "bundle_digest": digest(trust),
        "binding": binding,
        "approved": approved,
        "defaulted": defaulted,
        "network": mapped_case(author),
        **keyed_cases(author),
        "signatures": signatures,
    }
    (HERE / "vectors.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print("vectors written")


if __name__ == "__main__":
    main()
