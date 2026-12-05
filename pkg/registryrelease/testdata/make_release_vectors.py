#!/usr/bin/env python3
"""Reference vectors of the registry release verification, built without the Go implementation.

Signed files are written the way cic-schema-registry writes them (content, then the `release` and `cic_countersign`
blocks; ECDSA over the SHA-256 of the content, as `vault:v1:<base64>`), under a synthetic PKI whose private keys exist
only while this script runs. Each vector states the requirement codes a verifier has to arrive at; they follow from the
contract, not from running the Go code. Run it to write new keys, certificates and vectors into vectors.json.
"""

import base64
import datetime
import hashlib
import json
import pathlib

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

UTC = datetime.timezone.utc
START = datetime.datetime(2026, 1, 1, tzinfo=UTC)
END = datetime.datetime(2046, 1, 1, tzinfo=UTC)
NOW = "2026-12-05T12:00:00Z"
CONTENT = b"# a synthetic schema\nmetadata:\n  name: synthetic-schema\n  version: v0.1.0\nspec:\n  kind: Synthetic\n  fields:\n    - name\n"


class Identity:
    """A key and its certificate."""

    def __init__(self, common_name, issuer=None, ca=False):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "HU"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Synthetic"),
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )
        signer = issuer or self
        builder = (
            x509.CertificateBuilder()
            .subject_name(self.name)
            .issuer_name(signer.name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(START)
            .not_valid_after(END)
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=None), critical=True
            )
        )
        self.cert = builder.sign(signer.key, hashes.SHA256())

    @property
    def pem(self):
        """The certificate in PEM."""
        return self.cert.public_bytes(serialization.Encoding.PEM).decode()

    @property
    def spki(self):
        """The digest of the public key."""
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return "sha256:" + hashlib.sha256(der).hexdigest()

    @property
    def subject(self):
        """The subject as one string."""
        return self.cert.subject.rfc4514_string()

    def sign(self, digest):
        """A signature over a digest, written as the signing service writes it."""
        raw = self.key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return "vault:v1:" + base64.b64encode(raw).decode()


root = Identity("Synthetic Root", ca=True)
developers = Identity("Synthetic Developer CA", issuer=root, ca=True)
author = Identity("Synthetic Author", issuer=developers)
source = Identity("Synthetic Source CA", issuer=root, ca=True)
bystander = Identity("Synthetic Bystander", issuer=developers)
other_root = Identity("Synthetic Root", ca=True)
forged_source = Identity("Synthetic Source CA", issuer=other_root, ca=True)


def blocks(content, releaser=author, counter=source, carried=root):
    """The two signature blocks for a content."""
    digest = hashlib.sha256(content).digest()
    build_hash = base64.b64encode(digest).decode()
    return {
        "release": {
            "createdBy": {
                "name": "n",
                "email": "e@example.invalid",
                "certificate": releaser.pem,
            },
            "build_hash": build_hash,
            "sign": releaser.sign(digest),
        },
        "cic_countersign": {
            "authority": {
                "name": "synthetic",
                "certificate": counter.pem,
                "root_certificate": carried.pem,
            },
            "signed_payload": "build_hash",
            "sign": counter.sign(digest),
            "workflow": "synthetic",
            "ts": NOW,
        },
    }


def signed_file(content=CONTENT, change=None, **who):
    """A signed file; change edits the blocks after signing."""
    both = blocks(content, **who)
    if change:
        change(both)
    return content + yaml.safe_dump(both, sort_keys=False, width=4096).encode()


def entry(
    who, role, not_before="2026-01-01T00:00:00Z", not_after="2027-01-01T00:00:00Z"
):
    """An authorisation of the policy."""
    return {
        "role": role,
        "subject": who.subject,
        "spki_sha256": who.spki,
        "not_before": not_before,
        "not_after": not_after,
    }


def policy(**changes):
    """The synthetic trust policy, with changes."""
    document = {
        "kind": "CICRegistryTrustPolicy",
        "version": 1,
        "anchors": [{"certificate": root.pem, "state": "current"}],
        "intermediates": [developers.pem],
        "signers": [entry(author, "release"), entry(source, "countersign")],
        "revocations": [],
    }
    document.update(changes)
    return json.dumps(document, indent=1)


def revoked(who, kind, effective):
    """A revocation of the policy."""
    return [{"spki_sha256": who.spki, "kind": kind, "effective": effective}]


VECTORS: list[dict] = []


def vector(name, data, codes, trust=None, now=NOW, mode="current"):
    """One case: codes names the requirements that must not hold; every other one must."""
    VECTORS.append(
        {
            "name": name,
            "file": data.decode(),
            "policy": trust or policy(),
            "now": now,
            "mode": mode,
            "codes": codes,
        }
    )


def unevaluated(code):
    """The codes of a file that cannot be taken apart."""
    rest = (
        "release_signature",
        "countersignature",
        "certificate_chain",
        "signer_authorization",
        "revocation",
    )
    return {"content_integrity": code, **{name: "NOT_EVALUATED" for name in rest}}


BINDING = (
    b"# a synthetic schema release of the binding acceptance\n"
    b"metadata:\n  name: synthetic-network-space\n  version: v0.1.0\n"
    b"spec:\n  identity:\n    kind: SyntheticNetworkSpace\n    namespace: cic:synthetic\n    version: v0.1.0\n"
    b"  config_surface:\n    nodes:\n"
    b"      - name: displayName\n        shape_type: scalar\n        scalar_type: string\n        mandatory: true\n"
    b"      - name: dnsLabel\n        shape_type: scalar\n        scalar_type: string\n        optional: true\n"
)

# a network schema in the registry's own naming, and the correspondence that maps it to the provider's attributes
NETWORK = (
    b"# a synthetic network schema release of the mapped acceptance\n"
    b"metadata:\n  name: synthetic-network\n  version: v0.1.0\n"
    b"spec:\n  identity:\n    kind: SyntheticNetwork\n    namespace: cic:synthetic\n    version: v0.1.0\n"
    b"  config_surface:\n    nodes:\n"
    b"      - name: cidr_block\n        shape_type: scalar\n        scalar_type: string\n        mandatory: true\n"
    b"      - name: dns_label\n        shape_type: scalar\n        scalar_type: string\n        optional: true\n"
)
CORRESPONDENCE = (
    b"# a synthetic provider correspondence release of the mapped acceptance\n"
    b"metadata:\n  name: synthetic-network-correspondence\n  version: v0.1.0\n"
    b"spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/1\n"
    b"  source:\n    schema: cic:synthetic:SyntheticNetwork\n    version: v0.1.0\n"
    b"  target:\n    representation: oci:core:Vcn\n    observed_kind: cic:network:vcn\n"
    b"  fields:\n"
    b"    - source: cidr_block\n      target: cidrBlocks\n      operation: first-element\n"
    b"    - source: dns_label\n      target: dnsLabel\n      operation: direct\n"
)

good = signed_file()
altered = good.replace(b"kind: Synthetic", b"kind: Altered!!")
vector("accepted", good, {})
vector(
    "an accepted release of the binding schema",
    signed_file(content=BINDING),
    {},
    # authorised as long as the certificates live: the acceptance verifies it at the wall clock
    policy(
        signers=[
            entry(author, "release", not_after="2046-01-01T00:00:00Z"),
            entry(source, "countersign", not_after="2046-01-01T00:00:00Z"),
        ]
    ),
)
vector(
    "an accepted release of the network schema",
    signed_file(content=NETWORK),
    {},
    # authorised as long as the certificates live: the acceptance verifies it at the wall clock
    policy(
        signers=[
            entry(author, "release", not_after="2046-01-01T00:00:00Z"),
            entry(source, "countersign", not_after="2046-01-01T00:00:00Z"),
        ]
    ),
)
vector(
    "an accepted release of the network correspondence",
    signed_file(content=CORRESPONDENCE),
    {},
    # authorised as long as the certificates live: the acceptance verifies it at the wall clock
    policy(
        signers=[
            entry(author, "release", not_after="2046-01-01T00:00:00Z"),
            entry(source, "countersign", not_after="2046-01-01T00:00:00Z"),
        ]
    ),
)
vector(
    "altered content",
    altered,
    {
        "content_integrity": "BUILD_HASH_MISMATCH",
        "release_signature": "SIGNATURE_INVALID",
        "countersignature": "SIGNATURE_INVALID",
    },
)
vector(
    "a repeated block appended after the signatures",
    good + b"spec:\n  kind: Appended\n",
    unevaluated("MALFORMED_FILE"),
)
vector(
    "a new key appended after the signatures",
    good + b"extra:\n  a: 1\n",
    unevaluated("UNCOVERED_CONTENT"),
)
vector(
    "an unsigned envelope member",
    good.replace(b"release:\n", b"release:\n  envelope: 2\n", 1),
    unevaluated("UNSUPPORTED_ENVELOPE"),
)
vector(
    "an unknown member in a block",
    good.replace(b"release:\n", b"release:\n  note: x\n", 1),
    unevaluated("UNCOVERED_CONTENT"),
)
vector(
    "a key written twice in the content",
    signed_file(CONTENT + b"spec:\n  kind: Twice\n"),
    unevaluated("MALFORMED_FILE"),
)
vector("a second document", good + b"---\na: 1\n", unevaluated("MALFORMED_FILE"))
vector("no signature", CONTENT, unevaluated("NOT_SIGNED"))
vector(
    "release signature of another key",
    signed_file(
        change=lambda b: b["release"].update(
            sign=bystander.sign(hashlib.sha256(CONTENT).digest())
        )
    ),
    {"release_signature": "SIGNATURE_INVALID"},
)
vector(
    "countersignature of another key",
    signed_file(
        change=lambda b: b["cic_countersign"].update(
            sign=bystander.sign(hashlib.sha256(CONTENT).digest())
        )
    ),
    {"countersignature": "SIGNATURE_INVALID"},
)
vector(
    "another payload binding",
    signed_file(change=lambda b: b["cic_countersign"].update(signed_payload="file")),
    {"countersignature": "PAYLOAD_BINDING_UNSUPPORTED"},
)
vector(
    "a chain the writer made up",
    signed_file(counter=forged_source, carried=other_root),
    {
        "certificate_chain": "CHAIN_NOT_ANCHORED",
        "signer_authorization": "SIGNER_NOT_AUTHORIZED",
    },
)
vector(
    "the intermediate is not supplied",
    good,
    {"certificate_chain": "CHAIN_NOT_ANCHORED"},
    policy(intermediates=[]),
)
vector(
    "another root carried",
    signed_file(carried=other_root),
    {"certificate_chain": "CARRIED_ROOT_DISAGREES"},
)
vector(
    "a valid certificate without authorisation",
    signed_file(releaser=bystander),
    {"signer_authorization": "SIGNER_NOT_AUTHORIZED"},
)
vector(
    "authorised for the other role only",
    good,
    {"signer_authorization": "SIGNER_NOT_AUTHORIZED"},
    policy(signers=[entry(author, "countersign"), entry(source, "countersign")]),
)
vector(
    "one identity in both roles",
    signed_file(counter=author),
    {"signer_authorization": "ROLES_NOT_SEPARATED"},
    policy(signers=[entry(author, "release"), entry(author, "countersign")]),
)
vector(
    "authorisation window over",
    good,
    {"signer_authorization": "SIGNER_NOT_AUTHORIZED"},
    policy(
        signers=[
            entry(author, "release", not_after="2026-12-05T12:00:00Z"),
            entry(source, "countersign"),
        ]
    ),
)
vector(
    "a revocation of another key",
    good,
    {},
    policy(revocations=revoked(bystander, "key_compromised", NOW)),
)
vector(
    "authorisation ended",
    good,
    {"revocation": "SIGNER_REVOKED"},
    policy(revocations=revoked(author, "authorization_ended", NOW)),
)
vector(
    "authorisation ending later",
    good,
    {},
    policy(revocations=revoked(author, "authorization_ended", "2026-12-06T00:00:00Z")),
)
vector(
    "compromised key, dated later",
    good,
    {"revocation": "SIGNER_REVOKED"},
    policy(revocations=revoked(source, "key_compromised", "2030-01-01T00:00:00Z")),
)
vector(
    "certificates expired",
    good,
    {
        "certificate_chain": "CHAIN_NOT_ANCHORED",
        "signer_authorization": "SIGNER_NOT_AUTHORIZED",
    },
    now="2047-01-01T00:00:00Z",
)
for state in ("historical", "withdrawn"):
    vector(
        f"{state} anchor",
        good,
        {"certificate_chain": "ANCHOR_NOT_CURRENT"},
        policy(anchors=[{"certificate": root.pem, "state": state}]),
    )
vector(
    "historical check without time evidence",
    good,
    {"time_semantics": "TIME_EVIDENCE_REQUIRED"},
    mode="historical",
)

if __name__ == "__main__":
    pathlib.Path(__file__).with_name("vectors.json").write_text(
        json.dumps({"vectors": VECTORS}, indent=1) + "\n", encoding="ascii"
    )
