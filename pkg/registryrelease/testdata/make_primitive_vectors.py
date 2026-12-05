#!/usr/bin/env python3
"""Synthetic PrimitiveRelease records of envelope 3, built without the Go implementation.

A record is hashed and written the way the cic-primitives compiler does it (json.dumps with sorted keys and no spaces
over the whole record but release.sign, release.build_hash and cic_countersign; yaml.safe_dump of the file), under the
synthetic PKI of make_release_vectors.py. The grammar files are synthetic too: they stand under a synthetic grammar pin.
Run it to write new keys, certificates and vectors into primitive_vectors.json.
"""

import base64
import hashlib
import json
import pathlib

import make_release_vectors as r
import yaml

VERSION = "9.9.0"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
CHECKER = "proposals/atom-grammar/check_grammar.py"
SCHEMA = "proposals/atom-grammar/instance-grammar.schema.yaml"
FILES = {
    "LICENSE.md": "synthetic licence\n",
    CHECKER: "# synthetic checker\n",
    SCHEMA: "synthetic: grammar\n",
}
# strings and scalars on which a careless reading differs from the compiler's
AWKWARD: dict[str, object] = {
    "text": 'quote " backslash \\ tab \t newline \n control \x01 del \x7f accent é astral \U0001f600 < > &',
    "yaml11": [
        "yes",
        "no",
        "on",
        "0123",
        "1_000",
        "1:30",
        "2026-01-01",
        "1.5",
        "null",
        "~",
        "",
    ],
    "plain": [True, False, None, 0, -7, 12345678901234567890, "0.2.1", "v1", "a b"],
    "long": "word " * 60,
    "empty": [{}, []],
}


def sha(text):
    """sha256:<hex> of a text."""
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def manifest(files):
    """The sha256sum text of the files in path order."""
    return "".join(f"{sha(files[p])[7:]}  {p}\n" for p in sorted(files, key=str.encode))


def b64_of(text):
    """base64 of the sha256 of a text."""
    return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


def record(change=None, releaser=None):
    """A signed record; change edits the record before it is signed."""
    releaser = releaser or r.author
    bundle = {
        "kind": "PrimitiveRelease",
        "version": VERSION,
        "specs": [{"id": "awkward", "spec": AWKWARD}],
        "provenance": {
            "envelope": 3,
            "source_commit": COMMIT,
            "grammar_sha256": b64_of(FILES[CHECKER]),
            "grammar_schema_sha256": b64_of(FILES[SCHEMA]),
        },
        "artifacts": {
            "manifest_digest": sha(manifest(FILES)),
            "files": [
                {"path": p, "digest": sha(FILES[p])}
                for p in sorted(FILES, key=str.encode)
            ],
        },
        "release": {
            "envelope": 3,
            "createdBy": {"name": "synthetic", "certificate": releaser.pem},
        },
    }
    if change:
        change(bundle)
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(canonical).digest()
    blocks = r.blocks(canonical)
    bundle["release"]["build_hash"] = base64.b64encode(digest).decode()
    bundle["release"]["sign"] = releaser.sign(digest)
    bundle["cic_countersign"] = blocks["cic_countersign"]
    bundle["cic_countersign"]["sign"] = r.source.sign(digest)
    return (
        yaml.safe_dump(bundle, sort_keys=False, allow_unicode=False),
        "sha256:" + digest.hex(),
    )


def main():
    """Write the vectors."""
    accepted, build_hash = record()
    out = {
        "now": r.NOW,
        "policy": r.policy(),
        "grammar": "synthetic-grammar-" + sha(manifest(FILES))[7:15],
        "pin": {
            "manifest": sha(manifest(FILES)),
            "files": {p: sha(t) for p, t in FILES.items()},
        },
        "files": FILES,
        "accepted": accepted,
        "release": {
            "primitive_release": "v" + VERSION,
            "primitive_source_commit": COMMIT,
            "primitive_build_hash": build_hash,
            "grammar_sha256": sha(FILES[CHECKER]),
            "grammar_schema_sha256": sha(FILES[SCHEMA]),
        },
    }

    def art(bundle, files):
        """Release these files in a record."""
        bundle["artifacts"] = {
            "manifest_digest": sha(manifest(files)),
            "files": [
                {"path": p, "digest": sha(files[p])}
                for p in sorted(files, key=str.encode)
            ],
        }

    other = dict(FILES, **{CHECKER: "# another checker\n"})
    changes = {
        # signed correctly, refused for what they say
        "checker_released_with_other_bytes": lambda b: art(b, other),
        "file_not_released": lambda b: art(
            b, {p: t for p, t in FILES.items() if p != "LICENSE.md"}
        ),
        "provenance_disagrees": lambda b: b["provenance"].update(
            grammar_sha256=b64_of("other")
        ),
        "provenance_absent": lambda b: b["provenance"].pop("grammar_schema_sha256"),
        "commit_short": lambda b: b["provenance"].update(source_commit=COMMIT[:7]),
        "envelope_2": lambda b: (
            b["provenance"].update(envelope=2),
            b["release"].update(envelope=2),
        ),
        "envelopes_differ": lambda b: b["provenance"].update(envelope=2),
        "manifest_digest_wrong": lambda b: b["artifacts"].update(
            manifest_digest=sha("x")
        ),
        "artifacts_unordered": lambda b: b["artifacts"]["files"].reverse(),
        "artifact_path_dots": lambda b: art(b, dict(FILES, **{"a/../b": "x"})),
        "artifacts_empty": lambda b: b["artifacts"].update(files=[]),
        "not_a_primitive_release": lambda b: b.update(kind="Other"),
    }
    out["changed"] = {name: record(change)[0] for name, change in changes.items()}
    out["unauthorized"] = record(releaser=r.source)[0]
    path = pathlib.Path(__file__).with_name("primitive_vectors.json")
    path.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
