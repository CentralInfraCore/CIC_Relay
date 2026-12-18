#!/usr/bin/env python3
# Independent recomputation of the canonical bytes and digests of the Decision and Approval payload vectors.
# Stdlib only; run as: python3 -I make_approval_vectors.py vectors-input.json > vectors-expected.json
# Canonical JSON here: UTF-8, keys sorted, no whitespace. It does not import anything from the Go code.
import hashlib
import json
import sys


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def main(path):
    with open(path, "r", encoding="utf-8") as f:
        vectors = json.load(f)
    out = []
    for v in vectors:
        payload = dict(v["payload"])
        dec = canon(v["decision"])
        pl = canon(payload)
        out.append(
            {
                "name": v["name"],
                "decision_canonical": dec,
                "decision_digest": digest(dec),
                "payload_canonical": pl,
                "approval_digest": digest(pl),
                "signed_message_hex": ("CICAPPROVALv1\n" + pl).encode("utf-8").hex(),
            }
        )
    sys.stdout.write(json.dumps(out, indent=1, sort_keys=True) + "\n")


main(sys.argv[1])
