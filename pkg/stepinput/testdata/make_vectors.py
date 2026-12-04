#!/usr/bin/env python3
"""Reference vectors of the composed step input, built without the Go implementation (contract IC-1..IC-6).

The canonical form is restated here from the contract: object keys in byte order, no space, Go's string escapes
(<, >, &, U+2028 and U+2029 written as \\u escapes), integers as written. Run it to rewrite vectors.json.
"""

import base64
import hashlib
import json
import pathlib


def canonical(value):
    """The canonical bytes of a value of the profile."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for char in "<>&\u2028\u2029":
        text = text.replace(char, "\\u%04x" % ord(char))
    return text.encode("utf-8")


def vector(name, declaration, members, sources):
    """One accepted vector: members are (target, variable, member or None, as_base64)."""
    parsed = {key: json.loads(raw) for key, raw in sources.items()}
    out = {}
    for target, key, member, as_base64 in members:
        value = parsed[key] if member is None else parsed[key][member]
        out[target] = (
            base64.b64encode(canonical(value)).decode() if as_base64 else value
        )
    composed = canonical(out)
    return {
        "name": name,
        "declaration": declaration,
        "sources": sources,
        "canonical_sources": {
            key: canonical(value).decode("utf-8") for key, value in parsed.items()
        },
        "composed": composed.decode("utf-8"),
        "digest": "sha256:" + hashlib.sha256(composed).hexdigest(),
    }


OBSERVE = (
    '{ "status": "ok", "result": {"state": {"displayName": "prod <vcn> & co", "cidrBlocks": ["10.0.0.0/16"],'
    ' "isIpv6": false, "ttl": null}, "provider_metadata": {"etag": "e-1", "note": "\\u00e1rv\u00edz \\ud83d\\ude00 \\u2028"}} }'
)
INPUT = '{"scope_id":"scope-1","schema_b64":"c2NoZW1h","unused":"x"}'

ACCEPTED = [
    vector(
        "observation, schema and scope",
        "{observation_b64=observed.result#b64, schema_b64=input.schema_b64, scope_id=input.scope_id}",
        [
            ("observation_b64", "observed", "result", True),
            ("schema_b64", "input", "schema_b64", False),
            ("scope_id", "input", "scope_id", False),
        ],
        {"observed": OBSERVE, "input": INPUT},
    ),
    vector(
        "whole values and the largest integers",
        "{Z=k, a=k#b64, n=n}",
        [("Z", "k", None, False), ("a", "k", None, True), ("n", "n", None, False)],
        {
            "k": '[ 9007199254740991, -9007199254740991, 0, {"b": 1, "A": 2, "a": 3} ]',
            "n": "-7",
        },
    ),
]

REFUSED = [
    {
        "name": "above 2^53-1",
        "declaration": "{a=k}",
        "sources": {"k": "9007199254740992"},
        "code": "COMPOSE_NUMERIC_PROFILE",
    },
    {
        "name": "rounds to a neighbour",
        "declaration": "{a=k.v}",
        "sources": {"k": '{"v":9007199254740993}'},
        "code": "COMPOSE_NUMERIC_PROFILE",
    },
    {
        "name": "another writing of an integer",
        "declaration": "{a=k}",
        "sources": {"k": "1.0"},
        "code": "COMPOSE_NUMERIC_PROFILE",
    },
    {
        "name": "beside the taken member",
        "declaration": "{a=k.v}",
        "sources": {"k": '{"v":"x","w":0.5}'},
        "code": "COMPOSE_NUMERIC_PROFILE",
    },
    {
        "name": "repeated key",
        "declaration": "{a=k}",
        "sources": {"k": '{"v":1,"v":2}'},
        "code": "COMPOSE_TEXT",
    },
    {
        "name": "unpaired surrogate",
        "declaration": "{a=k}",
        "sources": {"k": '"\\ud800"'},
        "code": "COMPOSE_TEXT",
    },
    {
        "name": "missing member",
        "declaration": "{a=k.v}",
        "sources": {"k": '{"status":"error"}'},
        "code": "COMPOSE_SOURCE",
    },
    {
        "name": "targets out of order",
        "declaration": "{b=k, a=k}",
        "sources": {"k": '"x"'},
        "code": "COMPOSE_SYNTAX",
    },
]

if __name__ == "__main__":
    document = {"accepted": ACCEPTED, "refused": REFUSED}
    pathlib.Path(__file__).with_name("vectors.json").write_text(
        json.dumps(document, indent=1, ensure_ascii=True) + "\n", encoding="ascii"
    )
