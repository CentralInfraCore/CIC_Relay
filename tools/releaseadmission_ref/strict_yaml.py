"""CICYAMLv1: the strict YAML profile of the content identity, as an INDEPENDENT Python implementation of the contract.

Not PyYAML's defaults and not any Go library's: both implementations follow the contract and are compared on a corpus.
Run:  python -m tools.releaseadmission_ref.strict_yaml corpus.json results.json   (PyYAML supplies the event stream only; no implicit resolver is used)
"""

import hashlib
import json
import re
import sys

import yaml

NULL = re.compile(r"^(null|~|)$")
BOOL = re.compile(r"^(true|false)$")
INT = re.compile(r"^(0|-?[1-9][0-9]*)$")
AMBIGUOUS = [
    re.compile(r"(?i)^(y|n|yes|no|on|off|true|false|null|~)$"),
    re.compile(r"^[-+]?[0-9][0-9_]*$"),
    re.compile(r"^[-+]?([0-9][0-9_]*)?\.[0-9_]*([eE][-+]?[0-9]+)?$"),
    re.compile(r"^[-+]?[0-9][0-9_]*[eE][-+]?[0-9]+$"),
    re.compile(r"^[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?$"),
    re.compile(r"^[-+]?0[xXoObB][0-9a-fA-F_]+$"),
    re.compile(r"(?i)^[-+]?\.(inf|nan)$"),
    re.compile(r"^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt ].*)?$"),
    re.compile(r"^(<<|=)$"),
]


class Refused(Exception):
    """A violation of the profile, with its category."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def build(events):
    """Events to a small tree: ('scalar', value, style, anchor, tag) | ('seq', items, anchor, tag) | ('map', pairs, anchor, tag) | ('alias',)."""
    stack = []
    root = []
    docs = 0

    def add(node):
        if stack:
            container = stack[-1]
            container[1].append(node)
        else:
            root.append(node)

    for ev in events:
        if isinstance(ev, yaml.DocumentStartEvent):
            docs += 1
        elif isinstance(ev, yaml.AliasEvent):
            add(("alias",))
        elif isinstance(ev, yaml.ScalarEvent):
            add(("scalar", ev.value, ev.style, ev.anchor, ev.tag))
        elif isinstance(ev, yaml.SequenceStartEvent):
            node = ["seq", [], ev.anchor, ev.tag]
            add(node)
            stack.append(node)
        elif isinstance(ev, yaml.MappingStartEvent):
            node = ["map", [], ev.anchor, ev.tag]
            add(node)
            stack.append(node)
        elif isinstance(ev, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
            stack.pop()
    return docs, root


def structural(node):
    """Document-wide: aliases, anchors, explicit tags, duplicate keys, in document order."""
    if node[0] == "alias":
        raise Refused("ALIAS")
    anchor, tag = (node[3], node[4]) if node[0] == "scalar" else (node[2], node[3])
    if anchor is not None:
        raise Refused("ANCHOR")
    if tag is not None:
        raise Refused("TAG")
    if node[0] == "seq":
        for item in node[1]:
            structural(item)
    elif node[0] == "map":
        pairs = [node[1][i : i + 2] for i in range(0, len(node[1]), 2)]
        seen = set()
        for k, v in pairs:
            structural(k)
            if k[0] == "scalar":
                if k[1] in seen:
                    raise Refused("DUPLICATE_KEY")
                seen.add(k[1])
            structural(v)


def scalar_value(node):
    """Type one scalar node under the profile, or refuse it as ambiguous."""
    _, text, style, _, _ = node
    if style is not None:  # any quoted or block style: a string
        return text
    if NULL.match(text):
        return None
    if BOOL.match(text):
        return text == "true"
    if INT.match(text):
        return int(text)
    if any(p.match(text) for p in AMBIGUOUS):
        raise Refused("AMBIGUOUS_SCALAR")
    return text


def value(node):
    """The canonical value of a node: scalars typed by the profile, mappings with string keys only."""
    if node[0] == "scalar":
        return scalar_value(node)
    if node[0] == "seq":
        return [value(i) for i in node[1]]
    out = {}
    pairs = [node[1][i : i + 2] for i in range(0, len(node[1]), 2)]
    for k, v in pairs:
        if k[0] != "scalar":
            raise Refused("NON_STRING_KEY")
        kv = scalar_value(k)
        if not isinstance(kv, str):
            raise Refused("NON_STRING_KEY")
        out[kv] = value(v)
    return out


def canonical(obj):
    """The placeholder canonical digest of a value: sorted compact JSON, sha256."""
    raw = json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def content_digest(payload):
    """The content digest of the `spec` of a payload under CICYAMLv1, or a Refused with its category."""
    try:
        docs, root = build(yaml.parse(payload))
    except yaml.YAMLError:
        raise Refused("PARSE_ERROR") from None
    if docs != 1:
        raise Refused("MULTI_DOCUMENT" if docs > 1 else "NO_DOCUMENT")
    top = root[0]
    if top[0] != "map":
        raise Refused("NOT_A_MAPPING")
    structural(top)
    pairs = [top[1][i : i + 2] for i in range(0, len(top[1]), 2)]
    spec = [v for k, v in pairs if k[0] == "scalar" and k[1] == "spec"]
    if not spec:
        raise Refused("NO_SPEC")
    return canonical({"spec": value(spec[0])})


def main(corpus_path, out_path):
    """Run every case of a corpus file and write the outcomes."""
    cases = json.load(open(corpus_path, encoding="utf-8"))["cases"]
    out = []
    for c in cases:
        try:
            out.append({"id": c["id"], "digest": content_digest(c["yaml"])})
        except Refused as e:
            out.append({"id": c["id"], "refused": e.code})
    json.dump(out, open(out_path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
