#!/usr/bin/env python3
# Independent recomputation of the member_contract digest, the scs digest, the derived request body, canonical_prr_digest
# and request_body_sha256 of the vectors in vectors-input.json. Stdlib only; run as:
#   python3 -I make_realization_vectors.py vectors-input.json > vectors-expected.json
# It does not import anything from the Go code. It reimplements only the derivation of the three semantics (with the contract's unchanged: carry|omit) and the
# canonical form (serializer cic-canonical-json-v1: keys sorted, no whitespace, the JSON string escaping of Go's encoding/json
# including the HTML-safe escapes); it does not reimplement any refusal rule.
import hashlib
import json
import sys

PRR_DOMAIN = "CICPRRv1\n"


def enc_str(s):
    out = ['"']
    for ch in s:
        c = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif c < 0x20 or ch in "<>&" or c in (0x2028, 0x2029):
            out.append("\\u%04x" % c)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canon(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return enc_str(v)
    if isinstance(v, list):
        return "[" + ",".join(canon(e) for e in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(enc_str(k) + ":" + canon(v[k]) for k in sorted(v)) + "}"
    raise TypeError(type(v))


def digest(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def canonical_contract(c):
    doc = {
        k: c[k] for k in ("kind", "contract_id", "version", "serializer_id", "measured")
    }
    if "measurement_evidence_digest" in c:
        doc["measurement_evidence_digest"] = c["measurement_evidence_digest"]
    members = []
    for m in sorted(c["members"], key=lambda m: m["body_member"]):
        mm = dict(m)
        for k in ("covers", "mutable", "carried", "reserved", "volatile"):
            mm[k] = sorted(m[k])
        members.append(mm)
    doc["members"] = members
    return canon(doc)


def matches(pat, path):
    if pat.endswith(".*"):
        prefix = pat[:-1]
        rest = path[len(prefix) :]
        return path.startswith(prefix) and rest != "" and "." not in rest
    return pat == path


def class_of(m, provider):
    # most specific matching pattern wins (an exact path beats a wildcard); admission guarantees no ties
    best, cls = 0, None
    for name in ("mutable", "carried", "reserved"):
        for pat in m[name]:
            if matches(pat, provider):
                spec = 1 if pat.endswith(".*") else 2
                if spec > best:
                    best, cls = spec, name
    return cls


def derive(contract, observed, scs):
    body = {}
    for m in sorted(contract["members"], key=lambda m: m["body_member"]):
        name = m["body_member"]
        cov = m["covers"][0]
        sem = m["semantics"]
        changes = {p: c for p, c in scs["changes"].items() if matches(cov, p)}
        if not changes:
            # no approved change: the member is emitted only if the contract says "carry", and then only with what it carries
            if m["unchanged"] != "carry":
                continue
            if sem == "replace-scalar":
                if cov in observed and class_of(m, name) == "carried":
                    body[name] = observed[cov]
            elif sem == "merge-keys":
                prefix = cov[:-1]
                out = {
                    p[len(prefix) :]: v
                    for p, v in observed.items()
                    if matches(cov, p)
                    and class_of(m, name + "." + p[len(prefix) :]) == "carried"
                }
                if out:
                    body[name] = out
            elif sem == "replace-whole-map":
                prefix = cov[:-1]
                body[name] = {
                    p[len(prefix) :]: v for p, v in observed.items() if matches(cov, p)
                }
            else:
                raise ValueError(sem)
            continue
        if sem == "replace-scalar":
            body[name] = changes[cov]["to"]
            continue
        prefix = cov[:-1]
        if sem == "merge-keys":
            body[name] = {p[len(prefix) :]: c["to"] for p, c in changes.items()}
        elif sem == "replace-whole-map":
            out = {p[len(prefix) :]: v for p, v in observed.items() if matches(cov, p)}
            for p, c in changes.items():
                if "to" in c:
                    out[p[len(prefix) :]] = c["to"]
                else:
                    out.pop(p[len(prefix) :], None)
            body[name] = out
        else:
            raise ValueError(sem)
    return body


def main(path):
    with open(path, "r", encoding="utf-8") as f:
        vectors = json.load(f)
    out = []
    for v in vectors:
        contract = dict(v["contract"])
        cc = canonical_contract(contract)
        sc = canon(v["scs"])
        body = canon(derive(contract, v["observed"], v["scs"]))
        out.append(
            {
                "name": v["name"],
                "contract_canonical": cc,
                "contract_digest": digest(cc.encode("utf-8")),
                "scs_canonical": sc,
                "scs_digest": digest(sc.encode("utf-8")),
                "body_canonical": body,
                "canonical_prr_digest": digest((PRR_DOMAIN + body).encode("utf-8")),
                "request_body_sha256": digest(body.encode("utf-8")),
                "serializer_id": contract["serializer_id"],
            }
        )
    sys.stdout.write(json.dumps(out, indent=1, sort_keys=True) + "\n")


main(sys.argv[1])
