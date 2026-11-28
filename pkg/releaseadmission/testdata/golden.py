import json, sys
from datetime import timedelta
from admission import admission, accept_rotation
from verify_status import VerifierState, Policy, check_head, admit, parse_ts, canonical_digest, root_digest

out = {"status": [], "admission": [], "rotation": []}
sv = json.load(open("vectors.json"))["vectors"]
for c in sv:
    st = VerifierState(c["state"]["high_water_sequence"], c["state"]["high_water_root"])
    res = check_head(c["head"], c["records"], st, Policy(timedelta(hours=c["policy"]["max_age_hours"]), c["policy"]["minimum_head_sequence"]), parse_ts(c["now"]))
    out["status"].append({"id": c["id"], "head": res.code, "admit": admit(c["probe"]["schema"], c["probe"]["content_digest"], res, c["records"]),
                          "state": {"high_water_sequence": res.state.high_water_sequence, "high_water_root": res.state.high_water_root}})
av = json.load(open("admission-vectors.json"))
for c in av["admission"]:
    st = VerifierState(c["state"]["high_water_sequence"], c["state"]["high_water_root"])
    r = admission(c["artifact"], c["schema"], c["records"], c["head"], c["bundle"], c["operator"], st, timedelta(hours=c["policy"]["max_age_hours"]), parse_ts(c["now"]), c["time_evidence"])
    r["state"] = {"high_water_sequence": r["state"].high_water_sequence, "high_water_root": r["state"].high_water_root}
    out["admission"].append({"id": c["id"], **r})
for c in av["rotation"]:
    out["rotation"].append({"id": c["id"], "code": accept_rotation(c["current"], c["rotation"])})
json.dump(out, open("/out/reference-results.json", "w"), indent=1, ensure_ascii=False)
print(len(out["status"]), len(out["admission"]), len(out["rotation"]))
