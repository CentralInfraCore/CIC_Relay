"""Regenerate reference-results.json: the Python reference model's verdict for every shared release-admission vector.

The reference model (admission.py, verify_status.py) is the INDEPENDENT oracle the Go package is compared against; this driver is
executable code under the repository's Python gates, and tests/test_tools/test_releaseadmission_ref.py proves that the checked-in
results are exactly what it produces.
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from .admission import accept_rotation, admission
from .verify_status import Policy, VerifierState, admit, check_head, parse_ts


def _state(res_state: VerifierState) -> dict[str, Any]:
    """The persisted verifier state in its wire form."""
    return {
        "high_water_sequence": res_state.high_water_sequence,
        "high_water_root": res_state.high_water_root,
    }


def generate(vectors_dir: Path) -> dict[str, Any]:
    """Run every status, admission and rotation vector of ``vectors_dir`` through the reference model."""
    out: dict[str, Any] = {"status": [], "admission": [], "rotation": []}
    status = json.loads(
        (vectors_dir / "status-vectors.json").read_text(encoding="utf-8")
    )["vectors"]
    for c in status:
        st = VerifierState(
            c["state"]["high_water_sequence"], c["state"]["high_water_root"]
        )
        pol = Policy(
            timedelta(hours=c["policy"]["max_age_hours"]),
            c["policy"]["minimum_head_sequence"],
        )
        res = check_head(c["head"], c["records"], st, pol, parse_ts(c["now"]))
        out["status"].append(
            {
                "id": c["id"],
                "head": res.code,
                "admit": admit(
                    c["probe"]["schema"],
                    c["probe"]["content_digest"],
                    res,
                    c["records"],
                ),
                "state": _state(res.state),
            }
        )
    adm = json.loads(
        (vectors_dir / "admission-vectors.json").read_text(encoding="utf-8")
    )
    for c in adm["admission"]:
        st = VerifierState(
            c["state"]["high_water_sequence"], c["state"]["high_water_root"]
        )
        r = admission(
            c["artifact"],
            c["schema"],
            c["records"],
            c["head"],
            c["bundle"],
            c["operator"],
            st,
            timedelta(hours=c["policy"]["max_age_hours"]),
            parse_ts(c["now"]),
            c["time_evidence"],
        )
        r["state"] = _state(r["state"])
        out["admission"].append({"id": c["id"], **r})
    for c in adm["rotation"]:
        out["rotation"].append(
            {"id": c["id"], "code": accept_rotation(c["current"], c["rotation"])}
        )
    return out


def main(argv: list[str]) -> int:
    """CLI: ``generate_results <vectors-dir> <output.json>``."""
    results = generate(Path(argv[1]))
    Path(argv[2]).write_text(
        json.dumps(results, indent=1, ensure_ascii=False), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
