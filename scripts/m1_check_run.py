# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
"""Check one M1 binary run: what the stub received, what the relay recorded, and what o1verify says about it.
usage: m1_check_run.py <output-dir> <repo-dir> <o1verify-binary>
"""

import json
import pathlib
import shutil
import sys

out, repo, verifier = (
    pathlib.Path(sys.argv[1]),
    sys.argv[2],
    pathlib.Path(sys.argv[3]).resolve(),
)
sys.path.insert(0, repo + "/scripts")
sys.dont_write_bytecode = True
import wp4_verify_packages as wp4  # noqa: E402

stub = out / "log/stub-requests.jsonl"
if stub.exists():  # a rehearsal: the stand-in recorded what reached it
    requests = [json.loads(line) for line in stub.read_text().splitlines()]
    assert len(requests) == 1, "the provider received %d requests" % len(requests)
    auth = requests[0]["headers"].get("authorization", "")
    assert (
        requests[0]["method"] == "GET"
        and auth.startswith("Signature ")
        and 'algorithm="rsa-sha256"' in auth
    )
    print("stand-in: one signed GET")

trace = out / "run/trace"
chains = [p for p in trace.glob("*.json") if p.name.count(".") == 1]
assert len(chains) == 1, "recorded chains: %d" % len(chains)
chain = chains[0].name[: -len(".json")]
package = out / "package"
package.mkdir()
for part in (
    "",
    ".interactions",
    ".decisions",
    ".contexts",
    ".persistence",
    ".attestation",
):
    shutil.copy(
        trace / (chain + part + ".json"),
        package / ((part or ".artifact")[1:] + ".json"),
    )
shutil.copytree(trace / "objects", package / "objects")
shutil.copytree(out / "release/verify", package, dirs_exist_ok=True)
code, result = wp4.verify(package.resolve(), verifier, None)
(out / "verification.json").write_text(json.dumps(result, indent=2) + "\n")
result = result["result"]
response = (out / "run/response.json").read_text()
verdict = [v for v in ("CONFORMANT", "DRIFT") if '"%s"' % v in response]
print(
    "verdict:",
    verdict,
    "| evidence:",
    result["evidence_verdict"],
    "| acceptance:",
    result["acceptance"],
    "| full_acceptance:",
    result["full_acceptance"],
)
for claim in result["claims"]:
    if claim["mandatory"] and claim["status"] != "ESTABLISHED":
        print("  not established:", claim["id"], claim.get("reason", ""))
if code != 0 or result["full_acceptance"] != "ACCEPTED" or len(verdict) != 1:
    sys.exit("FAIL: the run is not fully accepted")
