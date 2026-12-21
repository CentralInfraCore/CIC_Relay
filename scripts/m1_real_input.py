# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
"""Sign the acceptance material for ONE real provider object, with the synthetic signers.

The approved workflow input names the object (host, VCN, compartment, key id), so it cannot be signed before they are
known. Nothing is written but the output file, which holds those identifiers and belongs in the evidence store.

usage: m1_real_input.py <target.json> <new-vectors.json>
  target.json: {"region", "resource_id", "scope_id", "tenancy_id", "user_id", "fingerprint"}
"""

import hashlib
import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pkg/materialization/testdata"))
sys.path.insert(1, str(ROOT / "pkg/registryrelease/testdata"))
sys.dont_write_bytecode = True

FORMS = {
    "region": r"[a-z]{2}-[a-z]+-[1-9]",
    "resource_id": r"ocid1\.vcn\.oc1\.[a-z0-9-]*\.[a-z0-9]{8,}",
    "scope_id": r"ocid1\.compartment\.oc1\.\.[a-z0-9]{8,}",
    "tenancy_id": r"ocid1\.tenancy\.oc1\.\.[a-z0-9]{8,}",
    "user_id": r"ocid1\.user\.oc1\.\.[a-z0-9]{8,}",
    "fingerprint": r"[0-9a-f]{2}(:[0-9a-f]{2}){15}",
}


def target_of(given):
    """The provider object of the approved input; refuses anything that is not exactly the six values in their forms."""
    if set(given) != set(FORMS):
        sys.exit("FAIL: the target has to hold exactly: " + ", ".join(FORMS))
    for name, form in FORMS.items():
        if not isinstance(given[name], str) or not re.fullmatch(form, given[name]):
            # the value is not echoed: it is sensitive configuration
            sys.exit("FAIL: %s does not have the form %s" % (name, form))
    host = "iaas.%s.oraclecloud.com" % given["region"]
    target = {
        "host": host,
        "base_path": "/20160918",
        "resource_id": given["resource_id"],
        "scope_id": given["scope_id"],
        "key_id": "%s/%s/%s"
        % (given["tenancy_id"], given["user_id"], given["fingerprint"]),
    }
    binding = json.dumps(target, sort_keys=True, separators=(",", ":")).encode()
    target["binding_digest"] = "sha256:" + hashlib.sha256(binding).hexdigest()
    return target


def main(argv):
    """Write the vectors for the target."""
    if len(argv) != 3:
        sys.exit(__doc__)
    import make_acceptance_vectors as acceptance  # pylint: disable=import-outside-toplevel

    acceptance.m.TARGET = target_of(json.loads(pathlib.Path(argv[1]).read_text()))
    out = acceptance.build()
    handle = os.open(argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as stream:
        stream.write(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print("signed for one object, synthetic signers")


if __name__ == "__main__":
    main(sys.argv)
