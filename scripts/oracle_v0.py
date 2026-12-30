# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check cmd/relay go test -json against go test -list and the Oracle v0 lifecycle."""

import json
import sys
from pathlib import Path

REQUIRED = {
    "TestTheRealModuleProposesTheCreateThroughTheCabinet",
    "TestAVCNASubnetAndAnInstanceAreCreatedDeletedInReverseAndCreatedAgainFromTheSameIntents",
    "TestThreeObjectsMadeOutsideAreAdoptedWithTheirRelationAndEndedInOrder",
    "TestTheInstanceObservationReportsTheSubnetOfItsPrimaryVNICFromARecordedRead",
    "TestComposedE2E_RealEngineAndOracleModule",
}

OPTIONAL = {
    # External drivers, fixture writers, Vault rehearsal and the independent INT04 gate.
    "TestDemoStep",
    "TestDemoKindStep",
    "TestExportDemoConfiguration",
    "TestDemoWriteRelease",
    "TestDumpO1Fixtures",
    "TestM1RehearsalTheReadIsSignedByVaultTransit",
    "TestM1WriteSyntheticRelease",
    "TestInt04_ProducedReleasesThroughAdmission",
    "TestRelayMainHelper",  # child process only
    # Some generated signatures have no characters for these mutations.
    "TestAdmission_EnvelopeAndSignatureForm/signature_url_alphabet",
    "TestAdmission_EnvelopeAndSignatureForm/signature_no_padding",
}


def verify(events, inventory):
    """Require each listed test to finish and reject unexpected skips at any depth."""
    passed, skipped = set(), set()
    package_passed = False
    for line in events:
        event = json.loads(line)
        if event.get("Package") != "centralrelay/cmd/relay":
            continue
        name, action = event.get("Test"), event["Action"]
        if action == "fail":
            raise ValueError(f"{name or 'cmd/relay'} failed")
        if action not in ("pass", "skip"):
            continue
        if package_passed or name in passed or name in skipped:
            raise ValueError(f"unexpected extra result for {name or 'cmd/relay'}")
        if action == "skip":
            if name not in OPTIONAL:
                raise ValueError(f"unexpected skip: {name or 'cmd/relay'}")
            skipped.add(name)
        elif name:
            passed.add(name)
        else:
            package_passed = True

    listed = {
        s
        for s in inventory.read_text(encoding="utf-8").splitlines()
        if s.startswith("Test")
    }
    if not package_passed or not REQUIRED <= listed:
        raise ValueError(
            f"incomplete package or inventory: {sorted(REQUIRED - listed)}"
        )
    missing = (listed - skipped) - passed
    if missing:
        raise ValueError(f"missing results: {sorted(missing)}")
    return f"{len(listed & passed)}/{len(listed)} top-level tests passed, allowed skips: {sorted(skipped)}"


if __name__ == "__main__":
    try:
        print(verify(sys.stdin, Path(sys.argv[1])))
    except (ValueError, OSError) as error:
        sys.exit(f"Oracle v0 acceptance failed: {error}")
