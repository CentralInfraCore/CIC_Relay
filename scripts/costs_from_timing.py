#!/usr/bin/env python3
"""Make the first cost table (scripts/mutation-costs.json) from a measured per-package timing file.

The timing file has one line per package: `package<TAB>seconds<TAB>the result line of scripts/gremlins_gate.py`, measured by running
that script on one package at a time. Seconds are scaled by --scale (the measured ratio between a hosted CI runner and the machine
of the measurement: the packages of the slow chunk of run 50908935886 took 3780 s there and 1559 s here, 2.4) and turned into
seconds per runnable mutant; the setup of a package is the budget's constant. The table only decides how work is cut: a wrong
number makes a shard longer or shorter, never a mutant missing. Later tables come from `go_shards.py costs` on a verified CI run.

usage: costs_from_timing.py --timing FILE --scale 2.4 --setup 30 --out scripts/mutation-costs.json --measured-at COMMIT
"""

import argparse
import json
import re
import sys
from pathlib import Path

COSTS_SCHEMA = "mutation-costs/1"
FLOOR = 0.05  # a package that is faster than this per mutant is not a zero cost


def read_timing(path: str) -> dict[str, tuple[float, int]]:
    """{package: (seconds, runnable mutants)} from the timing file; packages without mutants are left out."""
    out = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line or line == "ALLDONE":
            continue
        pkg, secs, result = line.split("\t", 2)
        m = re.search(
            r"killed (\d+), timed out (\d+), lived (\d+), not covered (\d+)", result
        )
        if not m:
            continue
        killed, timed_out, lived, _nc = (int(x) for x in m.groups())
        if killed + timed_out + lived:
            out[pkg] = (float(secs), killed + timed_out + lived)
    return out


def build(
    timing: dict[str, tuple[float, int]],
    scale: float,
    setup: float,
    measured_at: str,
    source: str,
) -> dict:
    """The cost table: seconds per runnable mutant after the setup, scaled to the CI runner."""
    packages = {}
    for pkg, (secs, runnable) in sorted(timing.items()):
        scaled = secs * scale
        packages[pkg] = {
            "seconds_per_mutant": round(max((scaled - setup) / runnable, FLOOR), 3),
            "setup_seconds": setup,
            "measured_seconds": round(secs, 1),
            "runnable": runnable,
        }
    return {
        "schema": COSTS_SCHEMA,
        "provenance": {
            "measured_at": measured_at,
            "scale": scale,
            "source": source,
            "kind": "local timing scaled to a hosted runner; replace by `go_shards.py costs` of a verified CI run",
        },
        "packages": packages,
    }


def main() -> int:
    """Write the table; print how many packages it holds."""
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--timing", required=True)
    ap.add_argument("--scale", type=float, required=True)
    ap.add_argument("--setup", type=float, required=True)
    ap.add_argument("--measured-at", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    table = build(read_timing(a.timing), a.scale, a.setup, a.measured_at, a.timing)
    Path(a.out).write_text(
        json.dumps(table, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"{len(table['packages'])} packages")
    return 0


if __name__ == "__main__":
    sys.exit(main())
