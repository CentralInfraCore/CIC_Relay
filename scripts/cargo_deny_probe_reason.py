#!/usr/bin/env python3
"""Accept a cargo-deny refusal only when the withdrawn dependency is its sole reason.

A failed exit alone would also come from a broken download, a bad config or a wrong flag. This reads the JSON
diagnostics (`cargo-deny --format json`, written to stderr) and requires that the advisory check ran to its summary
and that every error in it is `yanked` for the named crate version.
"""

import json
import sys


def refusal_problems(exit_code, text, crate, version):
    """Return why this run does not prove a refusal for `crate` `version`; an empty list means it does."""
    records = []
    for line in text.splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append((record.get("type"), record.get("fields") or {}))

    problems = []
    if exit_code != 1:
        problems.append(f"exit code {exit_code}, a refused check exits with 1")
    if any(k == "log" and f.get("level") == "ERROR" for k, f in records):
        problems.append("the tool logged an error of its own")

    errors = [
        f for k, f in records if k == "diagnostic" and f.get("severity") == "error"
    ]
    if not errors:
        problems.append("no error diagnostic")
    for error in errors:
        named = [g.get("Krate") or {} for g in error.get("graphs") or []]
        if error.get("code") != "yanked":
            problems.append(f"an error other than yanked: {error.get('code')!r}")
        elif {"name": crate, "version": version} not in named:
            problems.append(f"yanked, but not for {crate} {version}")

    summaries = [
        f["advisories"] for k, f in records if k == "summary" and "advisories" in f
    ]
    if len(summaries) != 1:
        problems.append("the advisory check did not report one summary")
    elif summaries[0].get("errors") != len(errors):
        problems.append("the summary counts errors the diagnostics do not show")
    return problems


def main(argv):
    """Check one recorded run: <exit code> <stderr file> <crate> <version>."""
    exit_code, path, crate, version = argv
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    problems = refusal_problems(int(exit_code), text, crate, version)
    for problem in problems:
        print(f"NOT PROVEN: {problem}")
    if problems:
        print(text)
        return 1
    print(f"refused because {crate} {version} is yanked, and for nothing else")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
