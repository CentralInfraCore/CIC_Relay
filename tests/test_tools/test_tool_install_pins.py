# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore
"""What installs a measuring tool names the version the measurement pins accept.

An install without a version takes whatever was released last: the tool check then rejects every measurement
(cargo-llvm-cov 0.9.3 against the pinned 0.9.2). This keeps the two places saying the same version.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CARGO_TOOLS = ("cargo-llvm-cov", "cargo-mutants")


def pinned():
    """The accepted versions of the cargo measuring tools."""
    tools = json.loads((ROOT / ".measurement-tools.json").read_text())["tools"]
    return {name: tools[name] for name in CARGO_TOOLS}


def installed_by_workflows():
    """Every (file, tool, version) an install-action step asks for; the version is None where none is named."""
    found = []
    for path in sorted((ROOT / ".github").rglob("*.yml")):
        for line in re.findall(r"(?m)^\s+tool:\s*(\S+)\s*$", path.read_text()):
            for entry in line.split(","):
                name, _, version = entry.partition("@")
                if name in CARGO_TOOLS:
                    found.append((path.name, name, version or None))
    return found


def test_every_workflow_install_names_the_pinned_version():
    want, found = pinned(), installed_by_workflows()
    assert {name for _, name, _ in found} == set(
        want
    ), "both tools are installed somewhere"
    assert [f for f in found if f[2] != want[f[1]]] == []


def test_the_make_targets_install_the_pinned_version():
    text = (ROOT / "Makefile").read_text()
    for name, version in pinned().items():
        installs = re.findall(rf"cargo install {name}\b[^|;>]*", text)
        assert installs, name
        for command in installs:
            assert f"--version {version} " in command, command
