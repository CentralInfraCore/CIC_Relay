// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

//go:build wasip1

package enginecli

import (
	"errors"
	"os/exec"
)

// ownGroup does nothing: WASI starts no processes. A guest uses this package for its result types only.
func ownGroup(*exec.Cmd) {}

// killGroup has nothing to kill under WASI.
func killGroup(*exec.Cmd) error { return errors.New("no processes under WASI") }
