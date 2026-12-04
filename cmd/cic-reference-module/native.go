// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

//go:build !wasip1

package main

import (
	"fmt"
	"os"
)

// exit ends the native build; a test replaces it.
var exit = os.Exit

// main of a native build only says what the command is for: the module exists as WASI.
func main() {
	fmt.Fprintln(os.Stderr, "cic-reference-module is a WASI module: build it with GOOS=wasip1 GOARCH=wasm -buildmode=c-shared")
	exit(2)
}
