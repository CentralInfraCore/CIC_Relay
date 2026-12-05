// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package materialization

import "runtime/debug"

// FormsModule is the Go module whose materialiser this package calls.
const FormsModule = "github.com/CentralInfraCore/cic-primitive-forms/go"

// Linked is the Forms implementation the build information of a binary says was linked into it: the module version and its
// content hash. The zero value when the build does not name it, or names a replacement of it: no manifest matches that.
func Linked(info *debug.BuildInfo, ok bool) Implementation {
	if !ok || info == nil {
		return Implementation{}
	}
	for _, d := range info.Deps {
		if d.Path == FormsModule && d.Replace == nil && d.Version != "" && d.Sum != "" {
			return Implementation{Module: d.Path, Version: d.Version, Sum: d.Sum}
		}
	}
	return Implementation{}
}
