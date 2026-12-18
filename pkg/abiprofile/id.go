// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package abiprofile holds the part of the ABI-profile contract that more than one admission reads: the form of a
// profile id. The profile parser, the trust bundle and the evaluator policy all name profiles by it, so they share it.
package abiprofile

import "regexp"

// idPattern is the profile_id wire pattern <namespace>:<name>@<semver>.
var idPattern = regexp.MustCompile(`^[a-z][a-z0-9]*:[a-z][a-z0-9-]*@[0-9]+\.[0-9]+\.[0-9]+$`)

// ValidID reports whether id is the id of an ABI profile.
func ValidID(id string) bool { return idPattern.MatchString(id) }
