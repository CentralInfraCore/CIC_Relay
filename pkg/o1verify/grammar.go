// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"errors"

	"centralrelay/pkg/grammarrelease"
)

// PR-D1: the grammar the object was materialised under is that of an admitted primitive release. The claim rests on the
// recomputed materialisation, which names the grammar and the release members; on the grammar files themselves; and on
// the signed PrimitiveRelease record, judged under a policy of its own.

// The reasons grammar_release_identity is not established before the check itself; after that the reason is the code of
// package grammarrelease.
const (
	// ReasonNoPrimitiveRelease: no primitive release record, or no grammar files, were supplied.
	ReasonNoPrimitiveRelease = "NO_PRIMITIVE_RELEASE"
	// ReasonNoPrimitivePolicy: the operator pinned no trust policy for primitive releases.
	ReasonNoPrimitivePolicy = "NO_PRIMITIVE_RELEASE_POLICY"
)

// PrimitiveRelease is what the caller supplies beside the run: the signed record and the grammar files by their path in
// it. They are inputs, not trust: the trust is the pinned policy.
type PrimitiveRelease struct {
	Record []byte
	Files  map[string][]byte
}

// judgeGrammarRelease is the grammar claim of a materialisation outcome.
func judgeGrammarRelease(opt Options, material materialOutcome) materialClaim {
	// without the recomputed materialisation nothing says which grammar the object was made under
	if material.approved == nil || material.derived.reason != "" {
		return materialClaim{reason: material.derived.reason}
	}
	if opt.PrimitiveRelease == nil {
		return materialClaim{reason: ReasonNoPrimitiveRelease}
	}
	if opt.PrimitivePolicy == nil {
		return materialClaim{reason: ReasonNoPrimitivePolicy}
	}
	if opt.Now.IsZero() {
		return materialClaim{reason: ReasonNoVerificationTime}
	}
	pins := opt.GrammarPins
	if pins == nil {
		pins = grammarrelease.Pins()
	}
	m := material.approved.Manifest
	held, err := grammarrelease.Check(grammarrelease.Input{Grammar: m.Grammar, Release: m.Release, Record: opt.PrimitiveRelease.Record,
		Files: opt.PrimitiveRelease.Files, Policy: opt.PrimitivePolicy, Now: opt.Now, Pins: pins})
	if err != nil {
		var refused *grammarrelease.Error
		if errors.As(err, &refused) {
			return materialClaim{reason: refused.Code}
		}
		return materialClaim{reason: grammarrelease.CodeRefused}
	}
	basis := append(append([]string(nil), material.derived.basis...), "grammar="+m.Grammar, "grammar_files="+held.PinManifest,
		"primitive_build_hash="+held.BuildHash, "primitive_signer="+held.Release.SPKI, opt.PrimitivePolicy.Digest)
	return materialClaim{basis: basis}
}
