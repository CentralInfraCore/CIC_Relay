// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"slices"
	"time"

	"centralrelay/pkg/registryrelease"
)

// ORIGIN-3: the schema a successful evaluated step was bound with is, byte for byte, a signed registry release the
// operator's pinned trust policy admits. The bytes are the ones the bound record is recomputed from, so what is admitted
// is what was evaluated against, not a release beside the run. The time of the check is the verifier's own. Which
// release was expected is not checked: any release the policy admits establishes the claim, and the claim names it.

// The reasons schema_release_admission is not established.
const (
	// ReasonNoReleasePolicy: the operator pinned no registry trust policy.
	ReasonNoReleasePolicy = "NO_RELEASE_POLICY"
	// ReasonNoVerificationTime: the verifier was given no time of its own to check at.
	ReasonNoVerificationTime = "NO_VERIFICATION_TIME"
	// ReasonSchemaRefused: the schema of a successful evaluated step is not an admitted release.
	ReasonSchemaRefused = "SCHEMA_RELEASE_REFUSED"
)

// SchemaRelease is the admission of the schema one evaluated step was bound with.
type SchemaRelease struct {
	Step int `json:"step"`
	// SchemaDigest is over the bytes the bound record was recomputed from: the whole signed file, if it is one.
	SchemaDigest string `json:"schema_digest"`
	// ContentDigest, Release and Countersign name an admitted release.
	ContentDigest string                    `json:"content_digest,omitempty"`
	Release       *registryrelease.Identity `json:"release,omitempty"`
	Countersign   *registryrelease.Identity `json:"countersign,omitempty"`
	// Refused are the requirements that do not hold; empty on an admitted release.
	Refused []registryrelease.Check `json:"refused,omitempty"`
}

// evaluatedSchema is the schema material of one successful evaluated step.
type evaluatedSchema struct {
	pos   int
	bytes []byte
}

// schemaAdmission is the outcome over the evaluated steps; reason is empty exactly when every schema is admitted.
type schemaAdmission struct {
	reason    string
	releases  []SchemaRelease
	basis     []string
	checkedAt string
}

// admitSchemas judges the schema of every successful evaluated step against the pinned policy, at the verifier's time.
func admitSchemas(p *registryrelease.Policy, now time.Time, schemas []evaluatedSchema) schemaAdmission {
	if p == nil {
		return schemaAdmission{reason: ReasonNoReleasePolicy}
	}
	if now.IsZero() {
		return schemaAdmission{reason: ReasonNoVerificationTime}
	}
	if len(schemas) == 0 {
		return schemaAdmission{reason: ReasonNoEvaluatedStep}
	}
	out := schemaAdmission{basis: []string{p.Digest}, checkedAt: now.UTC().Format(time.RFC3339)}
	for _, s := range schemas {
		r := registryrelease.Verify(s.bytes, p, registryrelease.Current, now)
		release := SchemaRelease{Step: s.pos, SchemaDigest: sha(s.bytes), ContentDigest: r.ContentDigest, Release: r.Release, Countersign: r.Countersign}
		if !r.Admitted {
			release.ContentDigest = ""
			release.Refused = slices.DeleteFunc(r.Checks, func(c registryrelease.Check) bool { return c.Code == "" })
			out.reason = ReasonSchemaRefused
		}
		out.releases = append(out.releases, release)
	}
	return out
}
