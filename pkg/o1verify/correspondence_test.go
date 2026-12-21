// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"os"
	"testing"

	"centralrelay/pkg/materialization"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// networkRun is the options and the step of the mapped case of the independent reference vectors, with the pinned
// registry policy under which its correspondence is a release.
func networkRun(t *testing.T) (Options, materialStep) {
	t.Helper()
	raw, err := os.ReadFile("../materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Forms        materialization.Implementation
		Bundle       string
		BundleDigest string `json:"bundle_digest"`
		Network      struct{ Schema, Document, Manifest, Signature, Projection, Receipt, Evidence, Correspondence string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	trust, err := materialization.AdmitTrust([]byte(v.Bundle), v.BundleDigest)
	require.NoError(t, err)
	c := v.Network
	_, policy, at := releaseVector(t, "an accepted release of the network correspondence")
	opt := Options{MaterializationTrust: trust, Forms: v.Forms, ReleasePolicy: policy, Now: at,
		Materialization: &Materialization{Manifest: []byte(c.Manifest), Signature: []byte(c.Signature), Document: []byte(c.Document)}}
	return opt, materialStep{pos: 0, step: materialization.Step{Schema: []byte(c.Schema), Projection: []byte(c.Projection),
		Receipt: []byte(c.Receipt), Evidence: []byte(c.Evidence), Correspondence: []byte(c.Correspondence)}}
}

func TestTheMappingClaimNeedsTheNamedCorrespondenceAndItsRelease(t *testing.T) {
	opt, step := networkRun(t)
	got := judgeMaterialization(opt, []materialStep{step})
	require.Empty(t, got.mapped.reason)
	require.Empty(t, got.derived.reason, "the network object is also materialised from its document")
	require.Len(t, got.mapped.basis, 5)
	assert.Equal(t, opt.ReleasePolicy.Digest, got.mapped.basis[4])
	assert.Len(t, got.derived.basis, 3, "the mapping basis does not leak into the other claims")

	row := claims(VerdictVerified, []int{0}, observationOrigin{}, inputComposition{}, schemaAdmission{}, got, false, writeOutcome{}, writeOutcome{}, false)[10]
	assert.Equal(t, Claim{ID: ClaimCorrespondence, Status: ClaimEstablished, Mandatory: true, Basis: got.mapped.basis, Steps: []int{0}}, row)

	reason := func(o Options, s materialStep, want string) {
		t.Helper()
		c := judgeMaterialization(o, []materialStep{s}).mapped
		assert.Equal(t, want, c.reason)
		assert.Empty(t, c.basis)
	}
	without := step
	without.step.Correspondence = nil
	reason(opt, without, materialization.CodeCorrespondenceNotExpected)
	other := step
	other.step.Correspondence = append([]byte("# another file\n"), step.step.Correspondence...)
	reason(opt, other, materialization.CodeCorrespondenceNotExpected)
	noPolicy := opt
	noPolicy.ReleasePolicy = nil
	reason(noPolicy, step, ReasonNoReleasePolicy)
	noTime := opt
	noTime.Now = Options{}.Now
	reason(noTime, step, ReasonNoVerificationTime)
	late := opt
	late.Now = opt.Now.AddDate(100, 0, 0)
	reason(late, step, ReasonCorrespondenceRefused)
}

// A manifest that names no correspondence holds for steps that use none, without a registry policy.
func TestAnUnmappedRunNeedsNoRelease(t *testing.T) {
	opt, step, _, _ := materialRun(t)
	got := judgeMaterialization(opt, []materialStep{step})
	require.Empty(t, got.mapped.reason)
	assert.Equal(t, got.origin.basis, got.mapped.basis)
	_, mapped := networkRun(t)
	step.step.Correspondence = mapped.step.Correspondence
	assert.Equal(t, materialization.CodeCorrespondenceNotExpected, judgeMaterialization(opt, []materialStep{step}).mapped.reason)
}
