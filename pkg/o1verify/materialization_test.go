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

// unjudged is the outcome of a verifier given no materialisation trust.
func unjudged() materialOutcome { return judgeMaterialization(Options{}, nil) }

type materialVector struct{ Schema, Document, Manifest, Signature, Projection, Receipt, Evidence string }

// materialRun is the options and the step of the independent reference vectors of package materialization.
func materialRun(t *testing.T) (Options, materialStep, materialVector, map[string]string) {
	t.Helper()
	raw, err := os.ReadFile("../materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Forms        materialization.Implementation
		Bundle       string
		BundleDigest string `json:"bundle_digest"`
		Binding      materialVector
		Defaulted    materialVector
		Signatures   map[string]string
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	trust, err := materialization.AdmitTrust([]byte(v.Bundle), v.BundleDigest)
	require.NoError(t, err)
	c := v.Binding
	opt := Options{MaterializationTrust: trust, Forms: v.Forms,
		Materialization: &Materialization{Manifest: []byte(c.Manifest), Signature: []byte(c.Signature), Document: []byte(c.Document)}}
	step := materialStep{pos: 0, step: materialization.Step{Schema: []byte(c.Schema), Projection: []byte(c.Projection), Receipt: []byte(c.Receipt), Evidence: []byte(c.Evidence)}}
	return opt, step, v.Defaulted, v.Signatures
}

func TestTheThreeMaterialisationClaimsAreEachEstablishedOnTheirOwnCheck(t *testing.T) {
	opt, step, other, signatures := materialRun(t)
	good := judgeMaterialization(opt, []materialStep{step})
	require.Empty(t, good.origin.reason)
	require.Empty(t, good.expected.reason)
	require.Empty(t, good.derived.reason)
	require.Len(t, good.derived.basis, 3)
	assert.Equal(t, opt.MaterializationTrust.Digest, good.derived.basis[0])

	// another object under the same intent: the intent and the schema still hold, the materialisation does not
	changed := step
	changed.step.Projection = []byte(other.Projection)
	got := judgeMaterialization(opt, []materialStep{step, changed})
	assert.Equal(t, [3]string{"", "", materialization.CodeObjectMismatch}, [3]string{got.origin.reason, got.expected.reason, got.derived.reason})
	assert.Empty(t, got.derived.basis)

	// another schema under the same receipt: only the intent holds
	changed = step
	changed.step.Schema = []byte(other.Schema)
	got = judgeMaterialization(opt, []materialStep{changed})
	assert.Equal(t, [3]string{"", materialization.CodeSchemaNotExpected, materialization.CodeSchemaNotExpected},
		[3]string{got.origin.reason, got.expected.reason, got.derived.reason})

	all := func(o Options, steps []materialStep, reason string) {
		t.Helper()
		got := judgeMaterialization(o, steps)
		assert.Equal(t, [3]string{reason, reason, reason}, [3]string{got.origin.reason, got.expected.reason, got.derived.reason})
	}
	all(Options{}, []materialStep{step}, ReasonNoMaterializationTrust)
	none := opt
	none.Materialization = nil
	all(none, []materialStep{step}, ReasonNoMaterializationInputs)
	all(opt, nil, ReasonNoEvaluatedStep)
	unscoped := opt
	supplied := *opt.Materialization
	supplied.Signature = []byte(signatures["plain"])
	unscoped.Materialization = &supplied
	all(unscoped, []materialStep{step}, materialization.CodeSignerScope)
	unlinked := opt
	unlinked.Forms = materialization.Implementation{}
	all(unlinked, []materialStep{step}, materialization.CodeImplementation)
	assert.Equal(t, materialization.CodeRecompute, refusalCode(os.ErrNotExist))
}

func TestAMaterialisationClaimNeedsAVerifiedEvaluatedStep(t *testing.T) {
	opt, step, _, _ := materialRun(t)
	good := judgeMaterialization(opt, []materialStep{step})
	list := func(verdict string, evaluated []int) []Claim {
		return claims(verdict, evaluated, observationOrigin{}, inputComposition{}, schemaAdmission{}, good, false, writeOutcome{}, writeOutcome{}, false)
	}
	for _, i := range []int{3, 4, 6} {
		c := list(VerdictVerified, []int{0})[i]
		assert.Equal(t, ClaimEstablished, c.Status, c.ID)
		assert.Equal(t, good.derived.basis, c.Basis, c.ID)
		assert.Equal(t, []int{0}, c.Steps, c.ID)
		assert.Equal(t, ReasonEvidenceNotVerified, list(VerdictNotVerified, []int{0})[i].Reason)
		assert.Equal(t, ReasonNoEvaluatedStep, list(VerdictVerified, nil)[i].Reason)
	}
}

// The recorded run was bound with fabricated receipts: under real inputs nothing of it is established, and the
// operation's acceptance does not change.
func TestTheRecordedRunHasNoAuthoredOrigin(t *testing.T) {
	r := recorded(t)
	without := Verify(r.doc, r.opt)
	require.Equal(t, VerdictVerified, without.EvidenceVerdict, without.Problems)
	assert.Equal(t, ReasonNoMaterializationTrust, without.Claims[3].Reason)
	opt, _, _, _ := materialRun(t)
	r.opt.MaterializationTrust, r.opt.Materialization, r.opt.Forms = opt.MaterializationTrust, opt.Materialization, opt.Forms
	with := Verify(r.doc, r.opt)
	assert.Equal(t, materialization.CodeIntentNotNamed, with.Claims[3].Reason)
	assert.Equal(t, materialization.CodeSchemaNotExpected, with.Claims[4].Reason)
	assert.Equal(t, materialization.CodeSchemaNotExpected, with.Claims[6].Reason)
	assert.Equal(t, without.Acceptance, with.Acceptance)
	assert.Equal(t, without.EvidenceVerdict, with.EvidenceVerdict)
}
