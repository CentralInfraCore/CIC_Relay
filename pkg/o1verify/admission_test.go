// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/registryrelease"
)

// releaseVector is one signed file of the independent Python reference vectors, with its policy and time.
func releaseVector(t *testing.T, name string) (file []byte, policy *registryrelease.Policy, at time.Time) {
	t.Helper()
	raw, err := os.ReadFile("../registryrelease/testdata/vectors.json")
	require.NoError(t, err)
	var d struct {
		Vectors []struct{ Name, File, Policy, Now string }
	}
	require.NoError(t, json.Unmarshal(raw, &d))
	for _, v := range d.Vectors {
		if v.Name == name {
			policy, err = registryrelease.AdmitPolicy([]byte(v.Policy), sha([]byte(v.Policy)))
			require.NoError(t, err)
			at, err = time.Parse(time.RFC3339, v.Now)
			require.NoError(t, err)
			return []byte(v.File), policy, at
		}
	}
	t.Fatal("no vector " + name)
	return nil, nil, time.Time{}
}

func TestAnAdmittedSchemaIsNamedWithItsSigners(t *testing.T) {
	file, policy, at := releaseVector(t, "accepted")
	got := admitSchemas(policy, at, []evaluatedSchema{{pos: 2, bytes: file}})
	require.Empty(t, got.reason)
	assert.Equal(t, []string{policy.Digest}, got.basis)
	assert.Equal(t, at.UTC().Format(time.RFC3339), got.checkedAt)
	require.Len(t, got.releases, 1)
	r := got.releases[0]
	assert.Equal(t, 2, r.Step)
	assert.Equal(t, sha(file), r.SchemaDigest, "what is admitted is the evaluated bytes")
	assert.NotEmpty(t, r.ContentDigest)
	assert.NotEqual(t, r.SchemaDigest, r.ContentDigest)
	assert.Equal(t, "CN=Synthetic Author,O=Synthetic,C=HU", r.Release.Subject)
	assert.Equal(t, "CN=Synthetic Source CA,O=Synthetic,C=HU", r.Countersign.Subject)
	assert.Empty(t, r.Refused)
}

func TestOneRefusedSchemaRefusesTheAdmission(t *testing.T) {
	file, policy, at := releaseVector(t, "accepted")
	unsigned := []byte("spec:\n  config_surface:\n    nodes: []\n")
	for _, schemas := range [][]evaluatedSchema{{{pos: 0, bytes: unsigned}, {pos: 1, bytes: file}}, {{pos: 0, bytes: file}, {pos: 1, bytes: unsigned}}} {
		got := admitSchemas(policy, at, schemas)
		assert.Equal(t, ReasonSchemaRefused, got.reason)
		require.Len(t, got.releases, 2)
		for i, s := range schemas {
			if string(s.bytes) == string(file) {
				assert.Empty(t, got.releases[i].Refused)
				continue
			}
			assert.Empty(t, got.releases[i].ContentDigest)
			assert.Nil(t, got.releases[i].Release)
			require.NotEmpty(t, got.releases[i].Refused)
			assert.Equal(t, registryrelease.Check{ID: registryrelease.CheckContent, Code: "NOT_SIGNED"}, got.releases[i].Refused[0])
			for _, c := range got.releases[i].Refused {
				assert.NotEmpty(t, c.Code, "only what does not hold is listed")
			}
		}
	}
}

// The time is the one the verifier is given: the same file is refused once the signers' authorisation is over.
func TestTheSchemaIsJudgedAtTheVerifiersTime(t *testing.T) {
	file, policy, at := releaseVector(t, "accepted")
	got := admitSchemas(policy, at.AddDate(2, 0, 0), []evaluatedSchema{{bytes: file}})
	assert.Equal(t, ReasonSchemaRefused, got.reason)
	assert.Empty(t, got.releases[0].ContentDigest, "a refused release names no content, even where the signature holds")
}

func TestWithoutAPolicyATimeOrAnEvaluationNoSchemaIsAdmitted(t *testing.T) {
	file, policy, at := releaseVector(t, "accepted")
	one := []evaluatedSchema{{bytes: file}}
	assert.Equal(t, schemaAdmission{reason: ReasonNoReleasePolicy}, admitSchemas(nil, at, one))
	assert.Equal(t, schemaAdmission{reason: ReasonNoVerificationTime}, admitSchemas(policy, time.Time{}, one))
	assert.Equal(t, schemaAdmission{reason: ReasonNoEvaluatedStep}, admitSchemas(policy, at, nil))
}

func TestTheAdmissionClaimNeedsAVerifiedVerdictAndAnAdmittedSchema(t *testing.T) {
	file, policy, at := releaseVector(t, "accepted")
	admitted := admitSchemas(policy, at, []evaluatedSchema{{bytes: file}})
	claim := func(verdict string, a schemaAdmission) Claim {
		return claims(verdict, []int{0}, observationOrigin{}, inputComposition{}, a, unjudged(), false, writeOutcome{}, writeOutcome{}, false)[5]
	}
	assert.Equal(t, Claim{ID: ClaimSchemaAdmission, Status: ClaimEstablished, Mandatory: true, Steps: []int{0}, Basis: admitted.basis,
		Releases: admitted.releases, CheckedAt: admitted.checkedAt}, claim(VerdictVerified, admitted))
	assert.Equal(t, Claim{ID: ClaimSchemaAdmission, Status: ClaimNotEstablished, Mandatory: true, Reason: ReasonEvidenceNotVerified},
		claim(VerdictNotVerified, admitted))
	refused := admitSchemas(policy, at, []evaluatedSchema{{bytes: []byte("spec: {}\n")}})
	assert.Equal(t, Claim{ID: ClaimSchemaAdmission, Status: ClaimNotEstablished, Mandatory: true, Reason: ReasonSchemaRefused,
		Releases: refused.releases, CheckedAt: refused.checkedAt}, claim(VerdictVerified, refused))
}

// The recorded run was bound with an unsigned schema: a pinned policy refuses it, and the operation's acceptance does not
// change.
func TestTheRecordedRunsUnsignedSchemaIsNotAdmitted(t *testing.T) {
	r := recorded(t)
	without := Verify(r.doc, r.opt)
	require.Equal(t, VerdictVerified, without.EvidenceVerdict, without.Problems)
	assert.Equal(t, ReasonNoReleasePolicy, without.Claims[5].Reason)
	_, r.opt.ReleasePolicy, r.opt.Now = releaseVector(t, "accepted")
	with := Verify(r.doc, r.opt)
	assert.Equal(t, ReasonSchemaRefused, with.Claims[5].Reason)
	require.NotEmpty(t, with.Claims[5].Releases)
	assert.Equal(t, without.Acceptance, with.Acceptance)
	assert.Equal(t, without.EvidenceVerdict, with.EvidenceVerdict)
}
