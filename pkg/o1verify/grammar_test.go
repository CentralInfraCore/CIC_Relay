// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"centralrelay/pkg/grammarrelease"
	"centralrelay/pkg/materialization"
	"centralrelay/pkg/registryrelease"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func grammarCase(t *testing.T) (Options, materialOutcome) {
	t.Helper()
	raw, err := os.ReadFile("../registryrelease/testdata/primitive_vectors.json")
	require.NoError(t, err)
	var v struct {
		Now, Policy, Grammar, Accepted string
		Files                          map[string]string
		Release                        materialization.Release
		Pin                            struct {
			Manifest string
			Files    map[string]string
		}
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	policy, err := registryrelease.AdmitPolicy([]byte(v.Policy), sha([]byte(v.Policy)))
	require.NoError(t, err)
	now, err := time.Parse(time.RFC3339, v.Now)
	require.NoError(t, err)
	files := map[string][]byte{}
	for path, text := range v.Files {
		files[path] = []byte(text)
	}
	opt := Options{PrimitiveRelease: &PrimitiveRelease{Record: []byte(v.Accepted), Files: files}, PrimitivePolicy: policy, Now: now,
		GrammarPins: map[string]grammarrelease.Pin{v.Grammar: {ManifestSHA256: v.Pin.Manifest, Files: v.Pin.Files}}}
	material := materialOutcome{approved: &materialization.Authenticated{Manifest: &materialization.Manifest{Grammar: v.Grammar, Release: v.Release}},
		derived: materialClaim{basis: []string{"recomputed"}}}
	return opt, material
}

func TestTheGrammarClaimRestsOnTheRecordTheFilesAndTheRecomputation(t *testing.T) {
	opt, material := grammarCase(t)
	held := judgeGrammarRelease(opt, material)
	require.Empty(t, held.reason)
	assert.Contains(t, held.basis, "recomputed")
	assert.Contains(t, held.basis, "grammar="+material.approved.Manifest.Grammar)
	assert.Contains(t, held.basis, opt.PrimitivePolicy.Digest)
	assert.Equal(t, []string{"recomputed"}, material.derived.basis, "the recomputation's basis is left as it was")

	for name, c := range map[string]struct {
		change func(*Options, *materialOutcome)
		reason string
	}{
		"no manifest": {func(_ *Options, m *materialOutcome) {
			*m = materialOutcome{derived: materialClaim{reason: "NO_MATERIALIZATION_INPUTS"}}
		}, "NO_MATERIALIZATION_INPUTS"},
		"not recomputed":  {func(_ *Options, m *materialOutcome) { m.derived = materialClaim{reason: "X"} }, "X"},
		"no record":       {func(o *Options, _ *materialOutcome) { o.PrimitiveRelease = nil }, ReasonNoPrimitiveRelease},
		"no policy":       {func(o *Options, _ *materialOutcome) { o.PrimitivePolicy = nil }, ReasonNoPrimitivePolicy},
		"no time":         {func(o *Options, _ *materialOutcome) { o.Now = time.Time{} }, ReasonNoVerificationTime},
		"built-in pins":   {func(o *Options, _ *materialOutcome) { o.GrammarPins = nil }, grammarrelease.CodeUnknownPin},
		"other files":     {func(o *Options, _ *materialOutcome) { o.PrimitiveRelease.Files = nil }, grammarrelease.CodeFiles},
		"other statement": {func(_ *Options, m *materialOutcome) { m.approved.Manifest.Release.PrimitiveRelease = "v1" }, grammarrelease.CodeManifest},
	} {
		o, m := grammarCase(t)
		c.change(&o, &m)
		got := judgeGrammarRelease(o, m)
		assert.Equal(t, c.reason, got.reason, name)
		assert.Empty(t, got.basis, name)
	}
}
