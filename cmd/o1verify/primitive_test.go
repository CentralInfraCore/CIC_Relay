// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"centralrelay/pkg/grammarrelease"
	"centralrelay/pkg/o1verify"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// grammarInputs writes the supplied files of a primitive release: a record, a manifest naming the built-in grammar pin,
// and a directory with a file under every path of that pin.
func grammarInputs(t *testing.T) (record, dir, manifest string) {
	t.Helper()
	raw, err := os.ReadFile("../../pkg/materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct {
		Binding struct{ Manifest string }
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	root := t.TempDir()
	record, dir, manifest = filepath.Join(root, "record.yaml"), filepath.Join(root, "grammar"), filepath.Join(root, "manifest.json")
	require.NoError(t, os.WriteFile(record, []byte("kind: PrimitiveRelease\n"), 0o600))
	require.NoError(t, os.WriteFile(manifest, []byte(v.Binding.Manifest), 0o600))
	for _, pin := range grammarrelease.Pins() {
		for path := range pin.Files {
			full := filepath.Join(dir, filepath.FromSlash(path))
			require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o700))
			require.NoError(t, os.WriteFile(full, []byte(path), 0o600))
		}
	}
	return record, dir, manifest
}

func TestTheFilesReadAreThoseOfThePinTheManifestNames(t *testing.T) {
	record, dir, path := grammarInputs(t)
	manifest, err := os.ReadFile(path)
	require.NoError(t, err)
	supplied := &o1verify.Materialization{Manifest: manifest}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "not-in-the-pin"), nil, 0o600))
	got, err := primitiveRelease(record, dir, supplied)
	require.NoError(t, err)
	assert.Equal(t, "kind: PrimitiveRelease\n", string(got.Record))
	assert.Len(t, got.Files, 12)
	assert.Equal(t, "LICENSE.md", string(got.Files["LICENSE.md"]))

	unknown := &o1verify.Materialization{Manifest: []byte(strings.Replace(string(manifest), "cic-primitives-73ae469-6a188078", "another-pin", 1))}
	for name, c := range map[string]struct {
		record, dir string
		m           *o1verify.Materialization
		text        string
	}{
		"no record":        {"", dir, supplied, "go together"},
		"no directory":     {record, "", supplied, "go together"},
		"no manifest":      {record, dir, nil, "go together"},
		"record unread":    {record + "x", dir, supplied, "no such file"},
		"manifest invalid": {record, dir, &o1verify.Materialization{Manifest: []byte("{}")}, "the grammar of the manifest"},
		"unknown grammar":  {record, dir, unknown, `no grammar pin "another-pin"`},
		"a file missing":   {record, t.TempDir(), supplied, "no such file"},
	} {
		_, err := primitiveRelease(c.record, c.dir, c.m)
		assert.ErrorContains(t, err, c.text, name)
	}
}

func TestTheCommandTakesAPrimitiveReleaseUnderItsOwnPolicy(t *testing.T) {
	record, dir, manifest := grammarInputs(t)
	raw, err := os.ReadFile("../../pkg/registryrelease/testdata/primitive_vectors.json")
	require.NoError(t, err)
	var v struct{ Policy string }
	require.NoError(t, json.Unmarshal(raw, &v))
	policy := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(policy, []byte(v.Policy), 0o600))
	policyFlags := []string{"--primitive-release-policy", policy, "--primitive-release-policy-digest", sha([]byte(v.Policy))}
	// three files: the command reads the materialisation inputs by their paths
	signature, document := manifest+".sig", manifest+".doc"
	require.NoError(t, os.WriteFile(signature, []byte("signature"), 0o600))
	require.NoError(t, os.WriteFile(document, []byte("document"), 0o600))
	supplied := []string{"--materialization-manifest", manifest, "--materialization-signature", signature, "--authored-document", document,
		"--primitive-release", record, "--grammar-dir", dir}

	result := verifyRecorded(t, append(policyFlags, supplied...)...)
	claim := claimNamed(t, result, o1verify.ClaimGrammarRelease)
	assert.Equal(t, "NOT_ESTABLISHED", claim["status"])
	assert.Equal(t, o1verify.ReasonNoMaterializationTrust, claim["reason"])

	for name, c := range map[string]struct {
		args []string
		text string
	}{
		"another policy digest":   {[]string{"--primitive-release-policy", policy, "--primitive-release-policy-digest", d("aa")}, "primitive release policy is not admitted"},
		"policy unread":           {[]string{"--primitive-release-policy", policy + "x"}, "no such file"},
		"digest without a policy": {[]string{"--primitive-release-policy-digest", d("aa")}, "no such file"},
		"record alone":            {[]string{"--primitive-release", record}, "go together"},
		"directory alone":         {[]string{"--grammar-dir", dir}, "go together"},
	} {
		code, _, errs := exec(t, append([]string{"--artifact", recordedOrigin + "artifact.json"}, c.args...)...)
		assert.Equal(t, 2, code, name)
		assert.Contains(t, errs, c.text, name)
	}
}
