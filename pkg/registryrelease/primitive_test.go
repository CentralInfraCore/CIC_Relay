// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package registryrelease

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type primitiveVectors struct {
	Now, Policy, Accepted, Unauthorized string
	Release                             map[string]string
	Changed                             map[string]string
}

func loadPrimitive(t *testing.T) (primitiveVectors, *Policy, time.Time) {
	t.Helper()
	raw, err := os.ReadFile("testdata/primitive_vectors.json")
	require.NoError(t, err)
	var v primitiveVectors
	require.NoError(t, json.Unmarshal(raw, &v))
	p, err := AdmitPolicy([]byte(v.Policy), digestOf([]byte(v.Policy)))
	require.NoError(t, err)
	now, err := time.Parse(time.RFC3339, v.Now)
	require.NoError(t, err)
	return v, p, now
}

// The record the Python generator signs over its own canonical JSON is read to the same bytes, awkward strings and
// scalars included.
func TestAPrimitiveReleaseIsReadAsItsCompilerSignedIt(t *testing.T) {
	v, p, now := loadPrimitive(t)
	res, release := VerifyPrimitive([]byte(v.Accepted), p, Current, now)
	require.True(t, res.Admitted, "%v", res.Checks)
	require.NotNil(t, release)
	assert.Equal(t, v.Release["primitive_build_hash"], release.BuildHash)
	assert.Equal(t, release.BuildHash, res.ContentDigest)
	assert.Equal(t, digestOf(res.Content), release.BuildHash)
	assert.Equal(t, v.Release["primitive_release"], "v"+release.Version)
	assert.Equal(t, v.Release["primitive_source_commit"], release.SourceCommit)
	assert.Equal(t, v.Release["grammar_sha256"], release.GrammarSHA256)
	assert.Equal(t, v.Release["grammar_schema_sha256"], release.GrammarSchemaSHA256)
	assert.Len(t, release.Artifacts, 3)
	require.NotNil(t, res.Release)

	later, _ := VerifyPrimitive([]byte(v.Accepted), p, Historical, now)
	assert.False(t, later.Admitted)
}

func TestAPrimitiveReleaseIsRefusedForWhatItSays(t *testing.T) {
	v, p, now := loadPrimitive(t)
	want := map[string]string{"commit_short": CodeSourceCommit, "envelope_2": CodeUnsupportedEnvelope, "envelopes_differ": CodeUnsupportedEnvelope,
		"manifest_digest_wrong": CodeArtifacts, "artifacts_unordered": CodeArtifacts, "artifact_path_dots": CodeArtifacts,
		"artifacts_empty": CodeArtifacts, "not_a_primitive_release": CodeUnsupportedEnvelope}
	for name, code := range want {
		res, release := VerifyPrimitive([]byte(v.Changed[name]), p, Current, now)
		assert.False(t, res.Admitted, name)
		assert.Nil(t, release, name)
		assert.Equal(t, code, res.Code(CheckContent), name)
		assert.Empty(t, res.Content, name)
	}
	res, _ := VerifyPrimitive([]byte(v.Unauthorized), p, Current, now)
	assert.Equal(t, CodeSameSigner, res.Code(CheckAuthorization))
	assert.False(t, res.Admitted)
}

func TestWhatTheSignaturesDoNotCoverIsRefused(t *testing.T) {
	v, p, now := loadPrimitive(t)
	for name, c := range map[string]struct{ old, new, check, code string }{
		"another version":    {"version: 9.9.0", "version: 9.9.1", CheckContent, CodeBuildHash},
		"an added member":    {"kind: PrimitiveRelease", "kind: PrimitiveRelease\nextra: 1", CheckContent, CodeBuildHash},
		"counter extra":      {"  signed_payload:", "  extra: 1\n  signed_payload:", CheckContent, CodeUncovered},
		"another payload":    {"signed_payload: build_hash", "signed_payload: other", CheckCountersignature, CodePayload},
		"no counter":         {"cic_countersign:", "other_block:", CheckContent, CodeNotSigned},
		"a yaml 1.1 boolean": {"kind: PrimitiveRelease", "kind: PrimitiveRelease\nflag: yes", CheckContent, CodeMalformed},
		"an alias":           {"kind: PrimitiveRelease", "kind: PrimitiveRelease\na: &x 1\nb: *x", CheckContent, CodeMalformed},
		"a repeated key":     {"kind: PrimitiveRelease", "kind: PrimitiveRelease\nkind: PrimitiveRelease", CheckContent, CodeMalformed},
	} {
		changed := strings.Replace(v.Accepted, c.old, c.new, 1)
		require.NotEqual(t, v.Accepted, changed, name)
		res, _ := VerifyPrimitive([]byte(changed), p, Current, now)
		assert.False(t, res.Admitted, name)
		assert.Equal(t, c.code, res.Code(c.check), name)
	}
	for name, raw := range map[string]string{"large": strings.Repeat("#", MaxBytes+1), "a list": "- a\n", "two documents": "a: 1\n---\nb: 2\n"} {
		res, _ := VerifyPrimitive([]byte(raw), p, Current, now)
		assert.Equal(t, CodeMalformed, res.Code(CheckContent), name)
	}
}

// Only scalars YAML 1.1 and 1.2 read alike are accepted; each other spelling refuses.
func TestOnlyScalarsBothReadingsShareAreRead(t *testing.T) {
	read := func(text string) (any, error) {
		var doc yaml.Node
		require.NoError(t, yaml.Unmarshal([]byte(text), &doc), text)
		return value(doc.Content[0])
	}
	for _, refused := range []string{"yes", "Off", "TRUE", "Null", "<<", "=", "0123", "0x1F", "0b10", "+1", "1_000", "1:30", "1.5", "1.", ".5",
		"-.inf", ".NaN", "1:30.5", "2026-01-01", "2026-1-1 10:00:00", "2026-01-01T10:00:00.5+01:00", "!!str 1", "{1: a}"} {
		_, err := read(refused)
		assert.Error(t, err, refused)
	}
	for text, want := range map[string]any{"true": true, "false": false, "null": nil, "~": nil, "12": json.Number("12"), "-7": json.Number("-7"),
		"0.2.1": "0.2.1", "v1": "v1", "'yes'": "yes", `"1.5"`: "1.5", "yesterday": "yesterday", "1.2e5x": "1.2e5x"} {
		got, err := read(text)
		require.NoError(t, err, text)
		assert.Equal(t, want, got, text)
	}
	var b strings.Builder
	pythonJSON(&b, map[string]any{"b": []any{nil, true, false, json.Number("3")}, "a": "é\U0001f600\x7f\x01\"\\\b\f\n\r\t<>&~ "})
	assert.Equal(t, `{"a":"\u00e9\ud83d\ude00\u007f\u0001\"\\\b\f\n\r\t<>&~ ","b":[null,true,false,3]}`, b.String())
}

func TestArtifactPaths(t *testing.T) {
	for _, bad := range []string{"", "/a", "a/", "a//b", "./a", "a/..", `a\b`, "a\nb", "a\x7fb"} {
		assert.False(t, artifactPath(bad), "%q", bad)
	}
	assert.True(t, artifactPath("a/b c/é.txt"))
}
