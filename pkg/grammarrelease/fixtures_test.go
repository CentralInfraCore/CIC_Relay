// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package grammarrelease_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"centralrelay/pkg/grammarrelease"
	"centralrelay/pkg/materialization"
	"centralrelay/pkg/registryrelease"
)

const (
	pinName  = "cic-primitives-73ae469-6a188078"
	fixtures = "testdata/cic-primitives-73ae469/"
)

// The grammar fixtures are evidence and no second source of truth: these tests hold the fixture bytes, the pin this
// package carries, the pin list of the linked Forms version and the primitive release records to one another.

func read(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return raw
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func files(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	root := fixtures + "files"
	require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)
		out[strings.TrimSuffix(filepath.ToSlash(rel), ".fixture")] = read(t, path)
		return nil
	}))
	return out
}

func TestTheFixturesAreThePinnedFiles(t *testing.T) {
	got := map[string]string{}
	for path, raw := range files(t) {
		got[path] = sum(raw)
	}
	assert.Equal(t, grammarrelease.Pins()[pinName].Files, got)
}

// The pin list is outside the Forms Go module. It is held here by the commit of the linked module version.
func TestThePinIsTheOneOfTheLinkedFormsVersion(t *testing.T) {
	linked := regexp.MustCompile(`(?m)^(?:require |\t)` + regexp.QuoteMeta(materialization.FormsModule) + ` v\S+-([0-9a-f]{12})$`).
		FindSubmatch(read(t, "../../go.mod"))
	require.NotNil(t, linked)
	var list struct {
		Grammar map[string]struct {
			Files          []struct{ Path, SHA256 string }
			ManifestSHA256 string `yaml:"manifest_sha256"`
		}
	}
	require.NoError(t, yaml.Unmarshal(read(t, fixtures+"forms-pins-"+string(linked[1])+".yaml.fixture"), &list),
		"the pin list of the linked Forms commit has to be taken over with a new Forms version")
	theirs, ok := list.Grammar[pinName]
	require.True(t, ok)
	listed := map[string]string{}
	for _, f := range theirs.Files {
		listed[f.Path] = "sha256:" + f.SHA256
	}
	assert.Equal(t, grammarrelease.Pins()[pinName].Files, listed)
	assert.Equal(t, grammarrelease.Pins()[pinName].ManifestSHA256, "sha256:"+theirs.ManifestSHA256)
}

func parse(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var r map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &r))
	return r
}

// acceptance reads the synthetically signed record of the combined measurement, its policy and the release members.
func acceptance(t *testing.T) (rec, policy []byte, members materialization.Release) {
	t.Helper()
	var v struct {
		Record string `json:"primitive_record"`
		Policy string
		Cases  map[string]struct{ Manifest string }
	}
	require.NoError(t, json.Unmarshal(read(t, "../materialization/testdata/acceptance_vectors.json"), &v))
	var m struct{ Release materialization.Release }
	require.NoError(t, json.Unmarshal([]byte(v.Cases["general"].Manifest), &m))
	return []byte(v.Record), []byte(v.Policy), m.Release
}

// The re-signed record releases what the published one releases: only the signer's block and the countersignature differ.
func TestTheSyntheticRecordSaysWhatThePublishedOneSays(t *testing.T) {
	published := parse(t, read(t, fixtures+"primitives-v0.2.1.yaml.fixture"))
	synthetic, _, _ := acceptance(t)
	ours := parse(t, synthetic)
	for _, r := range []map[string]any{published, ours} {
		delete(r, "cic_countersign")
		release := r["release"].(map[string]any)
		for _, signed := range []string{"createdBy", "build_hash", "sign"} {
			require.Contains(t, release, signed)
			delete(release, signed)
		}
	}
	assert.Equal(t, published, ours)
}

func TestOnlyTheSyntheticRecordIsAdmittedBySyntheticTrust(t *testing.T) {
	synthetic, rawPolicy, members := acceptance(t)
	policy, err := registryrelease.AdmitPolicy(rawPolicy, sum(rawPolicy))
	require.NoError(t, err)
	in := grammarrelease.Input{Grammar: pinName, Release: members, Record: synthetic, Files: files(t), Policy: policy,
		Now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC), Pins: grammarrelease.Pins()}
	held, err := grammarrelease.Check(in)
	require.NoError(t, err)
	published := read(t, fixtures+"primitives-v0.2.1.yaml.fixture")
	assert.NotEqual(t, publishedBuildHash(t, published), held.BuildHash, "a re-signed record has an identity of its own")
	in.Record = published
	_, err = grammarrelease.Check(in)
	var refused *grammarrelease.Error
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, grammarrelease.CodeRefused, refused.Code)
}

func publishedBuildHash(t *testing.T, raw []byte) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(parse(t, raw)["release"].(map[string]any)["build_hash"].(string))
	require.NoError(t, err)
	return "sha256:" + hex.EncodeToString(b)
}
