// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package grammarrelease

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"centralrelay/pkg/materialization"
	"centralrelay/pkg/registryrelease"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vectors struct {
	Now, Policy, Grammar, Accepted, Unauthorized string
	Files, Changed                               map[string]string
	Release                                      materialization.Release
	Pin                                          struct {
		Manifest string
		Files    map[string]string
	}
}

func good(t *testing.T) (Input, vectors) {
	t.Helper()
	raw, err := os.ReadFile("../registryrelease/testdata/primitive_vectors.json")
	require.NoError(t, err)
	var v vectors
	require.NoError(t, json.Unmarshal(raw, &v))
	p, err := registryrelease.AdmitPolicy([]byte(v.Policy), digest([]byte(v.Policy)))
	require.NoError(t, err)
	now, err := time.Parse(time.RFC3339, v.Now)
	require.NoError(t, err)
	files := map[string][]byte{}
	for path, text := range v.Files {
		files[path] = []byte(text)
	}
	return Input{Grammar: v.Grammar, Release: v.Release, Record: []byte(v.Accepted), Files: files, Policy: p, Now: now,
		Pins: map[string]Pin{v.Grammar: {ManifestSHA256: v.Pin.Manifest, Files: v.Pin.Files}}}, v
}

func code(t *testing.T, err error) string {
	t.Helper()
	var e *Error
	require.True(t, errors.As(err, &e), "%v", err)
	return e.Code
}

func TestTheGrammarOfAnAdmittedReleaseIsHeld(t *testing.T) {
	in, v := good(t)
	held, err := Check(in)
	require.NoError(t, err)
	assert.Equal(t, v.Pin.Manifest, held.PinManifest)
	assert.Equal(t, v.Release.PrimitiveBuildHash, held.BuildHash)
	assert.NotEmpty(t, held.Release.SPKI)
}

// The record is signed correctly in each of these and still does not release what the pin and the manifest name.
func TestARecordHasToReleaseThePinnedFiles(t *testing.T) {
	for name, want := range map[string]string{"checker_released_with_other_bytes": CodeNotReleased, "file_not_released": CodeNotReleased,
		"provenance_disagrees": CodeManifest, "provenance_absent": CodeManifest, "commit_short": CodeRefused, "envelope_2": CodeRefused} {
		in, v := good(t)
		in.Record = []byte(v.Changed[name])
		// the manifest states what this record says, so that only the named defect is left
		_, release := registryrelease.VerifyPrimitive(in.Record, in.Policy, registryrelease.Current, in.Now)
		if release != nil {
			in.Release.PrimitiveBuildHash = release.BuildHash
		}
		_, err := Check(in)
		require.Error(t, err, name)
		assert.Equal(t, want, code(t, err), name)
	}
	in, v := good(t)
	in.Record = []byte(v.Unauthorized)
	_, err := Check(in)
	assert.Equal(t, CodeRefused, code(t, err))
}

func TestEveryManifestReleaseMemberIsHeldToTheRecord(t *testing.T) {
	for name, change := range map[string]func(*materialization.Release){
		"primitive_release":       func(r *materialization.Release) { r.PrimitiveRelease = "9.9.0" },
		"primitive_source_commit": func(r *materialization.Release) { r.PrimitiveSourceCommit = r.PrimitiveSourceCommit[:7] },
		"primitive_build_hash":    func(r *materialization.Release) { r.PrimitiveBuildHash = digest(nil) },
		"grammar_sha256":          func(r *materialization.Release) { r.GrammarSHA256 = digest(nil) },
		"grammar_schema_sha256":   func(r *materialization.Release) { r.GrammarSchemaSHA256 = r.GrammarSHA256 },
	} {
		in, _ := good(t)
		change(&in.Release)
		_, err := Check(in)
		assert.Equal(t, CodeManifest, code(t, err), name)
		assert.ErrorContains(t, err, name)
	}
}

// The files themselves are judged, not only what the record says about them.
func TestTheFilesHaveToBeThePinnedOnes(t *testing.T) {
	for name, change := range map[string]func(map[string][]byte){
		"other bytes": func(f map[string][]byte) { f["LICENSE.md"] = []byte("other") },
		"missing":     func(f map[string][]byte) { delete(f, "LICENSE.md") },
		"one more":    func(f map[string][]byte) { f["more"] = nil },
		"renamed":     func(f map[string][]byte) { f["more"] = f["LICENSE.md"]; delete(f, "LICENSE.md") },
	} {
		in, _ := good(t)
		change(in.Files)
		_, err := Check(in)
		assert.Equal(t, CodeFiles, code(t, err), name)
	}
}

func TestAPinIsIdentifiedByItsWholeManifest(t *testing.T) {
	in, v := good(t)
	in.Grammar = "other"
	_, err := Check(in)
	assert.Equal(t, CodeUnknownPin, code(t, err))

	in, _ = good(t)
	altered := map[string]string{}
	for p, d := range v.Pin.Files {
		altered[p] = d
	}
	altered["LICENSE.md"] = digest([]byte("other"))
	in.Pins = map[string]Pin{v.Grammar: {ManifestSHA256: v.Pin.Manifest, Files: altered}}
	_, err = Check(in)
	assert.Equal(t, CodeUnknownPin, code(t, err), "a file set the manifest digest does not name")

	in, _ = good(t)
	in.Pins = map[string]Pin{"synthetic-grammar-00000000": in.Pins[v.Grammar]}
	in.Grammar = "synthetic-grammar-00000000"
	_, err = Check(in)
	assert.Equal(t, CodeUnknownPin, code(t, err), "a name that carries another digest")
}

// The built-in pins are what their names and manifest digests say.
func TestTheBuiltInPinsAreWhole(t *testing.T) {
	pins := Pins()
	require.Len(t, pins, 1)
	for name, pin := range pins {
		assert.Equal(t, pin.ManifestSHA256, manifestOf(pin.Files), name)
		assert.True(t, strings.HasSuffix(name, "-"+pin.ManifestSHA256[7:15]), name)
		assert.Len(t, pin.Files, 12)
		assert.Contains(t, pin.Files, checkerPath)
		assert.Contains(t, pin.Files, schemaPath)
	}
}
