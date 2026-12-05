// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package grammarrelease

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"centralrelay/pkg/materialization"
	"centralrelay/pkg/registryrelease"
)

// Refusal codes.
const (
	// CodeUnknownPin: the grammar name has no pinned file set, or the set is not the one its manifest digest names.
	CodeUnknownPin = "GRAMMAR_PIN_UNKNOWN"
	// CodeRefused: the primitive release record is not admitted by the pinned policy.
	CodeRefused = "PRIMITIVE_RELEASE_REFUSED"
	// CodeManifest: a release member of the manifest is not what the admitted record says.
	CodeManifest = "RELEASE_MEMBERS_MISMATCH"
	// CodeNotReleased: the record does not release a file of the pin with the pinned bytes.
	CodeNotReleased = "GRAMMAR_FILE_NOT_RELEASED"
	// CodeFiles: the files supplied are not exactly the files of the pin with the pinned bytes.
	CodeFiles = "GRAMMAR_FILES_MISMATCH"
)

// The two files the receipt's grammar digests are the digests of (cic-primitive-forms P5-3).
const (
	// checkerPath is the grammar checker, the file behind grammar_sha256.
	checkerPath = "proposals/atom-grammar/check_grammar.py"
	// schemaPath is the instance grammar schema, the file behind grammar_schema_sha256.
	schemaPath = "proposals/atom-grammar/instance-grammar.schema.yaml"
)

// Error is a refusal with a stable code.
type Error struct{ Code, Detail string }

// Error is the code and the detail.
func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// refuse is a refusal with a formatted detail.
func refuse(code, format string, a ...any) error { return &Error{code, fmt.Sprintf(format, a...)} }

// Input is what one check reads. Grammar and Release are the members of an authenticated materialisation manifest; the
// record and the files are the caller's; the policy and the time are the operator's.
type Input struct {
	Grammar string
	Release materialization.Release
	Record  []byte
	Files   map[string][]byte
	Policy  *registryrelease.Policy
	Now     time.Time
	Pins    map[string]Pin
}

// Identity is what a held check rests on.
type Identity struct {
	PinManifest, BuildHash string
	Release                registryrelease.Identity
}

// digest is sha256:<hex> of bytes.
func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// manifestOf is the digest of the sha256sum text of the files in path order.
func manifestOf(files map[string]string) string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	var b strings.Builder
	for _, p := range paths {
		b.WriteString(strings.TrimPrefix(files[p], "sha256:") + "  " + p + "\n")
	}
	return digest([]byte(b.String()))
}

// Check holds the three statements to the pin of the grammar name, or refuses.
func Check(in Input) (*Identity, error) {
	pin, known := in.Pins[in.Grammar]
	if !known || manifestOf(pin.Files) != pin.ManifestSHA256 || !strings.HasSuffix(in.Grammar, "-"+pin.ManifestSHA256[len("sha256:"):][:8]) {
		return nil, refuse(CodeUnknownPin, "%q", in.Grammar)
	}
	if len(in.Files) != len(pin.Files) {
		return nil, refuse(CodeFiles, "%d files supplied, the pin has %d", len(in.Files), len(pin.Files))
	}
	for path, want := range pin.Files {
		if raw, ok := in.Files[path]; !ok || digest(raw) != want {
			return nil, refuse(CodeFiles, "%s is missing or has other bytes", path)
		}
	}
	admitted, record := registryrelease.VerifyPrimitive(in.Record, in.Policy, registryrelease.Current, in.Now)
	if record == nil {
		return nil, refuse(CodeRefused, "%v", admitted.Checks)
	}
	released := map[string]string{}
	for _, a := range record.Artifacts {
		released[a.Path] = a.Digest
	}
	for path, want := range pin.Files {
		if released[path] != want {
			return nil, refuse(CodeNotReleased, "%s", path)
		}
	}
	m := in.Release
	for _, c := range []struct{ name, stated, recorded string }{
		{"primitive_release", m.PrimitiveRelease, "v" + record.Version},
		{"primitive_source_commit", m.PrimitiveSourceCommit, record.SourceCommit},
		{"primitive_build_hash", m.PrimitiveBuildHash, record.BuildHash},
		{"grammar_sha256", m.GrammarSHA256, released[checkerPath]},
		{"grammar_schema_sha256", m.GrammarSchemaSHA256, released[schemaPath]},
		{"provenance.grammar_sha256", record.GrammarSHA256, released[checkerPath]},
		{"provenance.grammar_schema_sha256", record.GrammarSchemaSHA256, released[schemaPath]},
	} {
		if c.recorded == "" || c.stated != c.recorded {
			return nil, refuse(CodeManifest, "%s", c.name)
		}
	}
	return &Identity{PinManifest: pin.ManifestSHA256, BuildHash: record.BuildHash, Release: *admitted.Release}, nil
}
