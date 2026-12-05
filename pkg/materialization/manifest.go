// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package materialization is ORIGIN-2: the signed materialisation input manifest and the deterministic recompute of the
// Forms object, receipt and element evidence from it. The author signs, as an artifact:sign artifact, one closed document
// that names the authored document and everything it is read under: the expected schema release, the grammar, the access
// keys, the capabilities, the primitive release and the Forms implementation. There is no receipt signature: a receipt is
// right when it is byte for byte what the authenticated inputs give.
//
// Nothing here says when the manifest was signed (no time evidence), and a signer is authorised by key, through the
// operator's pinned bundle; no certificate chain is built.
package materialization

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"centralrelay/pkg/objreqmap"
)

// The manifest contracts; a change of any rule is a new identifier.
const (
	// ManifestVersion approves the authored document and what it is read under. It names no workflow input and no
	// correspondence.
	ManifestVersion = "cic-materialization-manifest/1"
	// ManifestVersion2 approves the whole workflow input as well, by its canonical digest, and names the provider
	// correspondence the object is mapped through, or none. The two requirements are independent.
	ManifestVersion2 = "cic-materialization-manifest/2"
)

// The refusal codes of the manifest, its signature and its trust. Each names the requirement that does not hold.
const (
	// CodeManifestInvalid: the bytes are not the canonical form of a complete, closed manifest.
	CodeManifestInvalid = "MANIFEST_INVALID"
	// CodeCorrespondence: a version 1 manifest names a provider correspondence.
	CodeCorrespondence = "CORRESPONDENCE_VERSION"
	// CodeSignatureInvalid: the envelope is not well formed, or the signature does not verify over the manifest.
	CodeSignatureInvalid = "SIGNATURE_INVALID"
	// CodeSignatureRole: the signature is not an artifact:sign signature.
	CodeSignatureRole = "SIGNATURE_ROLE"
	// CodeSignerUnauthorized: the pinned bundle does not give the key the role.
	CodeSignerUnauthorized = "SIGNER_NOT_AUTHORIZED"
	// CodeSignerScope: the key may sign artifacts, but the bundle does not let it approve materialisation inputs.
	CodeSignerScope = "SIGNER_SCOPE"
	// CodeDocument: the authored document is not the one the manifest names.
	CodeDocument = "DOCUMENT_MISMATCH"
	// CodeImplementation: the manifest's Forms implementation is not the one linked into this verifier.
	CodeImplementation = "FORMS_IMPLEMENTATION_MISMATCH"
	// CodeTrust: the bundle is not the one the operator pinned, or is not well formed.
	CodeTrust = "TRUST_NOT_ADMITTED"
)

// Error is a refusal with its stable code.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// Detail says what does not hold.
	Detail string
}

// Error renders the code and the detail.
func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// refuse builds a refusal with its code.
func refuse(code, format string, a ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Schema is the release the author expects the document to be read against.
type Schema struct {
	// Digest is sha256:<hex> of the whole schema file.
	Digest string `json:"digest"`
	// Name is namespace:kind of the schema's identity, Version its version.
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Release are the primitive release members the receipt carries; the author states them.
type Release struct {
	PrimitiveRelease      string `json:"primitive_release"`
	PrimitiveSourceCommit string `json:"primitive_source_commit"`
	PrimitiveBuildHash    string `json:"primitive_build_hash"`
	GrammarSHA256         string `json:"grammar_sha256"`
	GrammarSchemaSHA256   string `json:"grammar_schema_sha256"`
}

// Implementation identifies a Forms module by its path, version and content hash (the go.sum form).
type Implementation struct {
	Module  string `json:"module"`
	Version string `json:"version"`
	Sum     string `json:"sum"`
}

// Manifest is the whole closed input of a materialisation.
type Manifest struct {
	Version string `json:"version"`
	// AuthoredDocumentDigest is sha256:<hex> of the authored document's bytes.
	AuthoredDocumentDigest string `json:"authored_document_digest"`
	Schema                 Schema `json:"schema"`
	// Grammar is the grammar pin the schema is read under.
	Grammar string `json:"grammar"`
	// AccessKeys is the key set of the Access atom; Capabilities maps a top-level field to its capability.
	AccessKeys   []string          `json:"access_keys"`
	Capabilities map[string]string `json:"capabilities"`
	Release      Release           `json:"release"`
	Forms        Implementation    `json:"forms"`
	// CorrespondenceDigest names the provider correspondence the object is mapped with; null: none.
	CorrespondenceDigest *string `json:"correspondence_digest"`
	// WorkflowInputDigest is sha256:<hex> of the canonical bytes of the whole workflow input; required in version 2, and
	// not a member of version 1.
	WorkflowInputDigest string `json:"workflow_input_digest,omitempty"`
}

// digestOf is sha256:<hex> of bytes.
func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// isDigest reports whether s is sha256: and 64 lower-case hex digits.
func isDigest(s string) bool {
	h, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(h) == 64 && strings.Trim(h, "0123456789abcdef") == ""
}

// canonicalForm decodes raw into v and requires raw to be exactly the canonical form of v: sorted keys, no spaces, every
// member present, none unknown and none repeated.
func canonicalForm(raw []byte, v any) error {
	if err := json.Unmarshal(raw, v); err != nil {
		return err
	}
	again, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(again))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return err
	}
	if !bytes.Equal(objreqmap.CanonicalJSON(generic), raw) {
		return fmt.Errorf("not the canonical form of the closed document")
	}
	return nil
}

// ParseManifest reads a manifest: its canonical form, every member filled, every digest well formed.
func ParseManifest(raw []byte) (*Manifest, error) {
	var m Manifest
	if err := canonicalForm(raw, &m); err != nil {
		return nil, refuse(CodeManifestInvalid, "%v", err)
	}
	if m.Version != ManifestVersion && m.Version != ManifestVersion2 {
		return nil, refuse(CodeManifestInvalid, "version %q", m.Version)
	}
	for what, d := range map[string]string{"authored_document_digest": m.AuthoredDocumentDigest, "schema.digest": m.Schema.Digest,
		"release.primitive_build_hash": m.Release.PrimitiveBuildHash, "release.grammar_sha256": m.Release.GrammarSHA256,
		"release.grammar_schema_sha256": m.Release.GrammarSchemaSHA256} {
		if !isDigest(d) {
			return nil, refuse(CodeManifestInvalid, "%s is not a sha256 digest", what)
		}
	}
	for what, s := range map[string]string{"schema.name": m.Schema.Name, "schema.version": m.Schema.Version, "grammar": m.Grammar,
		"release.primitive_release": m.Release.PrimitiveRelease, "release.primitive_source_commit": m.Release.PrimitiveSourceCommit,
		"forms.module": m.Forms.Module, "forms.version": m.Forms.Version, "forms.sum": m.Forms.Sum} {
		if s == "" {
			return nil, refuse(CodeManifestInvalid, "%s is empty", what)
		}
	}
	if m.AccessKeys == nil || m.Capabilities == nil {
		return nil, refuse(CodeManifestInvalid, "access_keys and capabilities are required, empty or not")
	}
	sorted := slices.Sorted(slices.Values(m.AccessKeys))
	if slices.Contains(sorted, "") || len(slices.Compact(sorted)) != len(m.AccessKeys) {
		return nil, refuse(CodeManifestInvalid, "an access key is empty or repeated")
	}
	if m.CorrespondenceDigest != nil && m.Version != ManifestVersion2 {
		return nil, refuse(CodeCorrespondence, "a %s manifest", m.Version)
	}
	if m.Version == ManifestVersion && m.WorkflowInputDigest != "" {
		return nil, refuse(CodeManifestInvalid, "workflow_input_digest is not a member of %s", m.Version)
	}
	if m.Version == ManifestVersion2 && !isDigest(m.WorkflowInputDigest) {
		return nil, refuse(CodeManifestInvalid, "workflow_input_digest is not a sha256 digest")
	}
	if m.CorrespondenceDigest != nil && !isDigest(*m.CorrespondenceDigest) {
		return nil, refuse(CodeManifestInvalid, "correspondence_digest is not a sha256 digest")
	}
	return &m, nil
}
