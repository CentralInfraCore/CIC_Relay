// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package materialization

import (
	"encoding/base64"
	"slices"

	"centralrelay/pkg/releaseadmission"
)

// SignatureVersion names the carrier of a manifest signature. The signed bytes are the existing release signature input
// (releaseadmission.SignedBytes, CICRELSIGv1) with the role artifact:sign over the digest of the manifest.
const SignatureVersion = "cic-materialization-signature/1"

// Role is the role a manifest signature carries and the bundle has to give the key.
const Role = "artifact:sign"

// Signature is the carrier of one manifest signature.
type Signature struct {
	Version        string `json:"version"`
	ManifestDigest string `json:"manifest_digest"`
	Role           string `json:"role"`
	SignerKeyID    string `json:"signer_key_id"`
	SignerAlg      string `json:"signer_alg"`
	SPKI           string `json:"spki_b64"`
	Value          string `json:"signature_b64"`
}

// Trust is the operator's admitted bundle: who may sign artifacts, and who of them may approve materialisation inputs.
type Trust struct {
	// Digest is over the exact bundle bytes the operator pinned.
	Digest string
	// bundle is the parsed release admission bundle; approves lists per key the artifact kinds it may approve.
	bundle   *releaseadmission.Bundle
	approves map[string][]string
}

// AdmitTrust reads a release admission trust bundle admitted by the digest of its exact bytes. An authority approves
// materialisation inputs only when its entry says so: "approves": ["cic-materialization-manifest/1"].
func AdmitTrust(raw []byte, pinned string) (*Trust, error) {
	if got := digestOf(raw); got != pinned {
		return nil, refuse(CodeTrust, "the bundle bytes digest to %s, the pin is %q", got, pinned)
	}
	v, err := releaseadmission.Decode(raw)
	if err != nil {
		return nil, refuse(CodeTrust, "%v", err)
	}
	b, err := releaseadmission.ParseBundle(v)
	if err != nil {
		return nil, refuse(CodeTrust, "%v", err)
	}
	if b.Invalid {
		return nil, refuse(CodeTrust, "an authority is repeated or one key holds separated roles")
	}
	t := &Trust{Digest: pinned, bundle: b, approves: map[string][]string{}}
	entries, _ := b.Raw["authorities"].([]any)
	for _, e := range entries {
		entry, _ := e.(map[string]any)
		id, _ := entry["key_id"].(string)
		list, _ := entry["approves"].([]any)
		for _, k := range list {
			if kind, ok := k.(string); ok {
				t.approves[id] = append(t.approves[id], kind)
			}
		}
	}
	return t, nil
}

// Authenticated is a manifest an authorised signer signed, with the authored document it names.
type Authenticated struct {
	Manifest *Manifest
	Document []byte
	// ManifestDigest, Signer and TrustDigest say what the authentication rests on.
	ManifestDigest string
	Signer         string
	TrustDigest    string
}

// Authenticate admits a manifest: its closed form, an artifact:sign signature of a key the pinned bundle gives that role
// and lets approve materialisation inputs, the authored document it names, and the Forms implementation it names being the
// one linked into the caller.
func Authenticate(manifest, signature, document []byte, t *Trust, linked Implementation) (*Authenticated, error) {
	if t == nil {
		return nil, refuse(CodeTrust, "no bundle was admitted")
	}
	m, err := ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	var s Signature
	if err := canonicalForm(signature, &s); err != nil {
		return nil, refuse(CodeSignatureInvalid, "the envelope: %v", err)
	}
	digest := digestOf(manifest)
	if s.Version != SignatureVersion || s.ManifestDigest != digest {
		return nil, refuse(CodeSignatureInvalid, "the envelope is %q over %q, the manifest is %s", s.Version, s.ManifestDigest, digest)
	}
	if s.Role != Role {
		return nil, refuse(CodeSignatureRole, "the role %q", s.Role)
	}
	spki, e1 := base64.StdEncoding.Strict().DecodeString(s.SPKI)
	value, e2 := base64.StdEncoding.Strict().DecodeString(s.Value)
	if e1 != nil || e2 != nil {
		return nil, refuse(CodeSignatureInvalid, "the key or the signature is not base64")
	}
	sig := releaseadmission.Signature{Role: Role, Signer: s.SignerKeyID, Algorithm: s.SignerAlg, SPKI: spki, Value: value}
	if !(releaseadmission.CryptoVerifier{}).Verify(sig, digest) {
		return nil, refuse(CodeSignatureInvalid, "the signature does not verify")
	}
	// the key is the one that verified: its identity is the digest of the presented key
	if !slices.Contains(t.bundle.Authorities[s.SignerKeyID], Role) {
		return nil, refuse(CodeSignerUnauthorized, "the bundle does not give %s the role %s", s.SignerKeyID, Role)
	}
	if !slices.Contains(t.approves[s.SignerKeyID], ManifestVersion) {
		return nil, refuse(CodeSignerScope, "the bundle does not let %s approve %s", s.SignerKeyID, ManifestVersion)
	}
	if got := digestOf(document); got != m.AuthoredDocumentDigest {
		return nil, refuse(CodeDocument, "the document digests to %s, the manifest names %s", got, m.AuthoredDocumentDigest)
	}
	if m.Forms != linked {
		return nil, refuse(CodeImplementation, "the manifest names %+v, this verifier links %+v", m.Forms, linked)
	}
	return &Authenticated{Manifest: m, Document: document, ManifestDigest: digest, Signer: s.SignerKeyID, TrustDigest: t.Digest}, nil
}
