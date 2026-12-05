// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package registryrelease

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// A PrimitiveRelease record of envelope 3 (cic-primitives docs/en/RELEASE-RECORD-CONTRACT.md): the same two signatures
// and the same trust policy requirements as a registry file, over the SHA-256 of the canonical JSON of the whole record
// but release.sign, release.build_hash and cic_countersign.

// Refusal codes of the content of a PrimitiveRelease record.
const (
	// CodeSourceCommit: provenance.source_commit is not 40 lower-case hex digits.
	CodeSourceCommit = "SOURCE_COMMIT_INVALID"
	// CodeArtifacts: the artifact list is missing, malformed, unordered, repeated or not the one the manifest digest names.
	CodeArtifacts = "ARTIFACTS_INVALID"
)

// Artifact is a released file.
type Artifact struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

// Primitive is what an admitted record says about its release.
type Primitive struct {
	Version      string
	SourceCommit string
	// BuildHash is sha256:<hex> of the signed canonical bytes.
	BuildHash string
	// GrammarSHA256 and GrammarSchemaSHA256 are provenance.grammar_*, converted from base64; empty when not 32 bytes.
	GrammarSHA256, GrammarSchemaSHA256 string
	Artifacts                          []Artifact
}

var (
	// commitRE is a full git commit id.
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// sha256RE is the writing of a digest.
	sha256RE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// primitiveRecord is a record taken apart.
type primitiveRecord struct {
	canonical []byte
	whole     map[string]any
	blocks    blocks
}

// splitPrimitive reads a record and writes the bytes its signatures cover.
func splitPrimitive(raw []byte) (*primitiveRecord, string) {
	if len(raw) > MaxBytes {
		return nil, CodeMalformed
	}
	if _, ok := mapping(raw); !ok {
		return nil, CodeMalformed
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) != 1 {
		return nil, CodeMalformed
	}
	read, err := value(doc.Content[0])
	whole, isMap := read.(map[string]any)
	if err != nil || !isMap {
		return nil, CodeMalformed
	}
	release, _ := whole["release"].(map[string]any)
	provenance, _ := whole["provenance"].(map[string]any)
	if whole["kind"] != "PrimitiveRelease" || release["envelope"] != json.Number("3") || provenance["envelope"] != json.Number("3") {
		return nil, CodeUnsupportedEnvelope
	}
	counter, signed := whole["cic_countersign"]
	if !signed || release["sign"] == nil {
		return nil, CodeNotSigned
	}
	payload, covered := map[string]any{}, map[string]any{}
	for k, v := range whole {
		if k != "cic_countersign" {
			payload[k] = v
		}
	}
	for k, v := range release {
		if k != "sign" && k != "build_hash" {
			covered[k] = v
		}
	}
	payload["release"] = covered
	var b strings.Builder
	pythonJSON(&b, payload)
	r := &primitiveRecord{canonical: []byte(b.String()), whole: whole}
	// the countersignature block is covered by no signature: it holds the members the signer writes and no others
	tail, err := yaml.Marshal(map[string]any{"cic_countersign": counter})
	if err != nil {
		return nil, CodeUncovered
	}
	strict := yaml.NewDecoder(strings.NewReader(string(tail)))
	strict.KnownFields(true)
	if strict.Decode(&r.blocks) != nil {
		return nil, CodeUncovered
	}
	createdBy, _ := release["createdBy"].(map[string]any)
	r.blocks.Release.CreatedBy.Certificate, _ = createdBy["certificate"].(string)
	r.blocks.Release.BuildHash, _ = release["build_hash"].(string)
	r.blocks.Release.Sign, _ = release["sign"].(string)
	return r, ""
}

// base64Digest is sha256:<hex> of the canonical base64 spelling of 32 bytes, or empty.
func base64Digest(v any) string {
	s, _ := v.(string)
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != sha256.Size || base64.StdEncoding.EncodeToString(raw) != s {
		return ""
	}
	return "sha256:" + hex.EncodeToString(raw)
}

// describe reads what the record says, in the order of the contract's checks.
func describe(whole map[string]any, digest [32]byte) (*Primitive, string) {
	provenance, _ := whole["provenance"].(map[string]any)
	p := &Primitive{BuildHash: "sha256:" + hex.EncodeToString(digest[:]),
		GrammarSHA256: base64Digest(provenance["grammar_sha256"]), GrammarSchemaSHA256: base64Digest(provenance["grammar_schema_sha256"])}
	p.Version, _ = whole["version"].(string)
	p.SourceCommit, _ = provenance["source_commit"].(string)
	if !commitRE.MatchString(p.SourceCommit) {
		return nil, CodeSourceCommit
	}
	artifacts, _ := whole["artifacts"].(map[string]any)
	files, _ := artifacts["files"].([]any)
	if len(files) == 0 {
		return nil, CodeArtifacts
	}
	var manifest strings.Builder
	for _, f := range files {
		entry, _ := f.(map[string]any)
		path, _ := entry["path"].(string)
		d, _ := entry["digest"].(string)
		// strictly ascending: sorted, and no path twice
		if !artifactPath(path) || !sha256RE.MatchString(d) || (len(p.Artifacts) > 0 && p.Artifacts[len(p.Artifacts)-1].Path >= path) {
			return nil, CodeArtifacts
		}
		p.Artifacts = append(p.Artifacts, Artifact{Path: path, Digest: d})
		manifest.WriteString(d[len("sha256:"):] + "  " + path + "\n")
	}
	if artifacts["manifest_digest"] != digestOf([]byte(manifest.String())) {
		return nil, CodeArtifacts
	}
	return p, ""
}

// artifactPath is section 7 of the contract: a path of a git tree entry.
func artifactPath(p string) bool {
	if strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\\' }) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(p, "/"), func(s string) bool { return s == "" || s == "." || s == ".." })
}

// VerifyPrimitive judges a PrimitiveRelease record against the policy, at the time given. The release is set exactly when
// the record is admitted; Content of the result is then the signed canonical bytes.
func VerifyPrimitive(raw []byte, p *Policy, mode Mode, now time.Time) (Result, *Primitive) {
	codes := map[string]string{}
	for _, id := range checks {
		codes[id] = CodeNotEvaluated
	}
	res := Result{PolicyDigest: p.Digest}
	record, code := splitPrimitive(raw)
	var signers []*signer
	var release *Primitive
	carried := ""
	if code != "" {
		codes[CheckContent] = code
	} else {
		digest := sha256.Sum256(record.canonical)
		release, codes[CheckContent] = describe(record.whole, digest)
		if record.blocks.Release.BuildHash != base64.StdEncoding.EncodeToString(digest[:]) {
			codes[CheckContent] = CodeBuildHash
		}
		if codes[CheckContent] == "" {
			res.ContentDigest = digestOf(record.canonical)
		}
		author, rc := read(RoleRelease, record.blocks.Release.CreatedBy.Certificate, record.blocks.Release.Sign, digest[:])
		counter, cc := read(RoleCountersign, record.blocks.Countersign.Authority.Certificate, record.blocks.Countersign.Sign, digest[:])
		if record.blocks.Countersign.SignedPayload != "build_hash" {
			cc = CodePayload
		}
		codes[CheckReleaseSignature], codes[CheckCountersignature] = rc, cc
		if author != nil && counter != nil {
			signers = []*signer{author, counter}
			carried = record.blocks.Countersign.Authority.RootCertificate
		}
	}
	res.conclude(p, signers, carried, mode, now, codes)
	if !res.Admitted {
		return res, nil
	}
	res.Content = record.canonical
	return res, release
}
