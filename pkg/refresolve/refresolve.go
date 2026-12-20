// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package refresolve reads the reference resolution of an observation: the document that says which semantic reference a provider
// identifier stands for in one realization, as the host's own ledger bound it. The Engine never sees the ledger: it compares semantic
// references, and this document is the only thing a reference's value is taken from. It is produced by the host from the bindings it
// proved, kept as evidence, linked into the bound record by its digest and recomputed by an independent verifier from the binding
// packages it names; this package only reads it and answers one question, what an identifier resolves to.
//
// A resolution is never guessed: an identifier no entry holds and one whose binding has ended have no reference, a document in which two
// held bindings claim one identifier is refused, and so is a document of another realization.
package refresolve

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
)

// Kind and Contract identify the document.
const (
	// Kind is the kind member of the document.
	Kind = "CICReferenceResolutionV0"
	// Contract is the contract the document is read under; a change of any rule is a new identifier.
	Contract = "cic-reference-resolution/1"
)

// The refusal codes.
const (
	// CodeInvalid: the document is not a closed document of this contract.
	CodeInvalid = "REFRES_INVALID"
	// CodeRealization: the document is of another realization (scope) than the observation's.
	CodeRealization = "REFRES_OTHER_REALIZATION"
)

// The binding states and origins of an entry.
const (
	// StateHeld: the binding is on the ledger and the object is not ended.
	StateHeld = "held"
	// StateEnded: the binding was ended (the object is gone or released); it resolves nothing.
	StateEnded = "ended"
	// OriginCreated and OriginAdopted: how the object came to be bound.
	OriginCreated = "created"
	// OriginAdopted: the object existed and the binding was adopted.
	OriginAdopted = "adopted"
)

// Error is a refusal with its stable code.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// Detail says what was refused.
	Detail string
}

// Error renders the code and the detail.
func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// fail builds a refusal with its code.
func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Entry is one proven binding: a provider identifier and the semantic reference it stands for under a parent schema.
type Entry struct {
	// ProviderID is the identifier the provider uses (an OCID).
	ProviderID string `json:"provider_id"`
	// ParentSchema is the schema (namespace:kind) of the bound object.
	ParentSchema string `json:"parent_schema"`
	// SemanticRef is the reference an intent names the object by.
	SemanticRef string `json:"semantic_ref"`
	// BindingDigest is the binding digest of the provider coordinates of the object (host, base path, resource, scope, key).
	BindingDigest string `json:"binding_digest"`
	// BindingOrigin is created or adopted.
	BindingOrigin string `json:"binding_origin"`
	// BindingState is held or ended.
	BindingState string `json:"binding_state"`
	// EvidenceDigest is the digest of the binding package (the adoption or the created-object binding) a verifier recomputes the entry from.
	EvidenceDigest string `json:"evidence_digest"`
}

// Doc is a parsed reference resolution.
type Doc struct {
	// Digest is sha256:<hex> over the document bytes.
	Digest string
	// ScopeID is the realization (compartment) every entry is of.
	ScopeID string
	// LedgerSeq and LedgerHead are the ledger entry the bindings are read after and its chain digest: the state of the bindings when the
	// observation was made, not a later one.
	LedgerSeq  uint64
	LedgerHead string
	// Entries are the proven bindings, in the document's order.
	Entries []Entry
}

// sha256Re is the form of a digest.
var sha256Re = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Parse reads a reference resolution: a closed JSON document, every member required, no entry repeated.
func Parse(raw []byte) (*Doc, error) {
	var in struct {
		Kind     string  `json:"kind"`
		Contract string  `json:"contract"`
		ScopeID  string  `json:"scope_id"`
		Seq      uint64  `json:"ledger_seq"`
		Head     string  `json:"ledger_head"`
		Entries  []Entry `json:"entries"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fail(CodeInvalid, "%v", err)
	}
	if dec.More() {
		return nil, fail(CodeInvalid, "trailing data after the document")
	}
	if in.Seq == 0 || !sha256Re.MatchString(in.Head) {
		return nil, fail(CodeInvalid, "the ledger position is missing")
	}
	if in.Kind != Kind || in.Contract != Contract || in.ScopeID == "" {
		return nil, fail(CodeInvalid, "kind %q, contract %q, scope %q", in.Kind, in.Contract, in.ScopeID)
	}
	seen := map[string]bool{}
	for i, e := range in.Entries {
		if e.ProviderID == "" || e.ParentSchema == "" || e.SemanticRef == "" || !sha256Re.MatchString(e.BindingDigest) || !sha256Re.MatchString(e.EvidenceDigest) {
			return nil, fail(CodeInvalid, "entry %d is incomplete", i)
		}
		if (e.BindingOrigin != OriginCreated && e.BindingOrigin != OriginAdopted) || (e.BindingState != StateHeld && e.BindingState != StateEnded) {
			return nil, fail(CodeInvalid, "entry %d: the origin %q or the state %q is not known", i, e.BindingOrigin, e.BindingState)
		}
		key := e.ParentSchema + "\x00" + e.ProviderID + "\x00" + e.BindingState
		if seen[key] {
			return nil, fail(CodeInvalid, "entry %d repeats %s under %s in the state %s", i, e.ProviderID, e.ParentSchema, e.BindingState)
		}
		seen[key] = true
	}
	sum := sha256.Sum256(raw)
	return &Doc{Digest: "sha256:" + hex.EncodeToString(sum[:]), ScopeID: in.ScopeID, LedgerSeq: in.Seq, LedgerHead: in.Head, Entries: in.Entries}, nil
}

// Resolve is the semantic reference the identifier stands for under the parent schema in the scope. ok is false when there is none: no
// entry holds the identifier or its binding has ended. A document of another scope than
// the observation's is refused, not read as "none".
func (d *Doc) Resolve(scope, providerID, parentSchema string) (ref string, ok bool, err error) {
	if d.ScopeID != scope {
		return "", false, fail(CodeRealization, "the resolution is of the realization %s, the observation of %s", d.ScopeID, scope)
	}
	for _, e := range d.Entries {
		if e.ProviderID != providerID || e.ParentSchema != parentSchema || e.BindingState != StateHeld {
			continue
		}
		ref, ok = e.SemanticRef, true // Parse admits one held entry of an identifier under a schema
	}
	return ref, ok, nil
}
