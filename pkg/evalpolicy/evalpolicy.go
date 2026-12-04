// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package evalpolicy is the operator's evaluator policy (WP4-AUTH, WP4-POL): which module releases may ask for an evaluation and
// which evaluator binaries may answer, per evaluation contract. The policy is data the operator writes; this package names no
// evaluator. It is accepted only if the pinned trust bundle lists the digest of its bytes.
//
// Status: scaffold. Nothing dispatches through it yet; the evaluate host boundary is not wired.
package evalpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"

	"centralrelay/pkg/strictjson"
)

// Kind and Version name the document form.
const (
	// Kind is the only accepted kind.
	Kind = "CICEvaluatorPolicy"
	// Version is the only accepted version.
	Version = 1
)

// Refusal codes, stable for callers and verifiers.
const (
	// CodeInvalid: the bytes are not a policy of this form.
	CodeInvalid = "EVALUATOR_POLICY_INVALID"
	// CodeUnaccepted: the digest of the policy is not listed by the pinned trust bundle.
	CodeUnaccepted = "EVALUATOR_POLICY_UNACCEPTED"
)

// Error is a refusal with its stable code.
type Error struct {
	// Code is one of the Code constants.
	Code string
	// Detail is a human-readable explanation.
	Detail string
}

// Error renders the refusal.
func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// fail builds a refusal with its code and a formatted detail.
func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Module is one module release that holds binding:evaluate: exactly this envelope under exactly this ABI profile.
type Module struct {
	// EnvelopeDigest is the digest of the module's release envelope.
	EnvelopeDigest string `json:"envelope_digest"`
	// ProfileID is the ABI profile id.
	ProfileID string `json:"profile_id"`
	// ProfileDigest is the ABI profile digest.
	ProfileDigest string `json:"profile_digest"`
}

// Evaluator is one binary allowed to answer a contract.
type Evaluator struct {
	// BinarySHA256 is the identity: the digest of the executable's bytes.
	BinarySHA256 string `json:"binary_sha256"`
	// Label is the operator's note; it identifies nothing.
	Label string `json:"label"`
}

// Contract lists the evaluators of one evaluation contract.
type Contract struct {
	// ID is the contract identifier, for example cic-eval/engine-process@2.
	ID string `json:"contract_id"`
	// Evaluators are the allowed binaries.
	Evaluators []Evaluator `json:"evaluators"`
}

// Policy is an accepted evaluator policy.
type Policy struct {
	raw       []byte
	digest    string
	modules   []Module
	contracts []Contract
}

// The closed forms of the policy's values.
var (
	// digestRE is sha256: and 64 lowercase hex.
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// profileRE is an ABI profile id, <namespace>:<name>@<semver>, as the ABI profile itself defines it.
	profileRE = regexp.MustCompile(`^[a-z][a-z0-9]*:[a-z][a-z0-9-]*@[0-9]+\.[0-9]+\.[0-9]+$`)
	// contractRE is an evaluation contract id, cic-eval/<name>@<version>.
	contractRE = regexp.MustCompile(`^cic-eval/[a-z0-9][a-z0-9-]{0,63}@[1-9][0-9]{0,8}$`)
)

// shape is the exact wire shape of the policy.
var shape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "version": nil,
		"binding_modules": {Elem: &strictjson.Shape{
			Keys:     map[string]*strictjson.Shape{"envelope_digest": nil, "profile_id": nil, "profile_digest": nil},
			Required: []string{"envelope_digest", "profile_id", "profile_digest"}}},
		"contracts": {Elem: &strictjson.Shape{
			Keys: map[string]*strictjson.Shape{"contract_id": nil, "evaluators": {Elem: &strictjson.Shape{
				Keys: map[string]*strictjson.Shape{"binary_sha256": nil, "label": nil}, Required: []string{"binary_sha256", "label"}}}},
			Required: []string{"contract_id", "evaluators"}}},
	},
	Required: []string{"kind", "version", "binding_modules", "contracts"},
}

// Digest is the sha256:<hex> of the exact policy bytes.
func Digest(raw []byte) string {
	s := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Admit parses raw and accepts it only if accepted (the list of the pinned trust bundle) names the digest of these bytes.
func Admit(raw []byte, accepted []string) (*Policy, error) {
	d := Digest(raw)
	if !slices.Contains(accepted, d) {
		return nil, fail(CodeUnaccepted, "the pinned trust bundle does not list the policy %s", d)
	}
	if err := strictjson.Scan(raw, shape); err != nil {
		return nil, fail(CodeInvalid, "%v", err)
	}
	var w struct {
		Kind      string     `json:"kind"`
		Version   int        `json:"version"`
		Modules   []Module   `json:"binding_modules"`
		Contracts []Contract `json:"contracts"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, fail(CodeInvalid, "%v", err)
	}
	if w.Kind != Kind || w.Version != Version {
		return nil, fail(CodeInvalid, "kind must be %s, version %d", Kind, Version)
	}
	seenModule := map[Module]bool{}
	for i, m := range w.Modules {
		if !digestRE.MatchString(m.EnvelopeDigest) || !profileRE.MatchString(m.ProfileID) || !digestRE.MatchString(m.ProfileDigest) {
			return nil, fail(CodeInvalid, "binding_modules[%d] is malformed", i)
		}
		if seenModule[m] {
			return nil, fail(CodeInvalid, "binding_modules[%d] is listed twice", i)
		}
		seenModule[m] = true
	}
	seenContract := map[string]bool{}
	for i, c := range w.Contracts {
		if !contractRE.MatchString(c.ID) || seenContract[c.ID] {
			return nil, fail(CodeInvalid, "contracts[%d]: contract_id is malformed or listed twice", i)
		}
		seenContract[c.ID] = true
		seenBinary := map[string]bool{}
		for j, e := range c.Evaluators {
			if !digestRE.MatchString(e.BinarySHA256) || seenBinary[e.BinarySHA256] {
				return nil, fail(CodeInvalid, "contracts[%d].evaluators[%d]: binary_sha256 is malformed or listed twice", i, j)
			}
			seenBinary[e.BinarySHA256] = true
		}
	}
	return &Policy{raw: append([]byte{}, raw...), digest: d, modules: w.Modules, contracts: w.Contracts}, nil
}

// Digest is the digest of the admitted bytes.
func (p *Policy) Digest() string { return p.digest }

// Bytes are the policy's own bytes: what its digest is over and what the evidence keeps.
func (p *Policy) Bytes() []byte { return append([]byte{}, p.raw...) }

// MayEvaluate reports whether exactly this module release under exactly this profile holds binding:evaluate.
func (p *Policy) MayEvaluate(m Module) bool { return p != nil && slices.Contains(p.modules, m) }

// MayAnswer reports whether the binary may answer the contract.
func (p *Policy) MayAnswer(contractID, binarySHA256 string) bool {
	if p == nil {
		return false
	}
	for _, c := range p.contracts {
		if c.ID == contractID {
			return slices.ContainsFunc(c.Evaluators, func(e Evaluator) bool { return e.BinarySHA256 == binarySHA256 })
		}
	}
	return false
}
