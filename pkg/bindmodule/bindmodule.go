// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package bindmodule is the logic of the binding module (WP4): it closes the input binding over the step's material, derives
// the one request that material gives, asks the host for its evaluation, seals the bound request record and answers with the
// CICBoundOutput. It has no capability of its own: the host function is handed to it.
package bindmodule

import (
	"crypto/sha256"
	_ "embed" // the coverage rules are part of the module
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"
	"centralrelay/pkg/strictjson"
)

// rulesFile are the coverage rules this module release derives with; its digest is what a record names.
//
//go:embed coverage-rules.json
var rulesFile []byte

// RulesDigest pins the embedded coverage rules: other rules are another module release.
const RulesDigest = "sha256:af6c51f153ecfab0f3f9d164f8774fff26601a4c9ada0e49da1131d787b920dd"

// ContractID is the evaluation contract the module asks for when its input closes no reference resolution.
const ContractID = "cic-eval/engine-process@2"

// ReferencesContractID is the one it asks for when the correspondence maps a reference: the evaluation of an input that closes the
// reference resolution the host made from its ledger.
const ReferencesContractID = "cic-eval/engine-process@3"

// OutputKind and OutputVersion name the step output (WP4-OUT-1).
const (
	// OutputKind is the kind member of the output.
	OutputKind = "CICBoundOutput"
	// OutputVersion is its version member.
	OutputVersion = 1
)

// The failure codes of the module itself; others are the bound record's or the host's.
const (
	// CodeInputInvalid: the step input is not of the module's form.
	CodeInputInvalid = "BIND_INPUT_INVALID"
	// CodeNotKept: the host did not collect an object of the evidence.
	CodeNotKept = "BIND_EVIDENCE_NOT_KEPT"
	// CodeHost: the host's answer could not be obtained or read.
	CodeHost = "BIND_HOST_ANSWER_INVALID"
)

// Input is the step input. Every byte string is base64: the record is over exact bytes.
type Input struct {
	// SchemaB64, ObjectB64, ReceiptB64 and EvidenceB64 are the schema, the object projection, the receipt and the element evidence.
	SchemaB64   string `json:"schema_b64"`
	ObjectB64   string `json:"object_projection_b64"`
	ReceiptB64  string `json:"receipt_b64"`
	EvidenceB64 string `json:"evidence_b64"`
	// ObservationB64 is the exact raw result of the observe call.
	ObservationB64 string `json:"observation_b64"`
	// CorrespondenceB64 is the provider correspondence the object is mapped through; absent: the schema's own names.
	CorrespondenceB64 string `json:"correspondence_b64,omitempty"`
	// ScopeID, ObservedKind and RequestedResourceID say what was asked for.
	ScopeID             string `json:"scope_id"`
	ObservedKind        string `json:"observed_kind"`
	RequestedResourceID string `json:"requested_resource_id"`
	// RegistryCommit names the registry release of the schema.
	RegistryCommit string `json:"registry_commit"`
	// Verifiers names, per link, who recomputes it. They are the caller's statement; the record repeats them.
	Verifiers map[string]boundrecord.Verifier `json:"verifiers"`
}

// inputShape is the exact form of the input.
var inputShape = func() *strictjson.Shape {
	names := []string{"schema_b64", "object_projection_b64", "receipt_b64", "evidence_b64", "observation_b64", "scope_id", "observed_kind",
		"requested_resource_id", "registry_commit", "verifiers"}
	keys := map[string]*strictjson.Shape{}
	for _, n := range names {
		keys[n] = nil
	}
	keys["verifiers"] = &strictjson.Shape{Free: true}
	keys["correspondence_b64"] = nil
	return &strictjson.Shape{Keys: keys, Required: names}
}()

// Output is the step output (WP4-OUT-1).
type Output struct {
	// Kind and Version name the form.
	Kind    string `json:"kind"`
	Version int    `json:"version"`
	// BindingDigest is the record's own; RecordDigest is over the record's bytes.
	BindingDigest string `json:"binding_digest"`
	RecordDigest  string `json:"record_digest"`
	// VerdictObject is the verdict's object outcome.
	VerdictObject string `json:"verdict_object"`
}

// Bound is what a successful binding made: the output, and every object its digests name that the module held.
type Bound struct {
	// Output is the step output.
	Output Output
	// Objects are the bytes behind the record's locators and the record itself.
	Objects [][]byte
}

// Evaluate is the host function: it takes the wire call and returns the wire answer.
type Evaluate func(call []byte) ([]byte, error)

// Keep is the host function that collects one object of the evidence: it takes the object and returns the wire answer.
type Keep func(object []byte) ([]byte, error)

// References is the host function that gives the reference resolution of the host's ledger: it takes nothing the guest chose and
// returns the wire answer.
type References func() ([]byte, error)

// Error is a failed binding with its code.
type Error struct {
	// Code is stable.
	Code string
	// Detail says what failed.
	Detail string
}

// Error renders the code and the detail.
func (e *Error) Error() string { return e.Code + ": " + e.Detail }

// answer is the host's answer as the module reads it.
type answer struct {
	OK             bool   `json:"ok"`
	Code           string `json:"code"`
	Response       []byte `json:"response_b64"`
	Verdict        []byte `json:"verdict_b64"`
	RequestSHA256  string `json:"request_sha256"`
	ResponseSHA256 string `json:"response_sha256"`
	VerdictDigest  string `json:"verdict_digest"`
	BinarySHA256   string `json:"binary_sha256"`
	EngineName     string `json:"engine_name"`
	EngineVersion  string `json:"engine_version"`
	EngineSource   string `json:"engine_source"`
}

// locator is the content-derived address of bytes (WP4-EXEC-4).
func locator(b []byte) string {
	s := sha256.Sum256(b)
	return "cas:sha256:" + hex.EncodeToString(s[:])
}

// coded turns a failure of a lower layer into the module's error, keeping the bound record's code.
func coded(fallback string, err error) *Error {
	var b *boundrecord.Error
	if errors.As(err, &b) {
		return &Error{Code: b.Code, Detail: b.Error()}
	}
	return &Error{Code: fallback, Detail: err.Error()}
}

// decode reads the step input into the material and the metadata of an input binding.
func decode(raw []byte) (boundrecord.InputMaterial, boundrecord.Meta, error) {
	var m boundrecord.InputMaterial
	var meta boundrecord.Meta
	if err := strictjson.Scan(raw, inputShape); err != nil {
		return m, meta, err
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		return m, meta, err
	}
	for _, f := range []struct {
		name, text string
		into       *[]byte
	}{
		{"schema_b64", in.SchemaB64, &m.SchemaYAML}, {"object_projection_b64", in.ObjectB64, &m.ObjectProjection},
		{"receipt_b64", in.ReceiptB64, &m.Receipt}, {"evidence_b64", in.EvidenceB64, &m.Evidence},
		{"observation_b64", in.ObservationB64, &m.OracleResponse},
	} {
		b, err := base64.StdEncoding.Strict().DecodeString(f.text)
		if err != nil || len(b) == 0 {
			return m, meta, fmt.Errorf("%s is not base64 of a non-empty byte string", f.name)
		}
		*f.into = b
	}
	// present but empty is not the same as absent: it is refused like any other empty byte string
	var given map[string]json.RawMessage
	if err := json.Unmarshal(raw, &given); err != nil {
		return m, meta, err
	}
	if _, ok := given["correspondence_b64"]; ok {
		b, err := base64.StdEncoding.Strict().DecodeString(in.CorrespondenceB64)
		if err != nil || len(b) == 0 {
			return m, meta, fmt.Errorf("correspondence_b64 is not base64 of a non-empty byte string")
		}
		m.Correspondence = b
	}
	rules, err := observation.ParseRules(rulesFile, RulesDigest)
	if err != nil {
		return m, meta, err
	}
	m.Rules, m.Scope = rules, realization.Context{ScopeID: in.ScopeID}
	meta = boundrecord.Meta{Verifiers: in.Verifiers, RegistryCommit: in.RegistryCommit, ObservedKind: in.ObservedKind,
		RequestedResourceID: in.RequestedResourceID}
	return m, meta, nil
}

// Bind runs the module's one operation over the step input.
func Bind(raw []byte, evaluate Evaluate, keep Keep, references References) (*Bound, *Error) {
	m, meta, err := decode(raw)
	if err != nil {
		return nil, &Error{Code: CodeInputInvalid, Detail: err.Error()}
	}
	mapped, err := boundrecord.MappedDocument(m, meta.ObservedKind)
	if err != nil {
		return nil, coded(boundrecord.CodeMap, err)
	}
	contract := ContractID
	if reads, err := boundrecord.ReadsReferences(m, meta.ObservedKind); err != nil {
		return nil, coded(boundrecord.CodeMap, err)
	} else if reads {
		// the host's own resolution is taken before the request is derived: the semantic reference of an identifier is read from it, and
		// from nothing the step's input says
		if m.References, err = resolution(references); err != nil {
			return nil, coded(CodeHost, err)
		}
		contract = ReferencesContractID
	}
	if m.Request, err = boundrecord.DeriveRequest(m, meta.ObservedKind, meta.RequestedResourceID); err != nil {
		return nil, coded(CodeInputInvalid, err)
	}
	// the object's digest is Forms' own and its bytes here are the projection's; every other locator is over the link's bytes
	meta.Locators = map[string]string{"schema": locator(m.SchemaYAML), "object": locator(m.ObjectProjection), "receipt": locator(m.Receipt),
		"evidence": locator(m.Evidence), "map": locator(mapped), "observation": locator(m.OracleResponse), "request": locator(m.Request)}
	if m.References != nil {
		meta.Locators["references"] = locator(m.References)
	}
	input, err := boundrecord.NewInput(m, meta)
	if err != nil {
		return nil, coded(CodeInputInvalid, err)
	}
	res, herr := ask(evaluate, contract, input, m.Request)
	if herr != nil {
		return nil, herr
	}
	result, err := boundrecord.ResultFrom(input, res, locator(res.Verdict))
	if err != nil {
		return nil, coded(CodeHost, err)
	}
	record := boundrecord.Seal(input, result)
	// a record that does not verify is never given out
	if err := boundrecord.Verify(record, m, boundrecord.ResultMaterial{Verdict: res.Verdict, PinnedBinaryDigest: res.BinaryDigest}); err != nil {
		return nil, coded(CodeHost, err)
	}
	bytes := record.Bytes()
	objects := [][]byte{m.SchemaYAML, m.ObjectProjection, m.Receipt, m.Evidence, mapped, m.OracleResponse, m.Request, res.Response, res.Verdict, rulesFile}
	if m.References != nil {
		objects = append(objects, m.References) // the host's resolution, the object the references link names
	}
	if m.Correspondence != nil {
		// the mapped document names it by digest; the verifier reads it from the evidence
		objects = append(objects, m.Correspondence)
	}
	// the record is the last object
	objects = append(objects, bytes)
	// the output names the record, so it is given only once the host holds every object behind it
	if err := hand(keep, objects); err != nil {
		return nil, err
	}
	return &Bound{
		Output: Output{Kind: OutputKind, Version: OutputVersion, BindingDigest: record.BindingDigest,
			RecordDigest: boundrecord.Digest(bytes), VerdictObject: result.Object},
		Objects: objects,
	}, nil
}

// hand gives every object to the host.
func hand(keep Keep, objects [][]byte) *Error {
	for _, o := range objects {
		raw, err := keep(o)
		if err != nil {
			return &Error{Code: CodeNotKept, Detail: err.Error()}
		}
		var a struct {
			OK     bool   `json:"ok"`
			Code   string `json:"code"`
			Digest string `json:"digest"`
		}
		if err := json.Unmarshal(raw, &a); err != nil || !a.OK || a.Digest != boundrecord.Digest(o) {
			return &Error{Code: CodeNotKept, Detail: "the host did not collect " + boundrecord.Digest(o) + ": " + a.Code}
		}
	}
	return nil
}

// ask makes the one evaluation call and checks that the answer is to this request.
func ask(evaluate Evaluate, contract string, input boundrecord.InputBinding, request []byte) (*enginecli.Result, *Error) {
	call, err := json.Marshal(map[string]string{"contract_id": contract,
		"input_binding_b64": base64.StdEncoding.EncodeToString(input.Bytes()), "request_b64": base64.StdEncoding.EncodeToString(request)})
	if err != nil {
		return nil, &Error{Code: CodeHost, Detail: err.Error()}
	}
	raw, err := evaluate(call)
	if err != nil {
		return nil, &Error{Code: CodeHost, Detail: err.Error()}
	}
	var a answer
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, &Error{Code: CodeHost, Detail: err.Error()}
	}
	if !a.OK {
		if a.Code == "" {
			a.Code = CodeHost
		}
		return nil, &Error{Code: a.Code, Detail: "the host did not accept the evaluation"}
	}
	if a.RequestSHA256 != boundrecord.Digest(request) || a.VerdictDigest != boundrecord.Digest(a.Verdict) ||
		a.ResponseSHA256 != boundrecord.Digest(a.Response) || a.BinarySHA256 == "" {
		return nil, &Error{Code: CodeHost, Detail: "the answer's digests are not those of this request and these bytes"}
	}
	return &enginecli.Result{Verdict: a.Verdict, VerdictDigest: a.VerdictDigest, RequestDigest: a.RequestSHA256, BinaryDigest: a.BinarySHA256,
		Engine: enginecli.Identity{Name: a.EngineName, Version: a.EngineVersion, Source: a.EngineSource}, Response: a.Response}, nil
}

// resolution takes the reference resolution from the host and checks that it is the document it names by its digest.
func resolution(references References) ([]byte, error) {
	if references == nil {
		return nil, errors.New("the host gives no reference resolution")
	}
	raw, err := references()
	if err != nil {
		return nil, err
	}
	var a struct {
		OK         bool   `json:"ok"`
		Code       string `json:"code"`
		Resolution []byte `json:"references_b64"`
		Digest     string `json:"references_sha256"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, err
	}
	if !a.OK || len(a.Resolution) == 0 || a.Digest != boundrecord.Digest(a.Resolution) {
		return nil, fmt.Errorf("the host did not give its reference resolution: %s", a.Code)
	}
	return a.Resolution, nil
}
