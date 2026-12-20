// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package boundrecord is the Go implementation of the bound request record (cic-factory docs/wp4/bound-request-record-contract-draft.md): the
// record that ties a keyed object, its receipt and element evidence, the Oracle's raw answer, the Engine protocol 2 request and the Engine's
// verdict into links that an independent party can RECOMPUTE, not merely read.
//
// The record has two parts that are verified separately. The INPUT binding is closed before the request is sent: schema, object, receipt,
// evidence, the object-to-request map, the Oracle observation and the request bytes. The RESULT binding is closed after the verdict: it names the
// input binding it answers, the request digest, the verdict, the Engine's own digests and the pinned binary. The binding digest covers both.
//
// What this package recomputes itself: every sha256 over bytes it is handed; the object-to-request map (package objreqmap); the observation
// admission, identity and coverage (package observation); the relations between receipt, evidence and object digest. What it takes on the word of
// another verifier, named in the link: the Forms output_digest of the object (Forms' canonical digest) and the Engine's conformance_plan_digest and
// observation_digest (Engine-owned recomputations; this module cannot import the Engine). The record says which.
package boundrecord

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"
	"centralrelay/pkg/strictjson"
)

// Version names the record format; a change of any rule is a new identifier.
const Version = "cic-bound-request-record/1"

// Refusal codes. Each names the link that does not hold.
const (
	// CodeIncomplete: a link, a locator, a verifier or a required field is missing.
	CodeIncomplete = "BOUND_RECORD_INCOMPLETE"
	// CodeSchema: the schema bytes are not the ones the record names.
	CodeSchema = "BOUND_SCHEMA_MISMATCH"
	// CodeObject: the object projection is not the one the record names.
	CodeObject = "BOUND_OBJECT_MISMATCH"
	// CodeReceipt: the receipt is not the recorded one, or it belongs to another object.
	CodeReceipt = "BOUND_RECEIPT_MISMATCH"
	// CodeEvidence: the element evidence is not the recorded one, or it belongs to another object or receipt.
	CodeEvidence = "BOUND_EVIDENCE_MISMATCH"
	// CodeMap: the map identifier or the mapped intent/plan is not what the object gives.
	CodeMap = "BOUND_MAP_MISMATCH"
	// CodeObservation: the Oracle's raw answer, its identity evidence or the derivation is not the recorded one.
	CodeObservation = "BOUND_OBSERVATION_MISMATCH"
	// CodeCoverage: the request's observation entries are not the coverage the Relay derives from the raw answer.
	CodeCoverage = "BOUND_OBSERVATION_COVERAGE"
	// CodeRequest: the request bytes are not the ones the record names.
	CodeRequest = "BOUND_REQUEST_MISMATCH"
	// CodeInputOfResult: the result binding answers another input binding.
	CodeInputOfResult = "BOUND_RESULT_INPUT_MISMATCH"
	// CodeRequestDigest: the Engine's answer is bound to another request than the input binding's.
	CodeRequestDigest = "BOUND_REQUEST_DIGEST"
	// CodeVerdict: the verdict bytes, or the digests and outcome read from them, are not the recorded ones.
	CodeVerdict = "BOUND_VERDICT_MISMATCH"
	// CodeEngine: the binary that answered is not the pinned one.
	CodeEngine = "BOUND_ENGINE_MISMATCH"
	// CodeReferences: the reference resolution is not the recorded one, is not a document of this contract, is of another realization, or is
	// carried by a record whose map does not read references.
	CodeReferences = "BOUND_REFERENCES_MISMATCH"
	// CodeRecordDigest: the binding digest does not cover the two parts.
	CodeRecordDigest = "BOUND_RECORD_DIGEST"
)

// Error is a refusal with its stable code; Cause carries the code of a lower layer where one decided (for example OBSERVATION_RESOURCE_MISMATCH).
type Error struct {
	// Code is one of the Code constants.
	Code string
	// Detail says what does not hold.
	Detail string
	// Cause is the lower layer's code, "" when this package decided.
	Cause string
}

// Error renders the code, the cause and the detail.
func (e *Error) Error() string {
	if e.Cause != "" {
		return e.Code + " (" + e.Cause + "): " + e.Detail
	}
	return e.Code + ": " + e.Detail
}

// fail builds a refusal with its code.
func fail(code, format string, a ...any) *Error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// Verifier names who recomputes a link and from what: a link without one is not a link.
type Verifier struct {
	// ID names the verifier (a package, a tool).
	ID string `json:"id"`
	// Version is its version.
	Version string `json:"version"`
	// SourcePin is the commit or digest it was built from.
	SourcePin string `json:"source_pin"`
}

// Link is one verifiable relation: a digest, where the bytes can be fetched again, and who verified it with what result.
type Link struct {
	// Kind names the relation (schema, object, receipt, evidence, map, request, observation).
	Kind string `json:"kind"`
	// Digest is sha256:<hex>.
	Digest string `json:"digest"`
	// Locator says where the bytes behind the digest can be fetched. A digest without a locator is not a link.
	Locator string `json:"locator"`
	// Verifier is who recomputes it.
	Verifier Verifier `json:"verifier"`
	// Outcome is the verifier's recorded outcome ("verified").
	Outcome string `json:"outcome"`
}

// ObjectLink is the object: Digest is the Forms output_digest (taken from the receipt, verified by the Forms verifier), ProjectionDigest is the
// sha256 of the projection bytes the map consumed (recomputed here).
type ObjectLink struct {
	Link
	// ProjectionDigest is the sha256 of the object projection bytes.
	ProjectionDigest string `json:"projection_digest"`
}

// SchemaLink is the schema: Digest is the sha256 of the schema bytes; RegistryCommit names the registry release it came from.
type SchemaLink struct {
	Link
	// RegistryCommit is the registry commit the schema was read from.
	RegistryCommit string `json:"registry_commit"`
}

// ObservationLink is the Oracle's answer: Digest is the sha256 of the exact raw result bytes, with the identity evidence and the derivation.
type ObservationLink struct {
	Link
	// Kind of the observed object, the key into the coverage rules.
	ObservedKind string `json:"observed_kind"`
	// RequestedResourceID is what was asked for.
	RequestedResourceID string `json:"requested_resource_id"`
	// RequestedScope is the scope the request was made in.
	RequestedScope string `json:"requested_scope"`
	// ReportedID is the id the provider reported in the state.
	ReportedID string `json:"reported_id"`
	// ReportedScope is the compartment the provider reported in the state.
	ReportedScope string `json:"reported_scope"`
	// RulesDigest is the digest of the coverage rules the derivation used.
	RulesDigest string `json:"rules_digest"`
	// DerivationDigest is the digest of the (path, coverage, basis) list derived from the answer.
	DerivationDigest string `json:"derivation_digest"`
}

// InputBinding is closed before the request is sent.
type InputBinding struct {
	// Schema is the schema the object was made from.
	Schema SchemaLink `json:"schema"`
	// Object is the keyed object.
	Object ObjectLink `json:"object"`
	// Receipt is the engine-form receipt document.
	Receipt Link `json:"receipt"`
	// Evidence is the element evidence document.
	Evidence Link `json:"evidence"`
	// Map is the object-to-request map: Digest is the sha256 of the mapped canonical document, Verifier.ID the map identifier.
	Map Link `json:"map"`
	// Observation is the Oracle answer.
	Observation ObservationLink `json:"observation"`
	// Request is the protocol 2 request bytes.
	Request Link `json:"request"`
	// References is the reference resolution the observed side of a reference was taken from (a map of MapID5); nil, and absent from the
	// canonical bytes, for every record that has none, so that the digest of such a record is what it always was.
	References *Link `json:"references,omitempty"`
}

// ResultBinding is closed after the verdict.
type ResultBinding struct {
	// InputBindingDigest names the input binding this result answers.
	InputBindingDigest string `json:"input_binding_digest"`
	// RequestDigest is the digest the Engine's answer is bound to.
	RequestDigest string `json:"request_digest"`
	// BinaryDigest is the digest of the Engine binary that ran (the pin).
	BinaryDigest string `json:"binary_digest"`
	// EngineName, EngineVersion and EngineSource are what the process reported about itself (informational: the pin is the identity).
	EngineName    string `json:"engine_name"`
	EngineVersion string `json:"engine_version"`
	EngineSource  string `json:"engine_source"`
	// VerdictDigest is the sha256 of the verdict bytes.
	VerdictDigest string `json:"verdict_digest"`
	// VerdictLocator says where the verdict bytes can be fetched.
	VerdictLocator string `json:"verdict_locator"`
	// Object is the verdict's object outcome (CONFORMANT, DRIFT, INCOMPLETE, ...).
	Object string `json:"object"`
	// ConformancePlanDigest is the Engine's digest of the plan (Engine-owned; read from the verdict, not recomputed here).
	ConformancePlanDigest string `json:"conformance_plan_digest"`
	// ObservationDigest is the Engine's digest of the observation list (Engine-owned; read from the verdict, not recomputed here).
	ObservationDigest string `json:"observation_digest"`
}

// Record is the whole bound request record.
type Record struct {
	// Version is Version.
	Version string `json:"version"`
	// Input is the input binding.
	Input InputBinding `json:"input_binding"`
	// Result is the result binding.
	Result ResultBinding `json:"result_binding"`
	// BindingDigest covers the canonical bytes of Input and Result.
	BindingDigest string `json:"binding_digest"`
}

// Digest is the sha256:<hex> of bytes.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// canonical writes a value in the canonical form of objreqmap (sorted keys, no spaces) through its JSON encoding.
func canonical(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // the types here are plain structs of strings
	}
	var generic any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		panic(err)
	}
	return objreqmap.CanonicalJSON(generic)
}

// Bytes is the canonical form of the input binding.
func (b InputBinding) Bytes() []byte { return canonical(b) }

// ParseInput reads an input binding from its canonical bytes; any other bytes, an unknown member included, are refused.
func ParseInput(raw []byte) (InputBinding, error) {
	var b InputBinding
	if err := json.Unmarshal(raw, &b); err != nil {
		return InputBinding{}, fail(CodeIncomplete, "the input binding is not JSON: %v", err)
	}
	if !bytes.Equal(b.Bytes(), raw) {
		return InputBinding{}, fail(CodeIncomplete, "the input binding is not in its canonical form")
	}
	return b, nil
}

// Digest of the input binding: what a result binding names.
func (b InputBinding) Digest() string { return Digest(canonical(b)) }

// bindingDigest covers both parts.
func bindingDigest(in InputBinding, res ResultBinding) string {
	return Digest(canonical(map[string]any{"input_binding": in, "result_binding": res}))
}

// Bytes is the canonical form of the record: what a record digest is computed over.
func (r Record) Bytes() []byte { return canonical(r) }

// Seal fills the record's binding digest.
func Seal(in InputBinding, res ResultBinding) Record {
	return Record{Version: Version, Input: in, Result: res, BindingDigest: bindingDigest(in, res)}
}

// InputMaterial is every byte the input binding is recomputed from.
type InputMaterial struct {
	// SchemaYAML is the schema the object was made from.
	SchemaYAML []byte
	// ObjectProjection is the object's projection JSON.
	ObjectProjection []byte
	// Receipt is the engine-form receipt document.
	Receipt []byte
	// Evidence is the element evidence document.
	Evidence []byte
	// OracleResponse is the exact raw result of the observe call.
	OracleResponse []byte
	// Request is the protocol 2 request bytes.
	Request []byte
	// Rules are the pinned coverage rules.
	Rules *observation.Rules
	// Scope is the realization context the request was made in.
	Scope realization.Context
	// Correspondence is the provider correspondence the object is mapped through (objreqmap.MapID2); nil: none, the
	// schema's names are the provider's. The mapped document, and so the map link, names it by digest.
	Correspondence []byte
	// References is the reference resolution (refresolve) a map of MapID5 takes the semantic reference of a provider identifier from;
	// nil: none, and a reference then has no value and is "unknown".
	References []byte
}

// ResultMaterial is every byte and pin the result binding is recomputed from.
type ResultMaterial struct {
	// Verdict is the verdict bytes as the Engine delivered them.
	Verdict []byte
	// PinnedBinaryDigest is the digest of the Engine binary the operator pinned.
	PinnedBinaryDigest string
}

// incomplete is the refusal for a missing part of the record.
func incomplete(what string) *Error { return fail(CodeIncomplete, "%s is missing", what) }

// complete checks that a link has its kind, digest, locator, verifier and a verified outcome.
func (l Link) complete(kind string) *Error {
	if l.Kind != kind {
		return fail(CodeIncomplete, "the %s link has the kind %q", kind, l.Kind)
	}
	if l.Digest == "" {
		return incomplete(kind + " digest")
	}
	if l.Locator == "" {
		return incomplete(kind + " locator (a digest without a locator is not a link)")
	}
	if l.Verifier.ID == "" || l.Verifier.Version == "" || l.Verifier.SourcePin == "" {
		return incomplete(kind + " verifier")
	}
	if l.Outcome != "verified" {
		return fail(CodeIncomplete, "the %s link's outcome is %q, not verified", kind, l.Outcome)
	}
	return nil
}

// receiptOutputDigest reads materialization.output_digest of an engine-form receipt document.
func receiptOutputDigest(doc []byte) (string, error) {
	var r struct {
		M struct {
			Output string `json:"output_digest"`
		} `json:"materialization"`
	}
	if err := json.Unmarshal(doc, &r); err != nil || r.M.Output == "" {
		return "", fmt.Errorf("no materialization.output_digest")
	}
	return r.M.Output, nil
}

// evidenceDigests reads output_digest and receipt_digest of an element evidence document.
func evidenceDigests(doc []byte) (output, receipt string, err error) {
	var e struct {
		E struct {
			Output  string `json:"output_digest"`
			Receipt string `json:"receipt_digest"`
		} `json:"element_evidence"`
	}
	if err := json.Unmarshal(doc, &e); err != nil || e.E.Output == "" || e.E.Receipt == "" {
		return "", "", fmt.Errorf("no element_evidence output_digest and receipt_digest")
	}
	return e.E.Output, e.E.Receipt, nil
}

// VerifyInput recomputes the input binding from the material. The order is fixed: completeness, schema, object, receipt, evidence, map,
// observation, request; the first thing that does not hold decides the code.
func VerifyInput(b InputBinding, m InputMaterial) error {
	if err := b.Schema.complete("schema"); err != nil {
		return err
	}
	if b.Schema.RegistryCommit == "" {
		return incomplete("schema registry commit")
	}
	if err := b.Object.complete("object"); err != nil {
		return err
	}
	if b.Object.ProjectionDigest == "" {
		return incomplete("object projection digest")
	}
	for kind, l := range map[string]Link{"receipt": b.Receipt, "evidence": b.Evidence, "map": b.Map, "request": b.Request} {
		if err := l.complete(kind); err != nil {
			return err
		}
	}
	o := b.Observation
	if err := o.complete("observation"); err != nil {
		return err
	}
	for name, v := range map[string]string{"observed kind": o.ObservedKind, "requested resource id": o.RequestedResourceID, "requested scope": o.RequestedScope,
		"reported id": o.ReportedID, "reported scope": o.ReportedScope, "rules digest": o.RulesDigest, "derivation digest": o.DerivationDigest} {
		if v == "" {
			return incomplete("observation " + name)
		}
	}

	if got := Digest(m.SchemaYAML); got != b.Schema.Digest {
		return fail(CodeSchema, "the schema bytes digest to %s, the record names %s", got, b.Schema.Digest)
	}
	if got := Digest(m.ObjectProjection); got != b.Object.ProjectionDigest {
		return fail(CodeObject, "the projection bytes digest to %s, the record names %s", got, b.Object.ProjectionDigest)
	}
	if got := Digest(m.Receipt); got != b.Receipt.Digest {
		return fail(CodeReceipt, "the receipt bytes digest to %s, the record names %s", got, b.Receipt.Digest)
	}
	out, err := receiptOutputDigest(m.Receipt)
	if err != nil {
		return fail(CodeReceipt, "%v", err)
	}
	if out != b.Object.Digest {
		return fail(CodeReceipt, "the receipt is of the object %s, the record's object is %s", out, b.Object.Digest)
	}
	if got := Digest(m.Evidence); got != b.Evidence.Digest {
		return fail(CodeEvidence, "the evidence bytes digest to %s, the record names %s", got, b.Evidence.Digest)
	}
	eo, er, err := evidenceDigests(m.Evidence)
	if err != nil {
		return fail(CodeEvidence, "%v", err)
	}
	if eo != b.Object.Digest {
		return fail(CodeEvidence, "the evidence is of the object %s, the record's object is %s", eo, b.Object.Digest)
	}
	if er != b.Receipt.Digest {
		return fail(CodeEvidence, "the evidence is of the receipt %s, the record's receipt is %s", er, b.Receipt.Digest)
	}

	mapped, correspondence, id, err := mapObject(m, o.ObservedKind)
	refs, rerr := parseReferences(m.References)
	if rerr != nil {
		return rerr
	}
	if (b.References != nil) != (len(m.References) > 0) {
		return fail(CodeReferences, "the record's references link and the material's reference resolution do not both exist")
	}
	if refs != nil {
		if id != objreqmap.MapID5 && id != objreqmap.MapID6 {
			return fail(CodeReferences, "the map %q reads no references", id)
		}
		if err := b.References.complete("references"); err != nil {
			return err
		}
		if refs.Digest != b.References.Digest {
			return fail(CodeReferences, "the resolution digests to %s, the record names %s", refs.Digest, b.References.Digest)
		}
	}
	if b.Map.Verifier.ID != id {
		return fail(CodeMap, "the map is %q, the material is mapped by %q", b.Map.Verifier.ID, id)
	}
	if err != nil {
		return fail(CodeMap, "%v", err)
	}
	if got := Digest(mapped.Canonical()); got != b.Map.Digest {
		return fail(CodeMap, "the object maps to %s, the record names %s", got, b.Map.Digest)
	}

	if got := Digest(m.OracleResponse); got != o.Digest {
		return fail(CodeObservation, "the raw answer digests to %s, the record names %s", got, o.Digest)
	}
	acc, err := observation.Accept(m.Rules, o.ObservedKind, o.RequestedResourceID, m.Scope, observation.Outcome{Result: m.OracleResponse})
	if err != nil {
		e := fail(CodeObservation, "the answer is not an admissible observation: %v", err)
		e.Cause = causeOf(err)
		return e
	}
	if m.Scope.ScopeID != o.RequestedScope {
		return fail(CodeObservation, "the request was made in scope %s, the record says %s", m.Scope.ScopeID, o.RequestedScope)
	}
	if rid, scope := string(acc.State["id"]), string(acc.State["compartmentId"]); unquote(rid) != o.ReportedID || unquote(scope) != o.ReportedScope {
		return fail(CodeObservation, "the answer reports id %s in %s, the record says %s in %s", rid, scope, o.ReportedID, o.ReportedScope)
	}
	if acc.RulesDigest != o.RulesDigest || acc.DerivationDigest != o.DerivationDigest {
		return fail(CodeObservation, "the derivation (rules %s, list %s) is not the recorded one", acc.RulesDigest, acc.DerivationDigest)
	}

	if got := Digest(m.Request); got != b.Request.Digest {
		return fail(CodeRequest, "the request bytes digest to %s, the record names %s", got, b.Request.Digest)
	}
	var req struct {
		Intent      json.RawMessage `json:"intent"`
		Plan        json.RawMessage `json:"plan"`
		Observed    json.RawMessage `json:"observed"`
		Observation []struct {
			Path     string `json:"path"`
			Coverage string `json:"coverage"`
		} `json:"observation"`
	}
	if err := json.Unmarshal(m.Request, &req); err != nil {
		return fail(CodeRequest, "the request is not a JSON object: %v", err)
	}
	if !sameCanonical(req.Intent, mapped.Intent) || !sameCanonical(req.Plan, mapped.Plan) {
		return fail(CodeMap, "the request's intent or plan is not what the object maps to")
	}
	for _, e := range req.Observation {
		if id == objreqmap.MapID4 && strings.Contains(e.Path, "[") {
			continue // the elements of a list are held to the derived request below, byte for byte
		}
		got, _, _, serr := scalarSide(correspondence, e.Path, acc, refs, m.Scope.ScopeID)
		if serr != nil {
			return serr
		}
		if got != e.Coverage {
			return fail(CodeCoverage, "the request says %s is %s, the answer gives %q", e.Path, e.Coverage, got)
		}
	}
	observed, derived, derr := derivedRequest(mapped, correspondence, acc, refs, m.Scope.ScopeID)
	if derr != nil {
		return derr
	}
	if !sameBytes(req.Observed, observed) {
		return fail(CodeObservation, "the request's observed side is not the answer's values of the paths covered observed")
	}
	if !bytes.Equal(m.Request, derived) {
		return fail(CodeRequest, "the request is not, byte for byte, the one the object and the answer give")
	}
	return nil
}

// relayPath bridges the Engine's path ($.name) to the Relay's coverage path (/name) for a top-level scalar; anything else has no Relay path.
func relayPath(p string) (string, bool) {
	name, ok := strings.CutPrefix(p, "$.")
	if !ok || name == "" || strings.ContainsAny(name, ".[]{}") {
		return "", false
	}
	return "/" + name, true
}

// unquote reads a raw JSON string, or returns the text unchanged when it is not one.
func unquote(raw string) string {
	var s string
	if json.Unmarshal([]byte(raw), &s) != nil {
		return raw
	}
	return s
}

// causeOf finds the code of the lower layer in an error text, or "".
func causeOf(err error) string {
	msg := err.Error()
	for _, c := range []string{realization.CodeObservationIdentityMissing, realization.CodeObservationResourceMismatch, realization.CodeObservationScopeMismatch, observation.CodeKindUnknown, observation.CodeResultInvalid} {
		if strings.Contains(msg, c) {
			return c
		}
	}
	return ""
}

// sameBytes reports whether a raw JSON member has the given canonical bytes.
func sameBytes(raw json.RawMessage, want []byte) bool {
	var generic any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if dec.Decode(&generic) != nil {
		return false
	}
	return bytes.Equal(objreqmap.CanonicalJSON(generic), want)
}

// sameCanonical compares a raw JSON member to a decoded value in canonical bytes.
func sameCanonical(raw json.RawMessage, v any) bool {
	var generic any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if dec.Decode(&generic) != nil {
		return false
	}
	return string(objreqmap.CanonicalJSON(generic)) == string(objreqmap.CanonicalJSON(v))
}

// verdictFacts reads what the record repeats from the verdict.
func verdictFacts(verdict []byte) (object, plan, obs string, err error) {
	m, err := strictjson.Members(verdict, "object", "conformance_plan_digest", "observation_digest")
	if err != nil {
		return "", "", "", err
	}
	for name, into := range map[string]*string{"object": &object, "conformance_plan_digest": &plan, "observation_digest": &obs} {
		raw, ok := m[name]
		if !ok {
			continue // the record is then incomplete or disagrees; both are judged by the caller
		}
		if err := json.Unmarshal(raw, into); err != nil {
			return "", "", "", err
		}
	}
	return object, plan, obs, nil
}

// VerifyResult recomputes the result binding against the input binding it answers and the material.
func VerifyResult(r ResultBinding, in InputBinding, m ResultMaterial) error {
	for name, v := range map[string]string{"input binding digest": r.InputBindingDigest, "request digest": r.RequestDigest, "binary digest": r.BinaryDigest,
		"verdict digest": r.VerdictDigest, "verdict locator": r.VerdictLocator, "verdict object": r.Object,
		"conformance plan digest": r.ConformancePlanDigest, "observation digest": r.ObservationDigest} {
		if v == "" {
			return incomplete("result " + name)
		}
	}
	if r.InputBindingDigest != in.Digest() {
		return fail(CodeInputOfResult, "the result answers the input binding %s, this one is %s", r.InputBindingDigest, in.Digest())
	}
	if r.RequestDigest != in.Request.Digest {
		return fail(CodeRequestDigest, "the answer is bound to %s, the input binding's request is %s", r.RequestDigest, in.Request.Digest)
	}
	if m.PinnedBinaryDigest == "" || r.BinaryDigest != m.PinnedBinaryDigest {
		return fail(CodeEngine, "the binary %s is not the pinned %s", r.BinaryDigest, m.PinnedBinaryDigest)
	}
	if got := Digest(m.Verdict); got != r.VerdictDigest {
		return fail(CodeVerdict, "the verdict bytes digest to %s, the record names %s", got, r.VerdictDigest)
	}
	obj, plan, obs, err := verdictFacts(m.Verdict)
	if err != nil {
		return fail(CodeVerdict, "the verdict is not readable: %v", err)
	}
	if obj != r.Object || plan != r.ConformancePlanDigest || obs != r.ObservationDigest {
		return fail(CodeVerdict, "the verdict says %s/%s/%s, the record says %s/%s/%s", obj, plan, obs, r.Object, r.ConformancePlanDigest, r.ObservationDigest)
	}
	return nil
}

// Verify checks a whole record: the input binding, the result binding, then the binding digest that covers both.
func Verify(rec Record, in InputMaterial, res ResultMaterial) error {
	if rec.Version != Version {
		return fail(CodeIncomplete, "the record version is %q, this implementation is %q", rec.Version, Version)
	}
	if err := VerifyInput(rec.Input, in); err != nil {
		return err
	}
	if err := VerifyResult(rec.Result, rec.Input, res); err != nil {
		return err
	}
	if rec.BindingDigest == "" {
		return incomplete("binding digest")
	}
	if got := bindingDigest(rec.Input, rec.Result); got != rec.BindingDigest {
		return fail(CodeRecordDigest, "the two parts digest to %s, the record names %s", got, rec.BindingDigest)
	}
	return nil
}

// ResultFrom builds the result binding from an accepted Engine evaluation (package enginecli) and the input binding it answers.
func ResultFrom(in InputBinding, res *enginecli.Result, verdictLocator string) (ResultBinding, error) {
	obj, plan, obs, err := verdictFacts(res.Verdict)
	if err != nil {
		return ResultBinding{}, fail(CodeVerdict, "the verdict is not readable: %v", err)
	}
	return ResultBinding{
		InputBindingDigest: in.Digest(), RequestDigest: res.RequestDigest, BinaryDigest: res.BinaryDigest,
		EngineName: res.Engine.Name, EngineVersion: res.Engine.Version, EngineSource: res.Engine.Source,
		VerdictDigest: res.VerdictDigest, VerdictLocator: verdictLocator, Object: obj, ConformancePlanDigest: plan, ObservationDigest: obs,
	}, nil
}
