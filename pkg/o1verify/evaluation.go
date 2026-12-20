// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"centralrelay/pkg/bindmodule"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/materialization"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"
)

// WP4-VER: what a step's evaluation record and bound output claim is checked against the evidence, from the bytes alone.
// Missing evidence is a failure, never a skip.

// EvaluationContract is the evaluation contract of an input that closes no reference resolution, and ReferencesContract the one of an
// input that closes the resolution the host made from its ledger; these are the two this verifier can read a response of. An earlier run's
// evidence under the first stays verifiable as it was.
const (
	// EvaluationContract is the contract of an input with no reference resolution.
	EvaluationContract = "cic-eval/engine-process@2"
	// ReferencesContract is bindmodule's contract of an input with a reference resolution.
	ReferencesContract = bindmodule.ReferencesContractID
)

// The codes of WP4-VER-8.2 this file decides; missing and altered evidence carry package evidencestore's codes, a bound
// record that does not verify package boundrecord's.
const (
	// codeKindUnknown: an evidence object is not of a known kind.
	codeKindUnknown = "EVIDENCE_KIND_UNKNOWN"
	// codeModule: the module is not granted, not authenticated or has no envelope.
	codeModule = "BINDING_MODULE_UNAUTHORIZED"
	// codePolicy: the policy is not on the pinned bundle's list.
	codePolicy = "EVALUATOR_POLICY_UNACCEPTED"
	// codeEvaluator: the binary is not allowed for the contract.
	codeEvaluator = "EVALUATOR_UNAUTHORIZED"
	// codeContext: the record belongs to another execution, workflow, step or input.
	codeContext = "EVALUATION_CONTEXT_MISMATCH"
	// codeUnbound: an evaluated step without an execution identity.
	codeUnbound = "EVALUATION_CONTEXT_UNBOUND"
	// codeBinding: any other row of WP4-VER-8.1 does not hold.
	codeBinding = "EVALUATION_BINDING_MISMATCH"
	// codeMissingEvaluation: no matching allowed record supports the step.
	codeMissingEvaluation = "EVALUATION_MISSING"
	// codeAmbiguous: a successful step with more than one record.
	codeAmbiguous = "EVALUATION_AMBIGUOUS"
	// codeOutcome: a denied or failed evaluation beside success or output.
	codeOutcome = "EVALUATION_OUTCOME_MISMATCH"
)

// Evidence resolves an object by its digest; *evidencestore.Store is one. The verifier digests what it gets again.
type Evidence interface {
	Get(digest string) ([]byte, error)
}

// evalStep is one step under evaluation checks.
type evalStep struct {
	pos        int
	step       map[string]any
	workflowID string
	opt        Options
	fail       func(string, ...any)
	// steps are the steps of the artifact: the observation's read is one of the earlier ones.
	steps []any
	// relation is the judgement of the relation the step's observation shows, when one is pinned for its kind
	relation *relationResult
	// observed is the observation of the step's bound record once the record verified
	observed *observed
	// schema is the schema the bound record was recomputed from, once the record verified
	schema []byte
	// material is what the bound record was recomputed from, once it verified
	material materialization.Step
}

// refuse reports one problem of the step.
func (e *evalStep) refuse(code, format string, a ...any) {
	e.fail("%s: step %d: %s", code, e.pos, fmt.Sprintf(format, a...))
}

// get resolves an object and checks its digest; false: the problem is reported.
func (e *evalStep) get(what, digest string) ([]byte, bool) {
	if e.opt.Evidence == nil {
		e.refuse(evidencestore.CodeMissing, "%s %s: no evidence store was supplied", what, digest)
		return nil, false
	}
	b, err := e.opt.Evidence.Get(digest)
	if err != nil {
		code := evidencestore.CodeMissing
		var ee *evidencestore.Error
		if errors.As(err, &ee) {
			code = ee.Code
		}
		e.refuse(code, "%s: %v", what, err)
		return nil, false
	}
	if got := sha(b); got != digest {
		e.refuse(evidencestore.CodeMismatch, "%s: asked for %s, got bytes of %s", what, digest, got)
		return nil, false
	}
	return b, true
}

// records reads the evaluation records of the step's interaction list; the list itself is checked elsewhere.
func (e *evalStep) records() []evalrecord.Record {
	var out []evalrecord.Record
	for i, r := range e.opt.HostInteractions[str(e.step, "references.host_interactions.digest")] {
		raw, sealed := r[evalrecord.Header]
		if !sealed {
			continue
		}
		text, _ := raw.(string)
		rec, err := evalrecord.Parse([]byte(text))
		if err != nil {
			e.refuse(codeKindUnknown, "interaction %d: %v", i, err)
			continue
		}
		if rec.Seq != i {
			e.refuse(codeBinding, "interaction %d: the record says it is at %d", i, rec.Seq)
		}
		out = append(out, rec)
	}
	return out
}

// checkEvaluations applies WP4-VER to every step that was evaluated or declares the evaluate boundary.
func checkEvaluations(art map[string]any, steps []any, opt Options, res *Result, fail func(string, ...any)) {
	var observations []observed
	var schemas []evaluatedSchema
	var materials []materialStep
	wf, _ := walk(art, "workflow.id")
	workflowID, _ := wf.(string)
	for pos, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		e := &evalStep{steps: steps, pos: pos, step: st, workflowID: workflowID, opt: opt, fail: fail}
		records := e.records()
		decision := opt.AuthorizationDecisions[str(st, "references.authorization_decision.digest")]
		boundary, _ := decision["host_boundary"].(string)
		execution := str(st, "outcome.execution")
		if len(records) == 0 {
			if boundary == "evaluate" && execution == "SUCCEEDED" {
				e.refuse(codeMissingEvaluation, "a successful evaluate step without an evaluation record")
			}
			continue
		}
		e.check(records, boundary, execution)
		if execution == "SUCCEEDED" {
			// listed whether or not it passed: a refusal makes the verdict NOT_VERIFIED, and then no claim reads this list
			res.evaluated = append(res.evaluated, pos)
			schemas = append(schemas, evaluatedSchema{pos: pos, bytes: e.schema})
			materials = append(materials, materialStep{pos: pos, step: e.material})
			if e.observed != nil {
				observations = append(observations, *e.observed)
			}
			if e.relation != nil {
				res.relations = append(res.relations, *e.relation)
			}
		}
	}
	res.origin = bindObservations(steps, opt, res.evaluated, observations)
	res.admission = admitSchemas(opt.ReleasePolicy, opt.Now, schemas)
	res.material = judgeMaterialization(opt, materials)
}

// check applies the rules to a step with records.
func (e *evalStep) check(records []evalrecord.Record, boundary, execution string) {
	if boundary != "evaluate" || str(e.step, "outcome.authorization") != "ALLOWED" {
		e.refuse(codeBinding, "evaluation records in a step without an allowed evaluate decision")
	}
	for _, ref := range []string{"references.execution_context.digest", "references.authorization_decision.digest"} {
		e.get(ref, str(e.step, ref))
	}
	ctxRef := str(e.step, "references.execution_context.digest")
	_, ctx, v3, ok := contextDigest(e.opt.ExecutionContexts[ctxRef])
	if !v3 || !ok {
		e.refuse(codeUnbound, "the step's context carries no execution identity")
		return
	}
	for _, r := range records {
		e.belongs(r, ctx)
		for what, d := range map[string]*string{"the input binding": r.BindingDigest, "the request": r.RequestSHA256, "the response": r.ResponseSHA256,
			"the verdict": r.VerdictDigest, "the evaluator policy": r.EvaluatorPolicyDigest} {
			if d != nil {
				e.get(what, *d)
			}
		}
	}
	output, hasOutput := walk(e.step, "output_digest")
	outputDigest, _ := output.(string)
	if execution != "SUCCEEDED" {
		if hasOutput && outputDigest != "" {
			e.refuse(codeOutcome, "an output beside a step that did not succeed")
		}
		return
	}
	if len(records) != 1 {
		e.refuse(codeAmbiguous, "%d evaluation records in a successful step", len(records))
		return
	}
	if records[0].Decision != evalrecord.Allowed || records[0].Code != nil {
		e.refuse(codeOutcome, "a successful step whose evaluation is %s", records[0].Decision)
		return
	}
	e.supports(records[0], outputDigest)
}

// belongs checks the rows of WP4-VER-8.1 that tie a record, of any decision, to its step.
func (e *evalStep) belongs(r evalrecord.Record, ctx map[string]string) {
	index := ""
	if v, ok := walk(e.step, "index"); ok {
		if n, isNum := v.(json.Number); isNum {
			index = n.String()
		}
	}
	for what, pair := range map[string][2]string{
		"execution_id": {r.ExecutionID, ctx[executionIDField]}, "workflow_id": {r.WorkflowID, e.workflowID},
		"the context's workflow_id": {r.WorkflowID, ctx["workflow_id"]}, "step_index": {strconv.Itoa(r.StepIndex), index},
		"input_digest": {r.InputDigest, str(e.step, "input_digest")},
	} {
		if pair[0] != pair[1] {
			e.refuse(codeContext, "the record's %s is %q, the step's %q", what, pair[0], pair[1])
		}
	}
	for what, pair := range map[string][2]string{
		"interaction_id": {r.InteractionID, fmt.Sprintf("%s/%d/%d", r.ExecutionID, r.StepIndex, r.Seq)},
		"operation":      {r.Operation, str(e.step, "requested.operation")},
		"envelope":       {deref(r.ModuleEnvelopeDigest), str(e.step, "executed.envelope_digest")},
		"profile":        {deref(r.ProfileDigest), str(e.step, "executed.profile.digest")},
	} {
		if pair[0] != pair[1] {
			e.refuse(codeBinding, "the record's %s is %q, the step's %q", what, pair[0], pair[1])
		}
	}
}

// deref is the value of an optional record member, "" for none.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// supports checks that the allowed record supports the step's bound output: policy, module, evaluator, record, request,
// response and verdict.
func (e *evalStep) supports(r evalrecord.Record, outputDigest string) {
	policy := e.policy(r)
	if policy == nil {
		return
	}
	module := evalpolicy.Module{EnvelopeDigest: str(e.step, "executed.envelope_digest"), ProfileID: str(e.step, "executed.profile.id"),
		ProfileDigest: str(e.step, "executed.profile.digest")}
	if str(e.step, "executed.trust_state") != "authenticated" || module.EnvelopeDigest == "" || !policy.MayEvaluate(module) {
		e.refuse(codeModule, "the module release is not authenticated and granted by the policy")
	}
	if r.ContractID != EvaluationContract && r.ContractID != ReferencesContract {
		e.refuse(codeBinding, "the contract %q is not one this verifier reads", r.ContractID)
		return
	}
	if !policy.MayAnswer(r.ContractID, deref(r.EvaluatorBinarySHA256)) {
		e.refuse(codeEvaluator, "the policy does not allow the binary %q for the contract", deref(r.EvaluatorBinarySHA256))
	}
	rec, material, verdict, ok := e.bound(outputDigest)
	if !ok {
		return
	}
	if err := boundrecord.Verify(rec, material, boundrecord.ResultMaterial{Verdict: verdict, PinnedBinaryDigest: deref(r.EvaluatorBinarySHA256)}); err != nil {
		var be *boundrecord.Error
		if errors.As(err, &be) {
			e.refuse(be.Code, "%v", err)
		} else {
			e.refuse(codeBinding, "%v", err)
		}
		return
	}
	// the data path of a reference resolution is the contract's: one that has a resolution is of the contract that closes it, one that has
	// none is not, so a resolution cannot ride under the contract the policy admitted for no resolution
	if !contractFitsInput(r.ContractID, rec.Input.References != nil) {
		e.refuse(codeBinding, "the contract %q and the input binding's reference resolution (present: %v) do not belong together", r.ContractID, rec.Input.References != nil)
		return
	}
	if rec.Input.References != nil && !e.resolutionHolds(material, rec.Input.Observation.RequestedScope, rec.Input.Observation.RequestedResourceID) {
		return
	}
	e.relation = e.relationOf(rec.Input.Observation.ObservedKind, rec.Input.Observation.RequestedResourceID, material.OracleResponse)
	e.schema = material.SchemaYAML
	e.material = materialization.Step{Schema: material.SchemaYAML, Projection: material.ObjectProjection, Receipt: material.Receipt, Evidence: material.Evidence,
		Correspondence: material.Correspondence}
	e.observed = &observed{pos: e.pos, result: material.OracleResponse, resourceID: rec.Input.Observation.RequestedResourceID,
		scope: rec.Input.Observation.RequestedScope}
	if deref(r.BindingDigest) != rec.Input.Digest() {
		e.refuse(codeBinding, "the record's input binding is not the bound record's")
	}
	if deref(r.RequestSHA256) != rec.Input.Request.Digest {
		e.refuse(codeBinding, "the record's request is not the bound record's")
	}
	if deref(r.VerdictDigest) != rec.Result.VerdictDigest {
		e.refuse(codeBinding, "the record's verdict is not the bound record's")
	}
	response, ok := e.get("the response", deref(r.ResponseSHA256))
	if !ok {
		return
	}
	answer, err := enginecli.AcceptResponse(material.Request, response)
	if err != nil {
		e.refuse(codeBinding, "the response does not answer the request: %v", err)
		return
	}
	if !bytes.Equal(answer.Verdict, verdict) {
		e.refuse(codeBinding, "the verdict is not the one in the response")
	}
}

// policy resolves the policy the record names and admits it against the pinned bundle's list; nil: reported.
func (e *evalStep) policy(r evalrecord.Record) *evalpolicy.Policy {
	raw, ok := e.get("the evaluator policy", deref(r.EvaluatorPolicyDigest))
	if !ok {
		return nil
	}
	p, err := evalpolicy.Admit(raw, e.opt.AcceptedEvaluatorPolicies)
	if err != nil {
		code := codeKindUnknown
		if !slices.Contains(e.opt.AcceptedEvaluatorPolicies, deref(r.EvaluatorPolicyDigest)) {
			code = codePolicy
		}
		e.refuse(code, "%v", err)
		return nil
	}
	return p
}

// bound resolves the step's output, the bound record it names and every byte the record is recomputed from.
func (e *evalStep) bound(outputDigest string) (rec boundrecord.Record, m boundrecord.InputMaterial, verdict []byte, ok bool) {
	raw, got := e.get("the step output", outputDigest)
	if !got {
		return rec, m, nil, false
	}
	var out bindmodule.Output
	if err := strictOutput(raw, &out); err != nil {
		e.refuse(codeKindUnknown, "the output is not a bound output: %v", err)
		return rec, m, nil, false
	}
	recordBytes, got := e.get("the bound record", out.RecordDigest)
	if !got {
		return rec, m, nil, false
	}
	if err := json.Unmarshal(recordBytes, &rec); err != nil || !bytes.Equal(rec.Bytes(), recordBytes) {
		e.refuse(codeKindUnknown, "the bound record is not in its canonical form")
		return rec, m, nil, false
	}
	if out.BindingDigest != rec.BindingDigest || out.VerdictObject != rec.Result.Object {
		e.refuse(codeBinding, "the output's binding digest and verdict object are not the bound record's")
	}
	in := rec.Input
	ok = true
	link := func(what, locator string) []byte {
		d, cas := strings.CutPrefix(locator, "cas:")
		if !cas {
			e.refuse(evidencestore.CodeMissing, "%s: the locator %q is not content-derived", what, locator)
			ok = false
			return nil
		}
		b, got := e.get(what, d)
		ok = ok && got
		return b
	}
	m = boundrecord.InputMaterial{SchemaYAML: link("the schema", in.Schema.Locator), ObjectProjection: link("the object", in.Object.Locator),
		Receipt: link("the receipt", in.Receipt.Locator), Evidence: link("the element evidence", in.Evidence.Locator),
		OracleResponse: link("the observation", in.Observation.Locator), Request: link("the request", in.Request.Locator),
		Scope: realization.Context{ScopeID: in.Observation.RequestedScope}}
	// a mapped document that names a correspondence is read through it: its bytes are evidence of the step
	var mapped struct {
		Correspondence string `json:"correspondence_digest"`
	}
	if doc := link("the mapped object", in.Map.Locator); doc != nil {
		if err := json.Unmarshal(doc, &mapped); err != nil {
			e.refuse(codeKindUnknown, "the mapped object is not a JSON object: %v", err)
			ok = false
		}
	}
	if mapped.Correspondence != "" {
		m.Correspondence = link("the provider correspondence", "cas:"+mapped.Correspondence)
	}
	verdict = link("the verdict", rec.Result.VerdictLocator)
	rules, got := e.get("the coverage rules", in.Observation.RulesDigest)
	if !got {
		return rec, m, nil, false
	}
	parsed, err := observation.ParseRules(rules, in.Observation.RulesDigest)
	if err != nil {
		e.refuse(codeKindUnknown, "the coverage rules: %v", err)
		return rec, m, nil, false
	}
	m.Rules = parsed
	if in.References != nil {
		m.References = link("the reference resolution", in.References.Locator)
	}
	return rec, m, verdict, ok
}

// strictOutput reads a CICBoundOutput: exactly its members, of this kind and version.
func strictOutput(raw []byte, out *bindmodule.Output) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if out.Kind != bindmodule.OutputKind || out.Version != bindmodule.OutputVersion {
		return fmt.Errorf("kind %q version %d", out.Kind, out.Version)
	}
	return nil
}

// contractFitsInput says whether the evaluation contract is the one that belongs to an input binding with (or without) a reference
// resolution: the contract that closes a resolution closes one, and the other closes none.
func contractFitsInput(contract string, hasReferences bool) bool {
	return hasReferences == (contract == ReferencesContract)
}
