// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package cabinet

import (
	"context"

	"centralrelay/pkg/canonicaljson"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evidencestore"
)

// WP4-AUTH: the "evaluate" host boundary. An operation with it is dispatched only for a module release the operator's
// evaluator policy grants binding:evaluate to, and only inside a recorded execution; the evaluation scope of the dispatch
// context then carries the policy. The grant opens this one boundary and adds no other capability.

// HostBoundaryEvaluate is the ABI-profile host boundary of an evaluation operation.
const HostBoundaryEvaluate = "evaluate"

// CodeBindingModuleUnauthorized: the module is not granted binding:evaluate, or is not authenticated, or the run cannot
// carry the evidence an evaluation needs.
const CodeBindingModuleUnauthorized = "BINDING_MODULE_UNAUTHORIZED"

// The reasons of an evaluate authorization decision.
const (
	// reasonEvaluateGranted: every condition holds.
	reasonEvaluateGranted = "binding_evaluate_granted"
	// reasonNoEvaluatorPolicy: the operator admitted no evaluator policy.
	reasonNoEvaluatorPolicy = "binding_evaluate_no_policy"
	// reasonNotRecorded: the run records no evidence, so an evaluation could not be bound to it.
	reasonNotRecorded = "binding_evaluate_not_recorded"
	// reasonNoPrincipal: the call has no authenticated principal.
	reasonNoPrincipal = "binding_evaluate_no_principal"
	// reasonNotAuthenticated: the module's executed identity is not authenticated under the bound envelope.
	reasonNotAuthenticated = "binding_evaluate_not_authenticated"
	// reasonNotGranted: the policy does not list this envelope and profile.
	reasonNotGranted = "binding_evaluate_not_granted"
)

// WithEvaluatorPolicy configures the operator's admitted evaluator policy. Without one every evaluate operation is refused.
func WithEvaluatorPolicy(p *evalpolicy.Policy) CabinetOption {
	return func(s *cabinetService) { s.evaluatorPolicy = p }
}

// evaluationScopeKey is the context key of the scope. It is private: only the cabinet puts a scope into a context.
type evaluationScopeKey struct{}

// EvaluationScopeFrom returns the evaluation scope of the running step; ok=false outside a recorded step.
func EvaluationScopeFrom(ctx context.Context) (*evalhost.Scope, bool) {
	s, ok := ctx.Value(evaluationScopeKey{}).(*evalhost.Scope)
	return s, ok
}

// evaluationScope builds the scope of one recorded step: what an evaluation record of this step must say, and the policy if
// the step was granted an evaluation. A step of an unrecorded run has none.
func evaluationScope(ctx context.Context, operation string, gate *profileGate, ex gateEnvelope) *evalhost.Scope {
	executionID, recorded := ExecutionIDFrom(ctx)
	if !recorded {
		return nil
	}
	s := &evalhost.Scope{ExecutionID: executionID, WorkflowID: ex.workflowID, StepIndex: ex.stepIndex, InputDigest: ex.inputDigest, Operation: operation}
	if gate != nil {
		s.Operation, s.EnvelopeDigest, s.ProfileDigest = gate.op.Name, gate.module.EnvelopeDigest, gate.module.ProfileDigest
		s.Policy = gate.grant
	}
	return s
}

// withEvaluationScope returns ctx carrying s; a nil scope leaves ctx as it is.
func withEvaluationScope(ctx context.Context, s *evalhost.Scope) context.Context {
	if s == nil {
		return ctx
	}
	return context.WithValue(ctx, evaluationScopeKey{}, s)
}

// evaluationFailure is the error of a step whose evaluation did not succeed: a refused or failed call, or a granted step that
// asked for none. The guest can not turn it into a success (WP4-FAIL-1).
func evaluationFailure(s *evalhost.Scope) error {
	if s == nil {
		return nil
	}
	code := s.Failure()
	if code == "" {
		return nil
	}
	return &ProfileGateError{Phase: RejectionPhaseDispatch, Code: code, base: ErrInvalid, Detail: "the step's evaluation did not succeed"}
}

// moduleOf is the module release a binding stands for, as a policy names it.
func moduleOf(b *ModuleProfileBinding) evalpolicy.Module {
	return evalpolicy.Module{EnvelopeDigest: b.EnvelopeDigest, ProfileID: b.ProfileID, ProfileDigest: b.ProfileDigest}
}

// SetEvaluatorPolicy installs the admitted evaluator policy on a built service: the relay admits it after the trust bundle,
// before any module is loaded or any call is served.
func (c *cabinetService) SetEvaluatorPolicy(p *evalpolicy.Policy) { c.evaluatorPolicy = p }

// grantEvaluation decides whether the step may ask for an evaluation (WP4-AUTH-2): a policy, a recorded execution, an
// authenticated principal, a module whose executed identity is authenticated under the bound envelope, and a policy entry
// for exactly that envelope and profile. It returns the policy the grant is taken from, or the reason of the refusal.
func (c *cabinetService) grantEvaluation(ctx context.Context, m *ModuleDescriptor, b *ModuleProfileBinding, op AbiOperation) (*evalpolicy.Policy, string) {
	if c.evaluatorPolicy == nil {
		return nil, reasonNoEvaluatorPolicy
	}
	if _, recorded := ExecutionIDFrom(ctx); !recorded || c.traceV2 == nil {
		return nil, reasonNotRecorded
	}
	if _, ok := PrincipalFrom(ctx); !ok {
		return nil, reasonNoPrincipal
	}
	id, ok := c.traceV2.source.ExecutedIdentity(m, op.Name)
	if !ok || id.TrustState != TrustStateAuthenticated || id.EnvelopeDigest == nil || *id.EnvelopeDigest != b.EnvelopeDigest {
		return nil, reasonNotAuthenticated
	}
	if !c.evaluatorPolicy.MayEvaluate(moduleOf(b)) {
		return nil, reasonNotGranted
	}
	return c.evaluatorPolicy, reasonEvaluateGranted
}

// ProofErrEvidenceNotStored is the evidence error of an evaluated run whose V2 artifact or evidence objects were not stored.
const ProofErrEvidenceNotStored = "EVIDENCE_NOT_STORED"

// keepOutput adds the output of a completed evaluate step, in the bytes its output digest is over, to the step's evidence.
func keepOutput(ctx context.Context, rec *traceV2Recorder, gate *profileGate, result any) error {
	if rec == nil || gate == nil || gate.grant == nil {
		return nil
	}
	rec.evaluated = true
	bag, ok := evidencestore.BagFrom(ctx)
	if !ok {
		return nil
	}
	b, err := canonicaljson.ToJSON(result)
	if err != nil {
		return err
	}
	_, err = bag.Add(b)
	return err
}
