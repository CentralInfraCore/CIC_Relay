// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package cabinet

import (
	"context"
	"sync/atomic"

	"centralrelay/pkg/evalpolicy"
)

// WP4-AUTH: the "evaluate" host boundary. An operation with it is dispatched only for a module release the operator's
// evaluator policy grants binding:evaluate to, and only inside a recorded execution; the dispatch context then carries the
// grant a host function checks. The grant opens this one boundary and adds no other capability.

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

// EvaluationGrant is the permission of one step of one execution to ask for one evaluation. The cabinet creates it after the
// authorization decision; a host function reads it from the context of the call and from nowhere else.
type EvaluationGrant struct {
	// ExecutionID is the identity of the execution.
	ExecutionID string
	// WorkflowID is the workflow of the step.
	WorkflowID string
	// StepIndex is the position of the step.
	StepIndex int
	// InputDigest is the digest of the step's input.
	InputDigest string
	// Module is the module release the grant was given to.
	Module evalpolicy.Module
	// Policy is the admitted policy the grant was taken from.
	Policy *evalpolicy.Policy

	attempted atomic.Bool
}

// Claim takes the step's one evaluation attempt (WP4-FAIL-1a): true for the first caller only.
func (g *EvaluationGrant) Claim() bool { return g.attempted.CompareAndSwap(false, true) }

// evaluationGrantKey is the context key of the grant. It is private: only the cabinet puts a grant into a context.
type evaluationGrantKey struct{}

// EvaluationGrantFrom returns the grant of the running step; ok=false if the step holds none.
func EvaluationGrantFrom(ctx context.Context) (*EvaluationGrant, bool) {
	g, ok := ctx.Value(evaluationGrantKey{}).(*EvaluationGrant)
	return g, ok
}

// withEvaluationGrant returns ctx carrying g; a nil grant leaves ctx as it is.
func withEvaluationGrant(ctx context.Context, g *EvaluationGrant) context.Context {
	if g == nil {
		return ctx
	}
	return context.WithValue(ctx, evaluationGrantKey{}, g)
}

// grantEvaluation decides whether the step may ask for an evaluation (WP4-AUTH-2): a policy, a recorded execution, an
// authenticated principal, a module whose executed identity is authenticated under the bound envelope, and a policy entry
// for exactly that envelope and profile. It returns the grant, or the reason of the refusal.
func (c *cabinetService) grantEvaluation(ctx context.Context, m *ModuleDescriptor, b *ModuleProfileBinding, op AbiOperation, ex gateEnvelope) (*EvaluationGrant, string) {
	if c.evaluatorPolicy == nil {
		return nil, reasonNoEvaluatorPolicy
	}
	executionID, recorded := ExecutionIDFrom(ctx)
	if !recorded || c.traceV2 == nil {
		return nil, reasonNotRecorded
	}
	if _, ok := PrincipalFrom(ctx); !ok {
		return nil, reasonNoPrincipal
	}
	id, ok := c.traceV2.source.ExecutedIdentity(m, op.Name)
	if !ok || id.TrustState != TrustStateAuthenticated || id.EnvelopeDigest == nil || *id.EnvelopeDigest != b.EnvelopeDigest {
		return nil, reasonNotAuthenticated
	}
	module := evalpolicy.Module{EnvelopeDigest: b.EnvelopeDigest, ProfileID: b.ProfileID, ProfileDigest: b.ProfileDigest}
	if !c.evaluatorPolicy.MayEvaluate(module) {
		return nil, reasonNotGranted
	}
	return &EvaluationGrant{ExecutionID: executionID, WorkflowID: ex.workflowID, StepIndex: ex.stepIndex, InputDigest: ex.inputDigest,
		Module: module, Policy: c.evaluatorPolicy}, reasonEvaluateGranted
}
