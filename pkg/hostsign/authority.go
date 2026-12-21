package hostsign

import (
	"context"
	"strings"
)

// This file binds an external effect to the step that causes it. The operator policy says what a module may ever send; the
// step authority says what THIS step was authorized to do. The relay puts it on the call context after its authorization
// gate; a guest has no way to set it. Without it nothing leaves.

// Effect classes of a step's authority. They are the operation effects of the ABI profile.
const (
	// EffectLocal changes nothing outside the module and reads nothing outside it.
	EffectLocal = "local"
	// EffectExternalRead reads an external system.
	EffectExternalRead = "external-read"
	// EffectExternalWrite changes an external system.
	EffectExternalWrite = "external-write"
)

// BoundarySignSend is the host boundary of an operation that may use cic-flow.send.
const BoundarySignSend = "sign+send"

// Denial codes of the step authority.
const (
	// CodeStepNotAuthorized: the call has no authority of an authorized step, or the step's boundary does not send.
	CodeStepNotAuthorized = "STEP_NOT_AUTHORIZED"
	// CodeStepOperation: the request names another operation than the authorized step.
	CodeStepOperation = "STEP_OPERATION_MISMATCH"
	// CodeStepEffect: the request is not within the effect of the authorized step.
	CodeStepEffect = "STEP_EFFECT_MISMATCH"
)

// StepAuthority is what the relay authorized for one step: the operation, its resolved effect and its host boundary. The zero
// value authorizes nothing.
type StepAuthority struct {
	// Operation is the authorized operation of the step.
	Operation string
	// Effect is the resolved effect class of the operation.
	Effect string
	// HostBoundary is the host boundary the profile declares for the operation.
	HostBoundary string
}

// stepAuthorityKey is the context key of the step's authority.
type stepAuthorityKey struct{}

// WithStepAuthority returns a context carrying the step's authority, replacing any it already carried.
func WithStepAuthority(ctx context.Context, a StepAuthority) context.Context {
	return context.WithValue(ctx, stepAuthorityKey{}, a)
}

// StepAuthorityFrom returns the step's authority; the zero value when there is none.
func StepAuthorityFrom(ctx context.Context) StepAuthority {
	a, _ := ctx.Value(stepAuthorityKey{}).(StepAuthority)
	return a
}

// companionDenial returns the denial of a send made under a companion read of the policy (an operation with reads_for) inside the authorized
// step, or "". A companion belongs to one operation: the step must be that operation, and its effect an external read, so a companion is never
// a way for a step that writes to read more, nor for a read to reach a path the step's own operation does not name. The request is a GET or
// HEAD without a body, and no header may change the meaning of its method.
func companionDenial(a StepAuthority, reads string, method string, hasBody bool, headers map[string]string) (code, detail string) {
	if a.HostBoundary != BoundarySignSend || a.Operation == "" || a.Operation != reads {
		return CodeStepOperation, "the intent names a companion read of another operation than the authorized step"
	}
	if a.Effect != EffectExternalRead {
		return CodeStepEffect, "a companion read belongs to an external-read step"
	}
	return stepDenial(a, a.Operation, method, hasBody, headers)
}

// methodOverrideHeaders let a request mean another method than the one it is sent with.
var methodOverrideHeaders = []string{"x-http-method", "x-http-method-override", "x-method-override"}

// stepDenial returns the denial of a send the step's authority does not cover, or "". A read is a GET or HEAD without a body;
// no request may carry a header that changes the meaning of its method.
func stepDenial(a StepAuthority, operation, method string, hasBody bool, headers map[string]string) (code, detail string) {
	if a.HostBoundary != BoundarySignSend || a.Operation == "" {
		return CodeStepNotAuthorized, "no authorized step of the sign+send boundary"
	}
	if operation != a.Operation {
		return CodeStepOperation, "the intent names another operation than the authorized step"
	}
	for k := range headers {
		if contains(methodOverrideHeaders, strings.ToLower(k)) {
			return CodeStepEffect, "header " + strings.ToLower(k) + " overrides the method"
		}
	}
	read := method == "GET" || method == "HEAD"
	switch a.Effect {
	case EffectExternalWrite:
		return "", ""
	case EffectExternalRead:
		if read && !hasBody {
			return "", ""
		}
		return CodeStepEffect, "an external-read step sends only GET or HEAD without a body"
	default:
		return CodeStepEffect, "the step's effect allows no external request"
	}
}
