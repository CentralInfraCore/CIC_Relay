// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package cabinet

import (
	"context"

	"github.com/google/uuid"
)

// executionIDKey is the context key of the execution identity. It is private: only the cabinet sets it.
type executionIDKey struct{}

// newExecution gives the context of one recorded workflow execution a fresh host-generated identity (WP4-EXEC-1). Whatever the
// caller's context already carried is replaced: the identity is never taken from a request, a module or configuration.
// The identity separates executions; it is not part of any content digest (WP4-EXEC-4).
func newExecution(ctx context.Context) context.Context {
	return context.WithValue(ctx, executionIDKey{}, uuid.NewString())
}

// ExecutionIDFrom returns the identity of the execution the context belongs to; ok=false outside an execution.
func ExecutionIDFrom(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(executionIDKey{}).(string)
	return id, ok
}
