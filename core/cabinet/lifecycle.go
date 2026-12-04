// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package cabinet

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// WP4-LIFE: the initialization of a WASI reactor module, an explicit life cycle operation an admitted ABI profile asks for.
// A module under such a profile gets its exported "_initialize" called exactly once per instance, before its operation, with
// no authority: the call context carries no instance identity, evaluation scope, principal or interaction list, and every
// host function refuses it. "_start" stays uncalled, a module under any other profile is dispatched as before, and what a
// module's WASM start section may do at instantiation is not changed by this.

// LifecycleWASIReactor is the one accepted value of a profile's lifecycle.initialize.
const LifecycleWASIReactor = "wasi-reactor@1"

// initializeExport is the reactor initialization export.
const initializeExport = "_initialize"

// The refusal codes of the initialization.
const (
	// CodeInitializeExportMissing: the profile asks for the initialization and the module does not export it.
	CodeInitializeExportMissing = "INITIALIZE_EXPORT_MISSING"
	// CodeInitializeExportInvalid: the export takes arguments or returns results.
	CodeInitializeExportInvalid = "INITIALIZE_EXPORT_INVALID"
	// CodeInitializeFailed: the call trapped, exited or ran out of time.
	CodeInitializeFailed = "INITIALIZE_FAILED"
	// CodeInitializeHostCall: the module called a host function during its initialization.
	CodeInitializeHostCall = "INITIALIZE_HOST_CALL"
)

// initializeError is a refused or failed initialization with its code.
type initializeError struct{ code, detail string }

// Error renders the code first.
func (e *initializeError) Error() string { return e.code + ": " + e.detail }

// initGuard marks a call context as an initialization and notes an attempted host call.
type initGuard struct{ violated atomic.Bool }

// initGuardKey is the context key of the guard. It is private: only Initialize puts one into a context.
type initGuardKey struct{}

// RefusedDuringInitialize reports whether ctx belongs to a module's initialization. Every host function that does anything
// the relay owns MUST ask it first and refuse: the call also makes the initialization fail.
func RefusedDuringInitialize(ctx context.Context) bool {
	g, ok := ctx.Value(initGuardKey{}).(*initGuard)
	if ok {
		g.violated.Store(true)
	}
	return ok
}

// lifecycleHost is a WASM host instance that can run the initialization.
type lifecycleHost interface {
	Initialize(ctx context.Context, limit time.Duration) error
}

// Initialize calls the instance's "_initialize" once. It runs on a context of its own, which carries nothing of the caller's
// but its cancellation, under the instance timeout, further bounded by limit if that is positive. After any refusal or
// failure the instance is closed and can not be used.
func (h *CicWasmHost) Initialize(ctx context.Context, limit time.Duration) error {
	if h.initialized || h.unusable {
		return &initializeError{CodeInitializeFailed, "an instance is initialized at most once"}
	}
	if err := h.initialize(ctx, limit); err != nil {
		h.unusable = true
		_ = h.Close(context.Background())
		return err
	}
	h.initialized = true
	return nil
}

// initialize is the call itself.
func (h *CicWasmHost) initialize(ctx context.Context, limit time.Duration) error {
	fn := h.instance.ExportedFunction(initializeExport)
	if fn == nil {
		return &initializeError{CodeInitializeExportMissing, "the module does not export " + initializeExport}
	}
	if def := fn.Definition(); len(def.ParamTypes()) != 0 || len(def.ResultTypes()) != 0 {
		return &initializeError{CodeInitializeExportInvalid, initializeExport + " takes no arguments and returns nothing"}
	}
	timeout := h.timeout
	if limit > 0 && limit < timeout {
		timeout = limit
	}
	guard := &initGuard{}
	own, cancel := context.WithTimeout(context.WithValue(context.Background(), initGuardKey{}, guard), timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	_, err := fn.Call(own)
	if guard.violated.Load() {
		return &initializeError{CodeInitializeHostCall, "the module called a host function during " + initializeExport}
	}
	if err != nil {
		return &initializeError{CodeInitializeFailed, err.Error()}
	}
	return nil
}

// initializeInstance runs the initialization a gate asks for on a host; nil: nothing to do or done. The error is the
// step's refusal.
func initializeInstance(ctx context.Context, host any, gate *profileGate) error {
	if gate == nil || !gate.initialize {
		return nil
	}
	err := error(&initializeError{CodeInitializeFailed, "the host instance can not be initialized"})
	if lh, ok := host.(lifecycleHost); ok {
		err = lh.Initialize(ctx, gate.timeout)
	}
	if err == nil {
		return nil
	}
	code := CodeInitializeFailed
	var ie *initializeError
	if errors.As(err, &ie) {
		code = ie.code
	}
	return &ProfileGateError{Phase: RejectionPhaseDispatch, Code: code, base: ErrInvalid, Detail: fmt.Sprintf("module initialization: %v", err)}
}
