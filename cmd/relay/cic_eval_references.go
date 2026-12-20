// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/tetratelabs/wazero/api"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/refresolve/fromledger"
	"centralrelay/pkg/strictjson"
)

// The host side of a reference resolution. The bind module is given a document made from the host's own consumption ledger and nothing
// else: it has no ledger, no path to one and no say in what is read. The document is made at the moment the module asks, so it states
// the bindings as the ledger held them then, with the position it was read at.

const (
	// referenceResolutionEnv is the path of the operator's resolution configuration.
	referenceResolutionEnv = "CIC_REFERENCE_RESOLUTION"
	// ledgerFileName is the consumption ledger inside the controlled-write directory.
	ledgerFileName = "approvals.ledger"
)

// referenceResolutionConfig is the operator's configuration: the scope the resolutions are of and which create operation makes an object of
// which schema (the schema a reference points at).
type referenceResolutionConfig struct {
	// ScopeID is the scope (compartment) of the realization.
	ScopeID string `json:"scope_id"`
	// ParentSchemas maps a create operation to the schema its objects are the parents of.
	ParentSchemas map[string]string `json:"parent_schemas"`
}

// ledgerReferences makes a resolution from the ledger file of the controlled write.
type ledgerReferences struct {
	path        string
	realization string
	cfg         referenceResolutionConfig
}

// Resolution reads the ledger as far as its last whole line and makes the document of it.
func (l ledgerReferences) Resolution(context.Context) ([]byte, error) {
	raw, err := os.ReadFile(l.path) // #nosec G304 -- the operator's ledger
	if err != nil {
		return nil, err
	}
	end := bytes.LastIndexByte(raw, '\n')
	if end < 0 {
		return nil, errors.New("the ledger has no entry")
	}
	return fromledger.Make(fromledger.Source{Ledger: raw[:end+1], Realization: l.realization, ScopeID: l.cfg.ScopeID, ParentSchemas: l.cfg.ParentSchemas})
}

// referenceSource is the source the host function reads; it is set once the controlled write is loaded.
var referenceSource atomic.Pointer[ledgerReferences]

// lateReferences is the host's source before and after the controlled write is loaded.
type lateReferences struct{}

// Resolution is the loaded source's, or a refusal while there is none.
func (lateReferences) Resolution(ctx context.Context) ([]byte, error) {
	s := referenceSource.Load()
	if s == nil {
		return nil, errors.New("no reference resolution is configured")
	}
	return s.Resolution(ctx)
}

// installReferenceSource configures the resolutions of the ledger in dir under the realization, when the operator named a configuration.
func installReferenceSource(dir, realization string) error {
	p := strings.TrimSpace(os.Getenv(referenceResolutionEnv))
	if p == "" {
		return nil
	}
	if realization == "" {
		return fmt.Errorf("%s needs an admitted realization: a resolution is of one", referenceResolutionEnv)
	}
	raw, err := readStrictFile(p, &strictjson.Shape{Free: true})
	if err != nil {
		return fmt.Errorf("%s: %w", referenceResolutionEnv, err)
	}
	var cfg referenceResolutionConfig
	if err := decodeAllMembers(raw, &cfg); err != nil {
		return fmt.Errorf("%s: %w", referenceResolutionEnv, err)
	}
	if cfg.ScopeID == "" || len(cfg.ParentSchemas) == 0 {
		return fmt.Errorf("%s: a scope and at least one create operation with its schema", referenceResolutionEnv)
	}
	referenceSource.Store(&ledgerReferences{path: filepath.Join(dir, ledgerFileName), realization: realization, cfg: cfg})
	return nil
}

// makeReferencesFn serves one references call. The scope comes from the call context, and the call carries nothing the host reads: what is
// resolved is the host's ledger, as the operator configured it.
func makeReferencesFn(host *evalhost.Host) func(context.Context, api.Module, uint32, uint32, uint32, uint32) int32 {
	return func(ctx context.Context, mod api.Module, _, _, outPtr, outLen uint32) int32 {
		if cabinet.RefusedDuringInitialize(ctx) {
			return gitWriteJSON(mod, outPtr, outLen, evalhost.ReferencesAnswer{Code: evalhost.CodeUnauthorized})
		}
		scope, ok := cabinet.EvaluationScopeFrom(ctx)
		if !ok {
			return gitWriteJSON(mod, outPtr, outLen, evalhost.ReferencesAnswer{Code: evalhost.CodeUnauthorized})
		}
		return gitWriteJSON(mod, outPtr, outLen, host.References(ctx, scope))
	}
}
