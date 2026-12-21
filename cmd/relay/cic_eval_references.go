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
	"sync"
	"sync/atomic"

	"github.com/tetratelabs/wazero/api"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/ledgerpos"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/refresolve"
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

// whole is the ledger as far as its last whole line.
func (l ledgerReferences) whole() ([]byte, error) {
	raw, err := os.ReadFile(l.path) // #nosec G304 -- the operator's ledger
	if err != nil {
		return nil, err
	}
	end := bytes.LastIndexByte(raw, '\n')
	if end < 0 {
		return nil, errors.New("the ledger has no entry")
	}
	return raw[:end+1], nil
}

// position is the entry count of the ledger and the chain digest of its last entry; a ledger that is not intact has none.
func (l ledgerReferences) position() (uint64, string, error) {
	raw, err := l.whole()
	if err != nil {
		return 0, "", err
	}
	_, head, err := m5evidence.LedgerBindings(raw, 0)
	if err != nil {
		return 0, "", err
	}
	return uint64(bytes.Count(raw, []byte{'\n'})), head, nil
}

// observedAt is the position of the ledger recorded at the last read of each execution, by execution identity.
var observedAt sync.Map

// positionOf is the position the execution of ctx recorded at its read. A test of the document alone replaces it.
var positionOf = defaultPositionOf

// defaultPositionOf looks the position up by the execution identity.
func defaultPositionOf(ctx context.Context) (ledgerpos.Record, bool) {
	id, ok := cabinet.ExecutionIDFrom(ctx)
	if !ok {
		return ledgerpos.Record{}, false
	}
	at, ok := observedAt.Load(id)
	if !ok {
		return ledgerpos.Record{}, false
	}
	return at.(ledgerpos.Record), true
}

// Resolution makes the document of the ledger at the position recorded at the execution's own read: the binding state of the
// observation, not the state of the ledger now. An execution that recorded no position, or whose ledger no longer holds it, gets none.
func (l ledgerReferences) Resolution(ctx context.Context) ([]byte, error) {
	pos, ok := positionOf(ctx)
	if !ok {
		return nil, errors.New("the execution recorded no ledger position at a read")
	}
	raw, err := l.whole()
	if err != nil {
		return nil, err
	}
	doc, err := fromledger.Make(fromledger.Source{Ledger: raw, Through: pos.LedgerSeq, Realization: l.realization, ScopeID: l.cfg.ScopeID, ParentSchemas: l.cfg.ParentSchemas})
	if err != nil {
		return nil, err
	}
	d, err := refresolve.Parse(doc)
	if err != nil || d.LedgerHead != pos.LedgerHead {
		return nil, errors.New("the ledger no longer holds the position the read recorded")
	}
	return doc, nil
}

// referenceMarker is the record the host's reads leave of the ledger position, when the operator configured reference resolutions.
func referenceMarker() *hostsign.Marker {
	if strings.TrimSpace(os.Getenv(referenceResolutionEnv)) == "" {
		return nil
	}
	return &hostsign.Marker{Header: ledgerpos.Header,
		// the position is the ledger's state when the read began, read before the request leaves
		Take: func(context.Context) (any, error) {
			src := referenceSource.Load()
			if src == nil {
				return nil, errors.New("no reference source")
			}
			n, head, err := src.position()
			if err != nil {
				return nil, err
			}
			return takenPosition{seq: n, head: head}, nil
		},
		Seal: func(ctx context.Context, seq int, taken any) ([]byte, error) {
			id, recorded := cabinet.ExecutionIDFrom(ctx)
			at, ok := taken.(takenPosition)
			if !recorded || !ok {
				return nil, errors.New("no recorded execution or no position taken before the read")
			}
			rec := ledgerpos.Record{Seq: seq, LedgerSeq: at.seq, LedgerHead: at.head}
			b, err := ledgerpos.Bytes(rec)
			if err == nil {
				observedAt.Store(id, rec)
			}
			return b, err
		}}
}

// takenPosition is the ledger position read before a read was sent.
type takenPosition struct {
	seq  uint64
	head string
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

// heldLedger is the path of the controlled write's ledger, set once it is open.
var heldLedger atomic.Pointer[string]

// heldByLedger says whether the controlled write's ledger holds the identifier as a bound object (created and bound, or adopted) that was
// not ended. It reads the ledger itself, never a record a caller made.
func heldByLedger(id string) bool {
	path := heldLedger.Load()
	if path == nil {
		return false
	}
	raw, err := ledgerReferences{path: *path}.whole()
	if err != nil {
		return false
	}
	bs, _, err := m5evidence.LedgerBindings(raw, 0)
	if err != nil {
		return false
	}
	for _, b := range bs {
		if b.Object == "obj|"+id && b.State == m5evidence.BindingHeld {
			return true
		}
	}
	return false
}
