// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/bindmodule"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
)

// evidenceObjectsDir is the content-addressed store under the trace directory (WP4-STORE).
const evidenceObjectsDir = "objects"

// casPrefix starts a content-derived locator of a bound record.
const casPrefix = "cas:"

// evaluationRecords are the evaluation records of a step's interaction list.
func evaluationRecords(items []hostsign.Item) ([]evalrecord.Record, [][]byte, error) {
	var records []evalrecord.Record
	var raw [][]byte
	for _, it := range items {
		if it.Sealed == nil || it.Header != evalrecord.Header {
			continue
		}
		r, err := evalrecord.Parse(it.Sealed)
		if err != nil {
			return nil, nil, err
		}
		records, raw = append(records, r), append(raw, it.Sealed)
	}
	return records, raw, nil
}

// storeEvidence puts the objects of every step that was evaluated or collected evidence (a retained response, ORIGIN-1) into
// the store under dir, and then requires that every object an evaluated step references can be read back (WP4-STORE-2). A
// run without either stores nothing. A step whose evidence cannot be written makes the whole persistence fail.
func (s *traceSource) storeEvidence(dir string, a *cabinet.ProofArtifactV2) error {
	var store *evidencestore.Store
	if run := s.takeRunObjects(a.ChainHash); len(run) > 0 {
		var err error
		if store, err = evidencestore.Open(filepath.Join(dir, evidenceObjectsDir)); err != nil {
			return err
		}
		for _, o := range run {
			if _, err := store.Put(o); err != nil {
				return fmt.Errorf("composed run: %w", err)
			}
		}
	}
	for i, st := range a.Steps {
		digest := st.References.HostInteractions.Digest
		items, _ := s.Interactions(digest)
		records, sealed, err := evaluationRecords(items)
		if err != nil {
			return fmt.Errorf("step %d: %w", i, err)
		}
		collected := s.collected(digest)
		if len(records) == 0 && len(collected) == 0 {
			continue
		}
		if store == nil {
			if store, err = evidencestore.Open(filepath.Join(dir, evidenceObjectsDir)); err != nil {
				return err
			}
		}
		objects := append(collected, sealed...)
		s.mu.Lock()
		if c, ok := s.contexts[st.References.ExecutionContext.Digest]; ok {
			objects = append(objects, []byte(executionContextText(c)))
		}
		if ref := st.References.AuthorizationDecision; ref != nil {
			if r, ok := s.decisions[ref.Digest]; ok {
				objects = append(objects, []byte(r.Canonical()))
			}
		}
		s.mu.Unlock()
		if len(admittedTrustBundle) > 0 {
			objects = append(objects, admittedTrustBundle)
		}
		for _, o := range objects {
			if _, err := store.Put(o); err != nil {
				return fmt.Errorf("step %d: %w", i, err)
			}
		}
		if len(records) == 0 {
			continue
		}
		if err := requireEvidence(store, st, records); err != nil {
			return fmt.Errorf("step %d: %w", i, err)
		}
	}
	return nil
}

// requireEvidence reads back everything an evaluated step references.
func requireEvidence(store *evidencestore.Store, st cabinet.ProofStepV2, records []evalrecord.Record) error {
	refs := []string{st.References.ExecutionContext.Digest}
	if ref := st.References.AuthorizationDecision; ref != nil {
		refs = append(refs, ref.Digest)
	}
	for _, r := range records {
		for _, d := range []*string{r.BindingDigest, r.RequestSHA256, r.ResponseSHA256, r.VerdictDigest, r.EvaluatorPolicyDigest} {
			if d != nil {
				refs = append(refs, *d)
			}
		}
	}
	for _, d := range refs {
		if _, err := store.Get(d); err != nil {
			return err
		}
	}
	if st.Outcome.Execution != cabinet.ExecutionSucceeded {
		return nil
	}
	return requireBoundOutput(store, st.OutputDigest)
}

// requireBoundOutput reads back the output of a successful evaluated step and, if it is a bound output, its bound record and
// the bytes of every link.
func requireBoundOutput(store *evidencestore.Store, outputDigest *string) error {
	if outputDigest == nil {
		return fmt.Errorf("a successful evaluated step without an output digest")
	}
	raw, err := store.Get(*outputDigest)
	if err != nil {
		return err
	}
	var out bindmodule.Output
	if err := json.Unmarshal(raw, &out); err != nil || out.Kind != bindmodule.OutputKind {
		return nil // not a bound output: it names no further object; whether the step proves anything is the verifier's question
	}
	raw, err = store.Get(out.RecordDigest)
	if err != nil {
		return err
	}
	var rec boundrecord.Record
	if err := json.Unmarshal(raw, &rec); err != nil || !bytes.Equal(rec.Bytes(), raw) {
		return fmt.Errorf("the bound record is not in its canonical form")
	}
	in := rec.Input
	if _, err := store.Get(in.Observation.RulesDigest); err != nil {
		return err
	}
	for _, l := range []string{in.Schema.Locator, in.Object.Locator, in.Receipt.Locator, in.Evidence.Locator, in.Map.Locator,
		in.Observation.Locator, in.Request.Locator, rec.Result.VerdictLocator} {
		d, ok := strings.CutPrefix(l, casPrefix)
		if !ok {
			return fmt.Errorf("the locator %q is not content-derived", l)
		}
		if _, err := store.Get(d); err != nil {
			return err
		}
	}
	return nil
}
