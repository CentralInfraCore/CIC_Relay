// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package cabinet

import (
	"encoding/json"
	"fmt"

	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/stepinput"
)

// RunObjectKeeper is an optional extension of a TraceV2Source that a workflow with composed inputs needs: it is handed,
// before the sink is called, the objects the run must keep so that its compositions can be repeated (IC-7), under the
// chain hash of the artifact the sink receives next.
type RunObjectKeeper interface {
	KeepRunObjects(chainHash string, objects [][]byte)
}

// composedRun is the state of a run of a workflow that composes inputs: the exact bytes of every value on the data path,
// from which each reader gets its own copy, and the objects to keep.
type composedRun struct {
	path       *stepinput.Path
	referenced map[string]bool
	exact      map[string][]byte
	kept       *evidencestore.Bag
}

// composition prepares the run of the steps. It returns nil for a workflow that composes nothing, whose execution is
// unchanged. A composing workflow runs only where its evidence can be recorded and kept, and its input is fixed here:
// later readers see these bytes whatever a step does to the value it was given.
func (c *cabinetService) composition(steps []ExecutionGraphStep, input any, rec *traceV2Recorder) (*composedRun, error) {
	read := make([]stepinput.Step, len(steps))
	for i, s := range steps {
		read[i] = stepinput.Step{Input: s.InputKey, Output: s.OutputKey}
	}
	path, err := stepinput.Read(read)
	if err != nil || path == nil {
		return nil, wrapComposition(err)
	}
	if rec == nil || c.traceV2 == nil {
		return nil, fmt.Errorf("%w: a workflow that composes inputs runs only with ProofTrace V2 recording", ErrInvalid)
	}
	if _, ok := c.traceV2.source.(RunObjectKeeper); !ok {
		return nil, fmt.Errorf("%w: a workflow that composes inputs needs a trace source that keeps run objects", ErrInvalid)
	}
	run := &composedRun{path: path, referenced: path.Referenced(), exact: map[string][]byte{}, kept: evidencestore.NewBag()}
	admit := stepinput.Canonical
	if path.CallerInput {
		admit = func(v any) ([]byte, error) { return stepinput.AdmitDecoded(v) }
	}
	b, err := admit(input)
	if err != nil {
		return nil, wrapComposition(fmt.Errorf("the workflow input: %w", err))
	}
	run.exact[stepinput.InputKey] = b
	if run.referenced[stepinput.InputKey] {
		if _, err := run.kept.Add(b); err != nil {
			return nil, err
		}
	}
	rec.run = run
	return run, nil
}

// wrapComposition marks a refusal of the composition as an invalid execution; nil stays nil.
func wrapComposition(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrInvalid, err)
}

// input returns the input of a step: composed from the exact sources, or a fresh copy of the exact bytes of the variable
// it names. ok=false leaves the variable to the execution context (it is not on the data path).
func (r *composedRun) input(index int, key string) (any, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	b, ok := r.exact[key]
	if d, composing := r.path.Declarations[index]; composing {
		var err error
		if b, err = stepinput.Compose(d, r.exact); err != nil {
			return nil, false, wrapComposition(err)
		}
		if _, err := r.kept.Add(b); err != nil {
			return nil, false, err
		}
		ok = true
	}
	if !ok {
		return nil, false, nil
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, false, err
	}
	return v, true, nil
}

// output fixes the output of a completed step. On the data path the raw bytes of the module answer must be admitted
// before anything the host decoded from them is trusted (N-1); a value without raw bytes may hold no number. raw is nil
// for a step that has none.
func (r *composedRun) output(index int, key string, raw []byte, result any) error {
	if r == nil {
		return nil
	}
	if !r.path.Lineage[index] {
		delete(r.exact, key)
		return nil
	}
	var b []byte
	var err error
	if raw == nil {
		b, err = stepinput.AdmitDecoded(result)
	} else if _, err = stepinput.Admit(raw); err == nil {
		b, err = stepinput.Canonical(result)
	}
	if err != nil {
		return wrapComposition(fmt.Errorf("the output of step %d: %w", index, err))
	}
	r.exact[key] = b
	if r.referenced[key] {
		_, err = r.kept.Add(b)
	}
	return err
}

// handOver gives the kept objects of the run to the source, for the sink that follows.
func (r *composedRun) handOver(source TraceV2Source, chainHash string) {
	if r == nil {
		return
	}
	if k, ok := source.(RunObjectKeeper); ok {
		k.KeepRunObjects(chainHash, r.kept.Objects())
	}
}
