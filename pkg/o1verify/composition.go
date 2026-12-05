// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"slices"
	"strings"

	"centralrelay/pkg/stepinput"
)

// IC-8..IC-11: the input of a composing step is the one its step text declares over what earlier steps of the same
// artifact produced. The step text is under the chain hash; the sources are the retained bytes behind the producers'
// output digests and behind the input digest of the step that read the workflow input whole. The verifier composes the
// whole object again and compares its digest with the consuming step's input digest, so a member added, missing or
// different is equally refused. It speaks of the retained canonical bytes; the original number tokens of the sources are
// not retained and nothing is claimed about them.

// The reasons of a composition that is not established.
const (
	// ReasonNoComposition: no step of the artifact composes its input.
	ReasonNoComposition = "NO_COMPOSITION"
	// ReasonCompositionNotCompleted: a composing step did not succeed.
	ReasonCompositionNotCompleted = "COMPOSITION_NOT_COMPLETED"
	// ReasonStepTextNotPinned: a step on the data path has a text the operator did not pin.
	ReasonStepTextNotPinned = "STEP_TEXT_NOT_PINNED"
	// ReasonNoReferenceStep: a member comes from the workflow input and no earlier step read the input whole.
	ReasonNoReferenceStep = "NO_REFERENCE_STEP"
	// ReasonEvaluatedInputNotComposed: a successful evaluated step did not read an established composition, so the
	// established ones do not cover the input that was decided on.
	ReasonEvaluatedInputNotComposed = "EVALUATED_INPUT_NOT_COMPOSED"
	// ReasonNoRawEvidence: the raw bytes the numbers were first written in are not part of the evidence.
	ReasonNoRawEvidence = "NO_RAW_EVIDENCE"
)

// The origins of a composed member (IC-10).
const (
	// OriginStep: the member comes from the output of an earlier step.
	OriginStep = "step"
	// OriginCaller: the member comes from the workflow input: bound to this execution, of unproven external origin.
	OriginCaller = "caller"
)

// ComposedMember says where one member of a composed input comes from.
type ComposedMember struct {
	// Step is the position of the composing step.
	Step int `json:"step"`
	// Target is the member of the composed object.
	Target string `json:"target"`
	// Origin is OriginStep or OriginCaller.
	Origin string `json:"origin"`
	// SourceStep is the producing step, or for a caller member the step that read the workflow input whole.
	SourceStep int `json:"source_step"`
	// SourceDigest is the output digest of the producer, or the input digest of the reading step.
	SourceDigest string `json:"source_digest"`
}

// inputComposition is the outcome over all composing steps: the first reason one is not established, or "" with the steps,
// the members and the pins it rests on.
type inputComposition struct {
	reason  string
	steps   []int
	members []ComposedMember
	basis   []string
	caller  callerInput
}

// callerInput is the workflow input a successful step read whole: its digest, or why there is none to speak of.
type callerInput struct {
	digest, reason string
}

// compositionCheck is the state of the check of one artifact.
type compositionCheck struct {
	opt     Options
	steps   []map[string]any
	read    []stepinput.Step
	path    *stepinput.Path
	fail    func(string, ...any)
	missing string // the first reason something could not be established
	out     inputComposition
}

// not records the first reason the composition is not established.
func (c *compositionCheck) not(reason string) {
	if c.missing == "" {
		c.missing = reason
	}
}

// compositionSteps reads the step variables of the artifact; composes reports that some step text declares a composition.
func compositionSteps(raw []any) (steps []map[string]any, read []stepinput.Step, composes bool, unreadable int) {
	unreadable = -1
	for pos, r := range raw {
		st, _ := r.(map[string]any)
		s, err := stepinput.FromText(str(st, "name"))
		if err != nil && unreadable < 0 {
			unreadable = pos
		}
		composes = composes || stepinput.Declares(s.Input)
		steps, read = append(steps, st), append(read, s)
	}
	return steps, read, composes, unreadable
}

// covers returns "" if the established compositions are the inputs of every successful evaluated step, else why not. A
// composition beside the evaluated path says nothing about what was decided on.
func (c inputComposition) covers(evaluated []int) string {
	if c.reason != "" {
		return c.reason
	}
	if len(evaluated) == 0 {
		return ReasonNoEvaluatedStep
	}
	for _, pos := range evaluated {
		if !slices.Contains(c.steps, pos) {
			return ReasonEvaluatedInputNotComposed
		}
	}
	return ""
}

// checkComposition applies IC-8..IC-11 to the artifact. A contradiction inside the evidence is a problem; evidence or a
// pin that is not there leaves the claim not established.
func checkComposition(raw []any, opt Options, fail func(string, ...any)) inputComposition {
	steps, read, composes, unreadable := compositionSteps(raw)
	if !composes {
		return inputComposition{reason: ReasonNoComposition}
	}
	if unreadable >= 0 {
		fail("COMPOSITION_INVALID: step %d: its text cannot be read in an artifact that composes inputs", unreadable)
		return inputComposition{reason: ReasonNoComposition}
	}
	path, err := stepinput.Read(read)
	if err != nil {
		fail("COMPOSITION_INVALID: %v", err)
		return inputComposition{reason: ReasonNoComposition}
	}
	c := &compositionCheck{opt: opt, steps: steps, read: read, path: path, fail: fail}
	c.callerReads()
	c.pins()
	for i := range steps {
		if d, composing := path.Declarations[i]; composing {
			c.step(i, d)
		}
	}
	c.out.reason = c.missing
	c.out.caller = c.wholeInput()
	slices.Sort(c.out.basis)
	c.out.basis = slices.Compact(c.out.basis)
	return c.out
}

// resolved reports that the input digest of a step is that of an input, not the placeholder of a step that never got one.
func resolved(st map[string]any) bool { return str(st, "input_digest") != sha([]byte(str(st, "name"))) }

// callerReads requires every step that read the workflow input whole to have read the same one (IC-11).
func (c *compositionCheck) callerReads() {
	first := ""
	for i, s := range c.read {
		if s.Input != stepinput.InputKey || !resolved(c.steps[i]) {
			continue
		}
		d := str(c.steps[i], "input_digest")
		if first == "" {
			first = d
		} else if d != first {
			c.fail("CALLER_INPUT_INCONSISTENT: step %d read another workflow input than an earlier step", i)
		}
	}
}

// wholeInput is the input of the first successful step that read the workflow input whole, if its canonical bytes are
// retained. callerReads has already refused readings that differ.
func (c *compositionCheck) wholeInput() callerInput {
	for i, s := range c.read {
		if s.Input != stepinput.InputKey || str(c.steps[i], "outcome.execution") != "SUCCEEDED" {
			continue
		}
		digest := str(c.steps[i], "input_digest")
		b, reason := retained(c.opt, digest)
		if reason != "" {
			return callerInput{reason: reason}
		}
		v, err := stepinput.Admit(b)
		if err == nil {
			var canonical []byte
			if canonical, err = stepinput.Canonical(v); err == nil && bytes.Equal(canonical, b) {
				return callerInput{digest: digest}
			}
		}
		c.fail("COMPOSITION_SOURCE_NOT_CANONICAL: step %d: the retained workflow input %s", i, digest)
		return callerInput{reason: ReasonNoReferenceStep}
	}
	return callerInput{reason: ReasonNoReferenceStep}
}

// pins requires the operator's pin for the text of every step on the data path (IC-9).
func (c *compositionCheck) pins() {
	for i := range c.steps {
		if !c.path.Lineage[i] {
			continue
		}
		digest := sha([]byte(str(c.steps[i], "name")))
		if !slices.Contains(c.opt.AcceptedStepTexts, digest) {
			c.not(ReasonStepTextNotPinned)
			continue
		}
		c.out.basis = append(c.out.basis, "step_text="+digest)
	}
}

// source reads the retained bytes behind a digest and checks that they are the canonical bytes of an admissible value
// (N-3). ok=false: the reason or the problem is recorded.
func (c *compositionCheck) source(pos int, digest string) ([]byte, bool) {
	b, reason := retained(c.opt, digest)
	if reason != "" {
		c.not(reason)
		return nil, false
	}
	v, err := stepinput.Admit(b)
	if err != nil {
		c.fail("COMPOSITION_SOURCE_REFUSED: step %d: the retained source %s: %v", pos, digest, err)
		return nil, false
	}
	if canonical, err := stepinput.Canonical(v); err != nil || !bytes.Equal(canonical, b) {
		c.fail("COMPOSITION_SOURCE_NOT_CANONICAL: step %d: the retained source %s", pos, digest)
		return nil, false
	}
	return b, true
}

// origin finds where a member comes from: the producing step, or the reference step of a caller member.
func (c *compositionCheck) origin(i int, m stepinput.Member) (ComposedMember, bool) {
	out := ComposedMember{Step: i, Target: m.Target, Origin: OriginStep}
	field := "output_digest"
	if m.Caller() {
		out.Origin, out.SourceStep, field = OriginCaller, c.path.Reference[i], "input_digest"
		if out.SourceStep < 0 {
			c.not(ReasonNoReferenceStep)
			return out, false
		}
		if !resolved(c.steps[out.SourceStep]) {
			c.fail("COMPOSITION_INVALID: step %d: the step that should have read the workflow input never got it", i)
			return out, false
		}
	} else {
		for j := range i {
			if c.read[j].Output == m.Key {
				out.SourceStep = j
			}
		}
		if str(c.steps[out.SourceStep], "outcome.execution") != "SUCCEEDED" {
			c.fail("COMPOSITION_INVALID: step %d: the producer of %q did not succeed", i, m.Key)
			return out, false
		}
	}
	out.SourceDigest = str(c.steps[out.SourceStep], field)
	return out, true
}

// step composes the input of step i again and compares it with what the step is recorded to have read.
func (c *compositionCheck) step(i int, d *stepinput.Declaration) {
	if str(c.steps[i], "outcome.execution") != "SUCCEEDED" {
		c.not(ReasonCompositionNotCompleted)
		return
	}
	sources := map[string][]byte{}
	var members []ComposedMember
	complete := true
	for _, m := range d.Members {
		member, ok := c.origin(i, m)
		if !ok {
			complete = false
			continue
		}
		members = append(members, member)
		if _, have := sources[m.Key]; have {
			continue
		}
		b, ok := c.source(i, member.SourceDigest)
		if !ok {
			complete = false
			continue
		}
		sources[m.Key] = b
	}
	consumed := str(c.steps[i], "input_digest")
	_, reason := retained(c.opt, consumed) // IC-7: what the step read is part of the evidence
	if reason != "" {
		c.not(reason)
	}
	if !complete {
		return
	}
	composed, err := stepinput.Compose(d, sources)
	if err != nil {
		c.fail("COMPOSITION_REFUSED: step %d: %s", i, strings.TrimSpace(err.Error()))
		return
	}
	if got := sha(composed); got != consumed {
		c.fail("COMPOSITION_MISMATCH: step %d: the declared composition is %s, the step read %s", i, got, consumed)
		return
	}
	c.out.steps = append(c.out.steps, i)
	c.out.members = append(c.out.members, members...)
}
