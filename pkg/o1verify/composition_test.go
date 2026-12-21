// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// referenceVector is one accepted vector of pkg/stepinput/testdata, written by a script independently of the Go code.
type referenceVector struct {
	Declaration, Composed, Digest string
	Canonical                     map[string]string `json:"canonical_sources"`
}

func referenceVectors(t *testing.T) []referenceVector {
	t.Helper()
	raw, err := os.ReadFile("../stepinput/testdata/vectors.json")
	require.NoError(t, err)
	var doc struct{ Accepted []referenceVector }
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.GreaterOrEqual(t, len(doc.Accepted), 2)
	return doc.Accepted
}

// composedRun is a synthetic run: step 0 reads the workflow input whole and writes the first source, further steps write
// the other sources, and the last step reads the composition.
type composedRun struct {
	steps []map[string]any
	mem   memEvidence
	opt   Options
}

func (r *composedRun) add(name, input, output string) map[string]any {
	d := "sha256:" + strings.Repeat("ab", 32)
	st := map[string]any{
		"index": len(r.steps), "name": name, "requested": map[string]any{"module_id": "m@1.0", "operation": "f"},
		"outcome":      map[string]any{"execution": "SUCCEEDED", "authorization": "NOT_EVALUATED"},
		"executed":     map[string]any{"artifact_digest": d, "executed_digest": d, "manifest_digest": d, "envelope_digest": d, "profile": map[string]any{"id": "p@1", "digest": d}, "dispatched": "f", "trust_state": "authenticated"},
		"input_digest": input, "output_digest": output,
		"references": map[string]any{"execution_context": map[string]any{"digest": d}, "host_interactions": map[string]any{"digest": emptyList, "count": 0}},
	}
	r.steps = append(r.steps, st)
	return st
}

var emptyList, _ = InteractionsDigest(nil)

func newComposedRun(t *testing.T, v referenceVector) *composedRun {
	t.Helper()
	r := &composedRun{mem: memEvidence{}}
	input := v.Canonical["input"]
	if input == "" {
		input = `{}`
	}
	inputDigest := r.mem.put([]byte(input))
	written := 0
	for _, key := range []string{"observed", "k", "n"} {
		src, ok := v.Canonical[key]
		if !ok {
			continue
		}
		r.add("m@1.0.f(input) -> "+key, inputDigest, r.mem.put([]byte(src)))
		written++
	}
	require.Positive(t, written)
	r.mem.put([]byte(v.Composed))
	r.add("binder@1.0.bind("+v.Declaration+") -> bound", v.Digest, sha([]byte("bound")))
	r.opt = opts()
	r.opt.Evidence = r.mem
	r.opt.HostInteractions = map[string][]map[string]any{emptyList: {}}
	for _, st := range r.steps {
		r.opt.AcceptedStepTexts = append(r.opt.AcceptedStepTexts, sha([]byte(st["name"].(string))))
	}
	return r
}

func (r *composedRun) last() map[string]any { return r.steps[len(r.steps)-1] }

func (r *composedRun) verify(t *testing.T) (Result, Claim) {
	t.Helper()
	m := map[string]any{"kind": "ProofArtifact", "version": "2.0", "chain_version": "CICCHAINv2", "chain_hash": "",
		"workflow": map[string]any{"id": "wf@1.0", "source_digest": "git:abc"}, "steps": r.steps,
		"outcome": map[string]any{"execution": "SUCCEEDED", "authorization": "NOT_EVALUATED"}}
	doc, err := json.Marshal(m)
	require.NoError(t, err)
	m["chain_hash"], err = ChainHash(doc)
	require.NoError(t, err)
	doc, err = json.Marshal(m)
	require.NoError(t, err)
	res := Verify(doc, r.opt)
	for _, c := range res.Claims {
		if c.ID == ClaimInputComposition {
			return res, c
		}
	}
	t.Fatal("no composition claim")
	return res, Claim{}
}

func TestTheReferenceVectorsAreEstablished(t *testing.T) {
	for _, v := range referenceVectors(t) {
		r := newComposedRun(t, v)
		res, c := r.verify(t)
		require.Empty(t, res.Problems, v.Declaration)
		require.Equal(t, VerdictVerified, res.EvidenceVerdict, res.UnresolvedReferences)
		assert.Equal(t, ReasonNoEvaluatedStep, c.Reason, "composed, but nothing was decided on it")
		got := res.composition
		require.Empty(t, got.reason, v.Declaration)
		last := len(r.steps) - 1
		assert.Equal(t, []int{last}, got.steps)
		assert.Len(t, got.basis, len(r.steps), "every step on the path is pinned")
		covered := claims(VerdictVerified, []int{last}, observationOrigin{}, got, schemaAdmission{}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)[8]
		assert.Equal(t, Claim{ID: ClaimInputComposition, Status: ClaimEstablished, Mandatory: true, Steps: got.steps, Basis: got.basis, Members: got.members}, covered)
		for _, m := range got.members {
			src := r.steps[m.SourceStep]
			if m.Origin == OriginCaller {
				assert.Equal(t, src["input_digest"], m.SourceDigest, m.Target)
			} else {
				assert.Equal(t, OriginStep, m.Origin)
				assert.Equal(t, src["output_digest"], m.SourceDigest, m.Target)
			}
		}
		for _, claim := range res.Claims {
			if claim.ID == ClaimSourceTokens {
				assert.Equal(t, ClaimNotEstablished, claim.Status, "the original tokens are never claimed")
			}
		}
	}
}

func TestWhatIsMissingLeavesTheCompositionNotEstablished(t *testing.T) {
	v := referenceVectors(t)[0]
	for name, c := range map[string]struct {
		change func(*composedRun)
		reason string
	}{
		"no pin at all":                 {func(r *composedRun) { r.opt.AcceptedStepTexts = nil }, ReasonStepTextNotPinned},
		"the producer is not pinned":    {func(r *composedRun) { r.opt.AcceptedStepTexts = r.opt.AcceptedStepTexts[1:] }, ReasonStepTextNotPinned},
		"the composer is not pinned":    {func(r *composedRun) { r.opt.AcceptedStepTexts = r.opt.AcceptedStepTexts[:1] }, ReasonStepTextNotPinned},
		"a source is not retained":      {func(r *composedRun) { delete(r.mem, r.steps[0]["output_digest"].(string)) }, ReasonEvidenceNotRetained},
		"the input is not retained":     {func(r *composedRun) { delete(r.mem, r.steps[0]["input_digest"].(string)) }, ReasonEvidenceNotRetained},
		"the composed one is not kept":  {func(r *composedRun) { delete(r.mem, r.last()["input_digest"].(string)) }, ReasonEvidenceNotRetained},
		"a retained source was altered": {func(r *composedRun) { r.mem[r.steps[0]["output_digest"].(string)] = []byte(`{}`) }, ReasonEvidenceAltered},
		"the composing step failed": {func(r *composedRun) {
			r.last()["outcome"] = map[string]any{"execution": "FAILED", "authorization": "NOT_EVALUATED"}
			r.last()["output_digest"] = nil
		}, ReasonCompositionNotCompleted},
	} {
		r := newComposedRun(t, v)
		c.change(r)
		res, claim := r.verify(t)
		assert.Empty(t, res.Problems, name)
		assert.Equal(t, ClaimNotEstablished, claim.Status, name)
		assert.Equal(t, c.reason, claim.Reason, name)
		assert.Empty(t, claim.Members, name)
	}
}

func TestWhatContradictsTheDeclarationFailsTheVerification(t *testing.T) {
	v := referenceVectors(t)[0]
	other := func(r *composedRun, raw string) string { return r.mem.put([]byte(raw)) }
	for name, c := range map[string]struct {
		change func(*composedRun)
		code   string
	}{
		"an extra member in what was read": {func(r *composedRun) {
			r.last()["input_digest"] = other(r, strings.Replace(v.Composed, "{", `{"added":"x",`, 1))
		}, "COMPOSITION_MISMATCH"},
		"the output of another run": {func(r *composedRun) {
			r.steps[0]["output_digest"] = other(r, `{"result":{"state":{}},"status":"ok"}`)
		}, "COMPOSITION_MISMATCH"},
		"a source without the member":  {func(r *composedRun) { r.steps[0]["output_digest"] = other(r, `{"status":"error"}`) }, "COMPOSITION_REFUSED"},
		"a source outside the profile": {func(r *composedRun) { r.steps[0]["output_digest"] = other(r, `{"result":0.5}`) }, "COMPOSITION_SOURCE_REFUSED"},
		"a source not in its canonical bytes": {func(r *composedRun) {
			r.steps[0]["output_digest"] = other(r, `{ "result": "x" }`)
		}, "COMPOSITION_SOURCE_NOT_CANONICAL"},
		"a producer that did not succeed": {func(r *composedRun) {
			r.steps[0]["outcome"] = map[string]any{"execution": "FAILED", "authorization": "NOT_EVALUATED"}
			r.steps[0]["output_digest"] = nil
		}, "COMPOSITION_INVALID"},
		"a second read of another input": {func(r *composedRun) {
			r.add("m@1.0.g(input) -> side", other(r, `{"scope_id":"another"}`), sha([]byte("s")))
		}, "CALLER_INPUT_INCONSISTENT"},
		"a variable written twice": {func(r *composedRun) {
			first := r.steps[0]
			r.steps = append([]map[string]any{first}, r.steps...)
			clone := map[string]any{}
			for k, val := range first {
				clone[k] = val
			}
			clone["index"] = 0
			r.steps[0] = clone
			for i := range r.steps {
				r.steps[i]["index"] = i
			}
		}, "COMPOSITION_INVALID"},
		"an unreadable step text": {func(r *composedRun) { r.steps[0]["name"] = "nonsense" }, "COMPOSITION_INVALID"},
	} {
		r := newComposedRun(t, v)
		c.change(r)
		res, claim := r.verify(t)
		assert.Equal(t, VerificationFailed, res.Dimensions.Verification, name)
		assert.Contains(t, strings.Join(res.Problems, "\n"), c.code, name)
		assert.Equal(t, ReasonEvidenceNotVerified, claim.Reason, name)
	}
}

// A member taken from the workflow input can only be bound through a step that read the input whole before (IC-11).
func TestACallerMemberNeedsTheReferenceStep(t *testing.T) {
	v := referenceVectors(t)[0]
	r := newComposedRun(t, v)
	r.steps[0]["name"] = "m@1.0.f({q=input.scope_id}) -> observed"
	r.opt.AcceptedStepTexts = append(r.opt.AcceptedStepTexts, sha([]byte("m@1.0.f({q=input.scope_id}) -> observed")))
	res, claim := r.verify(t)
	assert.Empty(t, res.Problems)
	assert.Equal(t, ReasonNoReferenceStep, claim.Reason)

	// a step that never got the input does not stand in for it
	r = newComposedRun(t, v)
	r.steps[0]["input_digest"] = sha([]byte(r.steps[0]["name"].(string)))
	res, _ = r.verify(t)
	assert.Contains(t, strings.Join(res.Problems, "\n"), "never got it")
}

func TestAnArtifactWithoutACompositionClaimsNone(t *testing.T) {
	doc, _, recs := okArtifact(t)
	o := opts()
	o.HostInteractions = recs
	res := Verify(doc, o)
	assert.Empty(t, res.Problems)
	for _, c := range res.Claims {
		if c.ID == ClaimInputComposition {
			assert.Equal(t, ReasonNoComposition, c.Reason)
		}
	}
}

// The first step whose text cannot be read is the one named, position zero included.
func TestTheFirstUnreadableStepIsNamed(t *testing.T) {
	r := newComposedRun(t, referenceVectors(t)[1])
	require.GreaterOrEqual(t, len(r.steps), 3)
	r.steps[0]["name"], r.steps[1]["name"] = "nonsense", "more nonsense"
	res, _ := r.verify(t)
	assert.Equal(t, []string{"COMPOSITION_INVALID: step 0: its text cannot be read in an artifact that composes inputs"}, res.Problems)
}

// A verified composition beside the evaluated step does not establish the claim: the evaluated input itself must be one.
func TestTheEvaluatedInputItselfMustBeComposed(t *testing.T) {
	composed := inputComposition{steps: []int{1, 3}}
	for name, c := range map[string]struct {
		evaluated []int
		reason    string
	}{
		"the composing steps":          {[]int{1, 3}, ""},
		"one of them":                  {[]int{3}, ""},
		"a step beside them":           {[]int{2}, ReasonEvaluatedInputNotComposed},
		"one composed and one not":     {[]int{1, 2}, ReasonEvaluatedInputNotComposed},
		"a step reading their results": {[]int{4}, ReasonEvaluatedInputNotComposed},
		"nothing evaluated":            {nil, ReasonNoEvaluatedStep},
	} {
		claim := claims(VerdictVerified, c.evaluated, observationOrigin{}, composed, schemaAdmission{}, unjudged(), false, writeOutcome{}, writeOutcome{}, false)[8]
		require.Equal(t, ClaimInputComposition, claim.ID)
		assert.Equal(t, c.reason, claim.Reason, name)
		assert.Equal(t, c.reason == "", claim.Status == ClaimEstablished, name)
	}
	assert.Equal(t, ReasonStepTextNotPinned, inputComposition{reason: ReasonStepTextNotPinned}.covers(nil), "what the composition lacks is named first")
}
