package controlledwrite_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
)

// scriptedDeps is a DependentsJudge whose answer a test sets; it records what it was asked.
type scriptedDeps struct {
	ids           []string
	err           error
	asked         int
	scope, parent string
	evidence      []byte
}

// Judge returns the scripted answer.
func (j *scriptedDeps) Judge(scope, parent string, evidence []byte) ([]string, error) {
	j.asked++
	j.scope, j.parent, j.evidence = scope, parent, evidence
	return j.ids, j.err
}

// scriptedLedger is the real ledger with the dependents it records replaced by a script: the ledger itself is not changed.
type scriptedLedger struct {
	*approvalledger.Ledger
	deps []approvalledger.Dependent
}

// DependentsOf returns the scripted dependents.
func (l *scriptedLedger) DependentsOf(string) []approvalledger.Dependent { return l.deps }

// bareLedger hides everything of the ledger but what the delete path needs.
type bareLedger struct{ controlledwrite.DeleteLedger }

// depsWorld is the delete world with the dependents evidence pinned.
type depsWorld struct {
	*deleteWorld
	judge  *scriptedDeps
	ledger *scriptedLedger
	marker string
}

const depsPath = "dependents_evidence"

func newDepsWorld(t *testing.T) *depsWorld {
	d := newDeleteWorld(t)
	w := &depsWorld{deleteWorld: d, judge: &scriptedDeps{ids: []string{}}}
	w.marker = d.createdVCN("vcn-main", "1")
	w.ledger = &scriptedLedger{Ledger: d.led}
	d.dt.DependentsDigestPath = depsPath
	w.rebuild()
	d.sent = nil
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	return w
}

// rebuild makes the controller again from the pins, the scripted judge and the scripted ledger.
func (w *depsWorld) rebuild() {
	w.t.Helper()
	dt := w.dt
	c, err := controlledwrite.New(controlledwrite.Config{
		Contract: w.a, Ledger: w.ledger, Target: w.sc.Target, CreateTarget: &w.ct, DeleteTarget: &dt, Judge: w.deleteWorld.judge, AbsenceJudge: w.absence,
		DependentsJudge: w.judge,
		Sender: senderFunc(func(r controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
			w.sent = append(w.sent, r)
			return w.answer()
		}),
		View: w.w.View, Now: func() time.Time { return w.env.now },
	})
	require.NoError(w.t, err)
	w.c = c
}

func evidenceDigest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// input is a delete whose observed state binds the evidence (and carries no list of its own), with the evidence presented.
func (w *depsWorld) input(tag string, evidence []byte, obs func(map[string]any)) controlledwrite.DeleteInput {
	in := w.deleteInput("vcn-main", "thing-1", tag, approval.OriginCreate, w.marker, nil, func(o map[string]any) {
		delete(o, "dependents")
		o[depsPath] = evidenceDigest(evidence)
		if obs != nil {
			obs(o)
		}
	}, nil)
	in.DependentsEvidence = evidence
	return in
}

var goodEvidence = []byte(`{"kind":"CICDependentsReadV1"}`)

// refuse runs a delete that has to be refused, and returns what the refusal reported; no write may reach the provider and the ledger
// may not move.
func (w *depsWorld) refuse(in controlledwrite.DeleteInput, code string) *controlledwrite.DeleteInfo {
	w.t.Helper()
	seq, head := w.led.Head()
	out, info, err := w.del(in)
	require.Nil(w.t, out)
	require.Equal(w.t, code, controlledwrite.CodeOf(err), "%v", err)
	assert.Empty(w.t, w.sent, "no provider write on a refusal")
	seq2, head2 := w.led.Head()
	assert.Equal(w.t, []any{seq, head}, []any{seq2, head2}, "the observation does not change the ledger")
	return info
}

// Control 1: a delete of an object whose provider read is whole and empty, and that the ledger records no dependent of.
func TestAProvenDependentFreeObjectIsDeletedAndTheRecordSaysWhenItWasProven(t *testing.T) {
	w := newDepsWorld(t)
	seq, head := w.led.Head()
	out, info, err := w.del(w.input("a", goodEvidence, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
	require.Len(t, w.sent, 1, "one provider write")
	assert.Equal(t, 1, w.judge.asked)
	assert.Equal(t, []string{"scope-a", "thing-1"}, []string{w.judge.scope, w.judge.parent}, "the evidence is judged for this scope and this object")
	assert.Equal(t, goodEvidence, w.judge.evidence)
	require.NotNil(t, info.Dependents)
	assert.Equal(t, evidenceDigest(goodEvidence), info.Dependents.EvidenceDigest)
	assert.Equal(t, []any{seq, head}, []any{info.Dependents.LedgerSeq, info.Dependents.LedgerHead}, "the position of the ledger at the observation")
	assert.Empty(t, info.Dependents.ProviderDependents)
	assert.Empty(t, info.Dependents.LedgerDependents)
	assert.Empty(t, info.Dependents.ProviderOnly)
	assert.Empty(t, info.Dependents.LedgerOnly)
}

// Control 2: a dependent the ledger records refuses the delete even when the provider read shows none.
func TestADependentTheLedgerRecordsRefusesEvenWhenTheProviderShowsNone(t *testing.T) {
	w := newDepsWorld(t)
	w.ledger.deps = []approvalledger.Dependent{{Approval: "sha256:" + string(make([]byte, 0)) + "aa", Object: controlledwrite.ObjectKey("inst-1")}}
	info := w.refuse(w.input("b", goodEvidence, nil), approvalid.CodeHasDependents)
	require.NotNil(t, info.Dependents, "the refusal carries its evidence")
	assert.Equal(t, []string{controlledwrite.ObjectKey("inst-1")}, info.Dependents.LedgerOnly)
	assert.Empty(t, info.Dependents.ProviderDependents)
	// a dependent whose object is not yet shown cannot be compared, and still refuses
	w.ledger.deps = []approvalledger.Dependent{{Approval: "x"}}
	info = w.refuse(w.input("c", goodEvidence, nil), approvalid.CodeHasDependents)
	assert.Equal(t, 1, info.Dependents.UnboundLedger)
}

// Control 3: an object that moved under the parent outside the ledger is found by the provider read and refuses the delete of the new
// parent; the object the ledger knew refuses as before; an unreferenced parent with a proven empty read is deleted.
func TestAnObjectMovedUnderTheParentOutsideTheLedgerRefusesTheDelete(t *testing.T) {
	w := newDepsWorld(t)
	w.judge.ids = []string{"inst-1"}
	info := w.refuse(w.input("d", goodEvidence, nil), controlledwrite.CodeDependentsPresent)
	assert.Equal(t, []string{"inst-1"}, info.Dependents.ProviderDependents)
	assert.Equal(t, []string{"inst-1"}, info.Dependents.ProviderOnly, "drift: the provider shows it, the ledger does not")
	assert.Empty(t, info.Dependents.LedgerOnly)
	// the ledger knows it too: the same refusal, and nothing is provider-only
	w.ledger.deps = []approvalledger.Dependent{{Approval: "x", Object: controlledwrite.ObjectKey("inst-1")}}
	info = w.refuse(w.input("e", goodEvidence, nil), controlledwrite.CodeDependentsPresent)
	assert.Empty(t, info.Dependents.ProviderOnly)
	assert.Equal(t, []string{controlledwrite.ObjectKey("inst-1")}, info.Dependents.LedgerDependents)
	// positive control: a proven empty read and no ledger dependent is deleted
	w.judge.ids, w.ledger.deps = []string{}, nil
	out, _, err := w.del(w.input("f", goodEvidence, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
	assert.Len(t, w.sent, 1)
}

// Control 4: a dependent the CIC does not manage at all is a provider-only dependent, and it refuses the delete.
func TestADependentTheCICDoesNotManageRefusesTheDelete(t *testing.T) {
	w := newDepsWorld(t)
	w.ledger.deps = []approvalledger.Dependent{{Approval: "x", Object: controlledwrite.ObjectKey("managed-1")}}
	w.judge.ids = []string{"managed-1", "foreign-1", "foreign-2"}
	info := w.refuse(w.input("g", goodEvidence, nil), controlledwrite.CodeDependentsPresent)
	assert.Equal(t, []string{"foreign-1", "foreign-2"}, info.Dependents.ProviderOnly)
	assert.Equal(t, 3, len(info.Dependents.ProviderDependents))
}

// Control 5: evidence that is missing, partial, not bound by the observed state or not shown by the judge never reads as none.
func TestIncompleteOrForgedDependentsEvidenceNeverAllowsTheDelete(t *testing.T) {
	w := newDepsWorld(t)
	for name, tc := range map[string]struct {
		in   controlledwrite.DeleteInput
		code string
	}{
		"no evidence presented": {func() controlledwrite.DeleteInput {
			in := w.input("h1", goodEvidence, nil)
			in.DependentsEvidence = nil
			return in
		}(), controlledwrite.CodeDependentsNotProven},
		"empty evidence presented": {func() controlledwrite.DeleteInput {
			in := w.input("h2", goodEvidence, nil)
			in.DependentsEvidence = []byte{}
			return in
		}(), controlledwrite.CodeDependentsNotProven},
		"no digest in the observed state": {w.input("h3", goodEvidence, func(o map[string]any) { delete(o, depsPath) }), controlledwrite.CodeDependentsNotProven},
		"a digest that is not a digest":   {w.input("h4", goodEvidence, func(o map[string]any) { o[depsPath] = "yes" }), controlledwrite.CodeDependentsNotProven},
		"a digest that is a number":       {w.input("h5", goodEvidence, func(o map[string]any) { o[depsPath] = 7 }), controlledwrite.CodeDependentsNotProven},
		"a digest of other evidence":      {w.input("h6", goodEvidence, func(o map[string]any) { o[depsPath] = evidenceDigest([]byte("other")) }), controlledwrite.CodeDependentsNotProven},
		"evidence other than the one bound": {func() controlledwrite.DeleteInput {
			in := w.input("h7", goodEvidence, nil)
			in.DependentsEvidence = []byte(`{"kind":"CICDependentsReadV1","x":1}`)
			return in
		}(), controlledwrite.CodeDependentsNotProven},
		"a list of the caller's, empty":       {w.input("h8", goodEvidence, func(o map[string]any) { o["dependents"] = []any{} }), controlledwrite.CodeDependentsCallerSupplied},
		"a list of the caller's, null":        {w.input("h9", goodEvidence, func(o map[string]any) { o["dependents"] = nil }), controlledwrite.CodeDependentsCallerSupplied},
		"a list of the caller's, with a name": {w.input("h10", goodEvidence, func(o map[string]any) { o["dependents"] = []any{"x"} }), controlledwrite.CodeDependentsCallerSupplied},
	} {
		w.sent = nil
		w.refuse(tc.in, tc.code)
		assert.Empty(t, w.sent, name)
	}
	assert.Zero(t, w.judge.asked, "the judge is asked only of evidence the observed state binds")
	// the judge's own refusals: an evidence it cannot decide (paged, forged, ambiguous, not the host's) is never read as empty
	for _, why := range []string{"paged", "forged", "ambiguous", "foreign"} {
		w.judge.ids, w.judge.err = []string{}, errors.New(why)
		w.refuse(w.input("j-"+why, goodEvidence, nil), controlledwrite.CodeDependentsNotProven)
	}
}

// The pins that make the gate cannot be half set.
func TestTheDependentsPinNeedsItsJudgeAndTheLedgerThatCanSayWhatItRecords(t *testing.T) {
	w := newDepsWorld(t)
	dt := w.dt
	base := controlledwrite.Config{Contract: w.a, Ledger: w.ledger, Target: w.sc.Target, CreateTarget: &w.ct, DeleteTarget: &dt, Judge: w.deleteWorld.judge,
		AbsenceJudge: w.absence, DependentsJudge: w.judge, View: w.w.View, Now: func() time.Time { return w.env.now }}
	_, err := controlledwrite.New(base)
	require.NoError(t, err)
	noJudge := base
	noJudge.DependentsJudge = nil
	_, err = controlledwrite.New(noJudge)
	assert.ErrorContains(t, err, "needs a judge")
	plain := base
	plain.Ledger = bareLedger{w.led} // a ledger that can reserve and release a delete but cannot say what it records as dependent
	_, err = controlledwrite.New(plain)
	assert.ErrorContains(t, err, "can say what it records as dependent")
	same := dt
	same.DependentsPath = same.DependentsDigestPath
	sameCfg := base
	sameCfg.DeleteTarget = &same
	_, err = controlledwrite.New(sameCfg)
	assert.ErrorContains(t, err, "different members")
}

// Control 6: after a restart nothing is remembered; the same delete is judged again from the evidence it carries.
func TestTheDependentsEvidenceIsJudgedAgainAfterARestart(t *testing.T) {
	w := newDepsWorld(t)
	w.judge.ids = []string{"inst-1"}
	w.refuse(w.input("k", goodEvidence, nil), controlledwrite.CodeDependentsPresent)
	asked := w.judge.asked
	w.rebuild() // a new controller over the same ledger: no memory of the earlier read
	w.judge.ids = []string{}
	out, _, err := w.del(w.input("l", goodEvidence, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
	assert.Equal(t, asked+1, w.judge.asked, "the evidence was judged again")
	// and the evidence that was kept is what is judged: a lost evidence refuses
	w2 := newDepsWorld(t)
	in := w2.input("m", goodEvidence, nil)
	in.DependentsEvidence = nil
	w2.refuse(in, controlledwrite.CodeDependentsNotProven)
}

// A target that pins no dependents evidence keeps the older, weaker check: the measured limit stays visible and unchanged.
func TestWithoutTheEvidencePinTheOlderCheckStaysAsMeasured(t *testing.T) {
	d := newDeleteWorld(t)
	marker := d.createdVCN("vcn-main", "1")
	d.answer = func() (controlledwrite.SendResult, error) { return controlledwrite.SendResult{Status: 202}, nil }
	out, info, err := d.del(d.deleteInput("vcn-main", "thing-1", "2", approval.OriginCreate, marker, nil, func(o map[string]any) { delete(o, "dependents") }, nil))
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRequested, out.State)
	assert.Nil(t, info.Dependents, "no observation without the pin")
}
