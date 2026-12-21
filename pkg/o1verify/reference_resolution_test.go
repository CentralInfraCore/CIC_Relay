package o1verify

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/ledgerpos"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/refresolve"
	"centralrelay/pkg/refresolve/fromledger"
)

const (
	rrScope = "ocid1.compartment.oc1..c"
	rrVCN   = "ocid1.vcn.oc1.eu-frankfurt-1.aaaa"
)

// rrDigest is a digest of the character n.
func rrDigest(n string) string { return "sha256:" + strings.Repeat(n, 64)[:64] }

// rrLedger writes the ledger a create, its binding and the delete that ended it leave, and returns its bytes.
func rrLedger(t *testing.T, realization string) []byte {
	t.Helper()
	dir := t.TempDir()
	l, err := approvalledger.Open(dir)
	require.NoError(t, err)
	ref := func(n, target string) approvalid.Ref {
		return approvalid.Ref{ApprovalDigest: rrDigest(n), DecisionDigest: rrDigest("d" + n), Target: target}
	}
	logical := "create_vcn|create@" + rrScope + "/prod-vcn"
	create := ref("a", logical)
	require.NoError(t, l.ReserveCreate(context.Background(), create))
	require.NoError(t, l.Complete(create, 201, "e", "o"))
	require.NoError(t, l.BindCreated(create.ApprovalDigest, approvalledger.Binding{Object: "obj|" + rrVCN, EvidenceDigest: rrDigest("1"), Realization: realization}))
	del := ref("c", "delete_vcn|delete@"+rrScope+"/prod-vcn/"+rrVCN)
	require.NoError(t, l.ReserveDelete(context.Background(), del, approvalledger.Deletion{Object: "obj|" + rrVCN, Logical: logical, Creator: create.ApprovalDigest}))
	require.NoError(t, l.Request(del, 202, "", "opc"))
	require.NoError(t, l.Release(del, approvalledger.Closing{EvidenceDigest: rrDigest("2"), ClosingDigest: rrDigest("3"), ClosingApprovalDigest: rrDigest("4")}))
	require.NoError(t, l.Close())
	raw, err := os.ReadFile(filepath.Join(dir, "approvals.ledger"))
	require.NoError(t, err)
	return raw
}

// rrStep is a step that holds the ledger as verified write evidence of the run, and the problems it reports.
func rrStep(t *testing.T, ledger []byte, pin *ReferencePolicy) (*evalStep, *[]string) {
	t.Helper()
	old := writeVerifiers[WriteCreate]
	writeVerifiers[WriteCreate] = func(fs.FS, m5evidence.Policy) m5evidence.Result { return m5evidence.Result{Accepted: true} }
	t.Cleanup(func() { writeVerifiers[WriteCreate] = old })
	var problems []string
	opt := Options{ReferencePolicy: pin}
	if ledger != nil {
		opt.WriteEvidence = []WritePackage{{Kind: WriteCreate, FS: fstest.MapFS{"ledger.log": {Data: ledger}}}}
	}
	return &evalStep{opt: opt, fail: func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }}, &problems
}

// rrPin is the verifier's own pin.
func rrPin(realization string) *ReferencePolicy {
	return &ReferencePolicy{Realization: realization, ScopeID: rrScope, ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace"}}
}

// The resolution an evaluation closed is derived again from the ledger of the verified write evidence, at the position it names, under the
// verifier's pin: the same bytes hold, anything else is refused, and a binding that ended later does not change what an earlier observation
// saw.
func TestAClosedResolutionIsDerivedAgainFromTheVerifiedLedger(t *testing.T) {
	real := rrDigest("9")
	ledger := rrLedger(t, real)
	source := func(through uint64, realization string, schemas map[string]string) []byte {
		raw, err := fromledger.Make(fromledger.Source{Ledger: ledger, Through: through, Realization: realization, ScopeID: rrScope, ParentSchemas: schemas})
		require.NoError(t, err)
		return raw
	}
	ok := map[string]string{"create_vcn": "cic:network:NetworkSpace"}
	mat := func(raw []byte) boundrecord.InputMaterial { return boundrecord.InputMaterial{References: raw} }
	forged := func(raw []byte, from, to string) []byte {
		require.Contains(t, string(raw), from)
		return []byte(strings.Replace(string(raw), from, to, 1))
	}
	held := source(3, real, ok) // the observation was made while the binding stood; the ledger now holds its end
	for name, c := range map[string]struct {
		doc    []byte
		pin    *ReferencePolicy
		ledger []byte
		holds  bool
	}{
		"the document of the position it names":           {source(3, real, ok), rrPin(real), ledger, true},
		"the document of the last position":               {source(0, real, ok), rrPin(real), ledger, true},
		"a binding that ended after the observation":      {held, rrPin(real), ledger, true},
		"a resolution of another realization":             {source(3, rrDigest("8"), ok), rrPin(real), ledger, false},
		"the verifier pinned another realization":         {held, rrPin(rrDigest("8")), ledger, false},
		"a wrong parent type":                             {source(3, real, map[string]string{"create_vcn": "cic:network:Other"}), rrPin(real), ledger, false},
		"a binding the ledger does not hold (swapped id)": {forged(held, rrVCN, "ocid1.vcn.oc1.eu-frankfurt-1.bbbb"), rrPin(real), ledger, false},
		"an ended binding shown as held":                  {forged(source(0, real, ok), `"binding_state":"ended"`, `"binding_state":"held"`), rrPin(real), ledger, false},
		"another reference for the same object":           {forged(held, ":prod-vcn", ":other-vcn"), rrPin(real), ledger, false},
		"no pin":                                          {held, nil, ledger, false},
		"no write evidence":                               {held, rrPin(real), nil, false},
	} {
		e, problems := rrStep(t, c.ledger, c.pin)
		assert.Equal(t, c.holds, e.derivedFromLedgerOK(mat(c.doc), rrScope), name)
		if !c.holds {
			require.NotEmpty(t, *problems, name)
			assert.Contains(t, (*problems)[0], codeResolution, name)
		} else {
			assert.Empty(t, *problems, name)
		}
	}
}

// The contract that closes a reference resolution is the input's that has one, and the earlier contract is the input's that has none.
func TestTheContractBelongsToTheInputItClosesOver(t *testing.T) {
	assert.True(t, contractFitsInput(ReferencesContract, true))
	assert.True(t, contractFitsInput(EvaluationContract, false))
	assert.False(t, contractFitsInput(ReferencesContract, false), "the contract of a resolution over an input that closes none")
	assert.False(t, contractFitsInput(EvaluationContract, true), "a resolution under the contract the policy admitted for none")
}

// An observation of another scope than the resolution and the pin is refused even where the ledger would derive the same document.
func TestAResolutionIsOfTheScopeOfTheObservation(t *testing.T) {
	real := rrDigest("9")
	ledger := rrLedger(t, real)
	doc, err := fromledger.Make(fromledger.Source{Ledger: ledger, Through: 3, Realization: real, ScopeID: rrScope, ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace"}})
	require.NoError(t, err)
	e, problems := rrStep(t, ledger, rrPin(real))
	assert.False(t, e.derivedFromLedgerOK(boundrecord.InputMaterial{References: doc}, "ocid1.compartment.oc1..other"))
	require.NotEmpty(t, *problems)
	assert.Contains(t, (*problems)[0], "the observation's is ocid1.compartment.oc1..other")
}

// derivedFromLedgerOK is derivedFromLedger as the table asks it.
func (e *evalStep) derivedFromLedgerOK(m boundrecord.InputMaterial, scope string) bool {
	_, ok := e.derivedFromLedger(m, scope)
	return ok
}

// rrObserved is two steps: one whose list records the host's ledger position and then its read of the object, and the evaluation that
// follows. moved is true when the position is not directly before the read.
func rrObserved(t *testing.T, pos ledgerpos.Record, seqOfRecord int, extra bool) (*evalStep, *[]string) {
	t.Helper()
	b, err := ledgerpos.Bytes(ledgerpos.Record{Seq: seqOfRecord, LedgerSeq: pos.LedgerSeq, LedgerHead: pos.LedgerHead})
	require.NoError(t, err)
	read := map[string]any{"decision": "allowed", "method": "GET", "intent": map[string]any{"resource_id": rrVCN}}
	list := []map[string]any{{ledgerpos.Header: string(b)}, read}
	if extra {
		list = []map[string]any{list[0], {"decision": "allowed", "method": "GET", "intent": map[string]any{"resource_id": "other"}}, read}
	}
	st := map[string]any{"outcome": map[string]any{"execution": "SUCCEEDED", "authorization": "ALLOWED"},
		"references": map[string]any{"host_interactions": map[string]any{"digest": "L"}}}
	var problems []string
	return &evalStep{pos: 1, steps: []any{st, map[string]any{}}, opt: Options{HostInteractions: map[string][]map[string]any{"L": list}},
		fail: func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }}, &problems
}

// The position a document names is the one the host recorded in the list of the step that read the object, immediately before the read:
// the order is the list's. A document at another position, a position that is not before the read, a record of another place and a run
// with no read of the object are refused.
func TestTheLedgerPositionIsTheOneRecordedBeforeTheObservedRead(t *testing.T) {
	pos := ledgerpos.Record{LedgerSeq: 3, LedgerHead: rrDigest("a")}
	doc := &refresolve.Doc{LedgerSeq: 3, LedgerHead: rrDigest("a")}
	e, problems := rrObserved(t, pos, 0, false)
	assert.True(t, e.atTheObservedRead(doc, rrVCN))
	assert.Empty(t, *problems)
	for name, c := range map[string]struct {
		doc   *refresolve.Doc
		seq   int
		extra bool
		id    string
	}{
		"another position":             {&refresolve.Doc{LedgerSeq: 4, LedgerHead: rrDigest("a")}, 0, false, rrVCN},
		"another chain digest":         {&refresolve.Doc{LedgerSeq: 3, LedgerHead: rrDigest("b")}, 0, false, rrVCN},
		"a record of another place":    {doc, 5, false, rrVCN},
		"not directly before the read": {doc, 0, true, rrVCN},
		"no read of the object":        {doc, 0, false, "ocid1.vcn.oc1.eu-frankfurt-1.zzzz"},
	} {
		e, problems := rrObserved(t, pos, c.seq, c.extra)
		assert.False(t, e.atTheObservedRead(c.doc, c.id), name)
		require.NotEmpty(t, *problems, name)
		assert.Contains(t, (*problems)[0], codeResolution, name)
	}
}

// Every entry of a document is the binding a verified adoption or binding package proves, under the entry's approval and evidence digest.
func TestEveryEntryIsProvenByAVerifiedBindingPackage(t *testing.T) {
	dir := filepath.Join("testdata", "e3-bind")
	polRaw, err := os.ReadFile(filepath.Join(dir, "policy.json"))
	require.NoError(t, err)
	pol, err := m5evidence.ParsePolicy(polRaw)
	require.NoError(t, err)
	pkg := WritePackage{Kind: WriteBinding, FS: os.DirFS(filepath.Join(dir, "binding")), Policy: pol}
	raw, err := os.ReadFile(filepath.Join(dir, "binding", "ledger.log"))
	require.NoError(t, err)
	bs, _, err := m5evidence.LedgerBindings(raw, 0)
	require.NoError(t, err)
	require.Len(t, bs, 1)
	good := refresolve.Entry{ProviderID: strings.TrimPrefix(bs[0].Object, "obj|"), ParentSchema: "cic:network:NetworkSpace", SemanticRef: "x", BindingDigest: bs[0].Approval,
		BindingOrigin: refresolve.OriginCreated, BindingState: refresolve.StateHeld, EvidenceDigest: bs[0].Evidence}
	step := func(pkgs ...WritePackage) (*evalStep, *[]string) {
		var problems []string
		return &evalStep{opt: Options{WriteEvidence: pkgs}, fail: func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }}, &problems
	}
	e, problems := step(pkg)
	assert.True(t, e.entriesAreEvidenced(&refresolve.Doc{Entries: []refresolve.Entry{good}}), fmt.Sprint(*problems))
	ended := good
	ended.BindingState = refresolve.StateEnded
	assert.True(t, func() bool {
		e, _ := step(pkg)
		return e.entriesAreEvidenced(&refresolve.Doc{Entries: []refresolve.Entry{ended}})
	}(), "a binding that ended later is still the one the package proves")
	for name, en := range map[string]refresolve.Entry{
		"another evidence digest": {ProviderID: good.ProviderID, BindingDigest: good.BindingDigest, EvidenceDigest: rrDigest("7")},
		"another approval":        {ProviderID: good.ProviderID, BindingDigest: rrDigest("7"), EvidenceDigest: good.EvidenceDigest},
		"another object":          {ProviderID: "ocid1.vcn.oc1.eu-frankfurt-1.zzzz", BindingDigest: good.BindingDigest, EvidenceDigest: good.EvidenceDigest},
	} {
		e, problems := step(pkg)
		assert.False(t, e.entriesAreEvidenced(&refresolve.Doc{Entries: []refresolve.Entry{en}}), name)
		require.NotEmpty(t, *problems, name)
	}
	e, problems = step()
	assert.False(t, e.entriesAreEvidenced(&refresolve.Doc{Entries: []refresolve.Entry{good}}), "no package at all")
	assert.NotEmpty(t, *problems)
	e, _ = step()
	assert.True(t, e.entriesAreEvidenced(&refresolve.Doc{}), "a document with no entry claims nothing")
}
