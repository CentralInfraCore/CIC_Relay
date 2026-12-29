package resolutionjudge

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

// extDec is the ending of the binding of delID under vcn-main in scope-1.
func extDec(min uint64) *approval.ExternalAbsenceDecision {
	return &approval.ExternalAbsenceDecision{Operation: "create-vcn", ScopeID: "scope-1", LogicalTarget: "vcn-main", ResourceID: delID, Class: approval.AbsenceConfirmed, MinObservations: min}
}

// extReads are a read that lists the object and two later reads, each with its own interaction record, in the host's order.
func extReads() (present, gone1, gone2 *read) {
	present, gone1, gone2 = newRead(`[`+elem(delID, "AVAILABLE")+`]`), newRead(`[]`), newRead(`[`+elem(delID, "TERMINATED")+`]`)
	present.rec.InteractionID, gone1.rec.InteractionID, gone2.rec.InteractionID = "i-10", "i-11", "i-12"
	return
}

func extEvidence(t *testing.T, present *read, gone ...*read) []byte {
	var obs [][]byte
	for _, r := range gone {
		obs = append(obs, r.evidence(t))
	}
	out, err := AssembleExternalAbsence(present.evidence(t), obs...)
	require.NoError(t, err)
	return out
}

// A binding is ended on a whole listing that showed the object and the later whole listings that show it gone: with every control that the
// same input minus one defect is refused.
func TestAnExternalAbsenceIsShownByAListedObjectAndTheLaterListingsThatLackIt(t *testing.T) {
	present, gone1, gone2 := extReads()
	jg := absenceJudge(t, present, gone1, gone2)
	require.NoError(t, jg.JudgeExternalAbsence(extDec(1), extEvidence(t, present, gone1)), "positive control")
	require.NoError(t, jg.JudgeExternalAbsence(extDec(2), extEvidence(t, present, gone1, gone2)), "a gone object may still be listed as terminated")
	recs, err := ExternalAbsenceRecords(extEvidence(t, present, gone1, gone2))
	require.NoError(t, err)
	assert.Len(t, recs, 3)

	// not enough reads, a repeated read, no read that lists the object, an object that is still there, an object that is going
	assert.ErrorContains(t, jg.JudgeExternalAbsence(extDec(2), extEvidence(t, present, gone1)), "needs 2")
	assert.ErrorContains(t, jg.JudgeExternalAbsence(extDec(2), extEvidence(t, present, gone1, gone1)), "repeats")
	assert.ErrorContains(t, jg.JudgeExternalAbsence(extDec(1), extEvidence(t, gone1, gone2)), "does not show the object listed")
	still := newRead(`[` + elem(delID, "AVAILABLE") + `]`)
	still.rec.InteractionID = "i-13"
	assert.ErrorContains(t, absenceJudge(t, present, still).JudgeExternalAbsence(extDec(1), extEvidence(t, present, still)), "PRESENT")
	going := newRead(`[` + elem(delID, "TERMINATING") + `]`)
	going.rec.InteractionID = "i-14"
	assert.ErrorContains(t, absenceJudge(t, present, going).JudgeExternalAbsence(extDec(1), extEvidence(t, present, going)), ClassInProgress)
	assert.Error(t, jg.JudgeExternalAbsence(extDec(1), []byte(`{"kind":"x"}`)))
	assert.Error(t, jg.JudgeExternalAbsence(extDec(1), []byte(`{"kind":"`+ExternalAbsenceKind+`"}`)), "no read that lists the object")
	assert.Error(t, jg.JudgeExternalAbsence(nil, extEvidence(t, present, gone1)))
}

// The object is the one the Decision names, in the scope and under the name it names, and nothing else stands for it.
func TestAnExternalAbsenceIsOfTheObjectTheDecisionNamesAndOfNoOther(t *testing.T) {
	present, gone1, _ := extReads()
	jg := absenceJudge(t, present, gone1)
	ev := extEvidence(t, present, gone1)
	otherObject := extDec(1)
	otherObject.ResourceID = "ocid1.vcn.oc1..bbbb" // never listed: the first read does not show it
	assert.ErrorContains(t, jg.JudgeExternalAbsence(otherObject, ev), "does not show the object listed")
	otherName := extDec(1)
	otherName.LogicalTarget = "vcn-other"
	assert.Error(t, jg.JudgeExternalAbsence(otherName, ev))
	otherScope := extDec(1)
	otherScope.ScopeID = "scope-2"
	assert.Error(t, jg.JudgeExternalAbsence(otherScope, ev))
	notConfirmed := extDec(1)
	notConfirmed.Class = ClassPresent
	assert.ErrorContains(t, jg.JudgeExternalAbsence(notConfirmed, ev), "only")
	// the object gone while another one stands under the same name: the listing shows the other object, and the first object is absent from it
	other := newRead(`[` + elem("ocid1.vcn.oc1..zzzz", "AVAILABLE") + `]`)
	other.rec.InteractionID = "i-15"
	require.NoError(t, absenceJudge(t, present, other).JudgeExternalAbsence(extDec(1), extEvidence(t, present, other)),
		"the object named is gone; whether the other is bound to the target is the ledger's, not the judge's")
}

// A read that is not the host's whole, ordered, scoped listing shows nothing: it is never absence, whichever of the two parts it is.
func TestAnExternalAbsenceNeedsEveryReadToBeTheHostsWholeAndOrderedListing(t *testing.T) {
	mutate := map[string]func(r *read){
		"a denied read":      func(r *read) { r.rec.Decision = "denied" },
		"answered 404":       func(r *read) { s := 404; r.rec.Status = &s },
		"another operation":  func(r *read) { r.rec.Intent.Operation = "list-subnets" },
		"another scope":      func(r *read) { r.scope = "scope-2"; r.seal() },
		"another name":       func(r *read) { r.name = "other"; r.seal() },
		"the paging present": func(r *read) { r.headers = map[string][]string{"Opc-Next-Page": {"x"}}; r.seal() },
		"not form 3":         func(r *read) { r.rec.RecordVersion = hostsign.RecordFormQuery },
		"headers of a body":  func(r *read) { r.hdoc = []byte(`{}`) },
	}
	for name, m := range mutate {
		present, gone1, _ := extReads()
		m(gone1)
		gone1.rec.InteractionID = "i-11"
		assert.Error(t, absenceJudge(t, present, gone1).JudgeExternalAbsence(extDec(1), extEvidence(t, present, gone1)), "the later read: "+name)
		present, gone1, _ = extReads()
		m(present)
		present.rec.InteractionID = "i-10"
		assert.Error(t, absenceJudge(t, present, gone1).JudgeExternalAbsence(extDec(1), extEvidence(t, present, gone1)), "the first read: "+name)
	}
	present, gone1, _ := extReads()
	good := absenceJudge(t, present, gone1)
	ev := extEvidence(t, present, gone1)
	unknown := good
	unknown.Known = func(string) bool { return false }
	assert.ErrorContains(t, unknown.JudgeExternalAbsence(extDec(1), ev), "not shown to be its own")
	noOrder := good
	noOrder.SeqOf = nil
	assert.ErrorContains(t, noOrder.JudgeExternalAbsence(extDec(1), ev), "order")
	// the read that shows it gone is not after the one that listed it
	reverse := absenceJudge(t, gone1, present)
	assert.ErrorContains(t, reverse.JudgeExternalAbsence(extDec(1), ev), "not after")
	// a judge that is not pinned shows nothing
	assert.ErrorContains(t, AbsenceJudge{}.JudgeExternalAbsence(extDec(1), ev), "not set")
}

// The order of the reads is strict: a read made at the same position as the one that listed the object is not after it, and one position later is.
func TestAnExternalAbsenceNeedsEachLaterReadStrictlyAfterTheListingOne(t *testing.T) {
	present, gone1, _ := extReads()
	ev := extEvidence(t, present, gone1)
	pd, err := hostsign.RecordDigest(present.rec)
	require.NoError(t, err)
	gd, err := hostsign.RecordDigest(gone1.rec)
	require.NoError(t, err)
	judgeAt := func(p, g int) AbsenceJudge {
		jg := absenceJudge(t, present, gone1)
		jg.SeqOf = func(d string) (int, bool) {
			switch d {
			case pd:
				return p, true
			case gd:
				return g, true
			}
			return 0, false
		}
		return jg
	}
	assert.ErrorContains(t, judgeAt(5, 5).JudgeExternalAbsence(extDec(1), ev), "not after", "the same position")
	assert.ErrorContains(t, judgeAt(5, 4).JudgeExternalAbsence(extDec(1), ev), "not after", "an earlier position")
	assert.NoError(t, judgeAt(5, 6).JudgeExternalAbsence(extDec(1), ev), "one position later")
}
