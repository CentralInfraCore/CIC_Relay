package resolutionjudge

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
)

const (
	drOp      = "delete-vcn"
	drPath    = "/20160918/vcns/{id}"
	drBinding = "sha256:7777777777777777777777777777777777777777777777777777777777777777"
	drApp     = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	drDec     = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	drTarget  = "delete-vcn|delete@comp-1/vcn-main/ocid1.vcn.x"
)

// deleteRecord is the host's record of the DELETE the delete Approval authorised, answered with status.
func deleteRecord(status *int) hostsign.Record {
	a, d := drApp, drDec
	return hostsign.Record{InteractionID: "i-1", Seq: 4, Decision: "allowed", Method: "DELETE", Host: "h", PathSHA256: sha([]byte("/20160918/vcns/ocid1.vcn.x")),
		Status: status, PolicyDigest: sha([]byte("p")), ProfileDigest: sha([]byte("q")), SigningProfileDigest: sha([]byte("s")),
		Intent: hostsign.RecordIntent{Operation: drOp, ResourceID: "ocid1.vcn.x", BindingDigest: drBinding, ApprovalDigest: &a, DecisionDigest: &d}}
}

func intp(i int) *int { return &i }

func drJudge(known bool) DeleteRequestJudge {
	return DeleteRequestJudge{Operation: drOp, PathTemplate: drPath, Placeholder: "{id}", BindingDigest: drBinding, AcceptedStatuses: []int{202, 204}, RefusedStatuses: []int{409, 412}, Known: func(string) bool { return known }}
}

func drDecision(outcome string) *approval.ResolutionDecision {
	return &approval.ResolutionDecision{UncertainApprovalDigest: drApp, UncertainDecisionDigest: drDec, Target: drTarget, Outcome: outcome}
}

func drEvidence(t *testing.T, r hostsign.Record) []byte {
	t.Helper()
	b, err := AssembleDeleteRequest(r)
	require.NoError(t, err)
	return b
}

// The host's own record of the request decides: a 2xx answer is an accepted delete, a definite 4xx answer a refused one.
func TestTheRecordOfTheRequestDecidesWhatBecameOfIt(t *testing.T) {
	j := drJudge(true)
	assert.NoError(t, j.Judge(drDecision("EFFECTED"), drEvidence(t, deleteRecord(intp(202)))))
	assert.NoError(t, j.Judge(drDecision("EFFECTED"), drEvidence(t, deleteRecord(intp(204)))))
	assert.NoError(t, j.Judge(drDecision("NOT_EFFECTED"), drEvidence(t, deleteRecord(intp(412)))))
	assert.NoError(t, j.Judge(drDecision("NOT_EFFECTED"), drEvidence(t, deleteRecord(intp(409)))))
	dg, err := DeleteRequestDigest(drEvidence(t, deleteRecord(intp(202))))
	require.NoError(t, err)
	assert.Contains(t, dg, "sha256:")
}

// What is not decided: an answer that does not say, an answer of the other kind, and every record that is not this request's.
func TestNothingIsDecidedWithoutTheRecordOfThisRequest(t *testing.T) {
	j := drJudge(true)
	refuses := func(label, outcome string, r hostsign.Record) {
		t.Helper()
		err := j.Judge(drDecision(outcome), drEvidence(t, r))
		require.Error(t, err, label)
		assert.ErrorIs(t, err, ErrEvidence, label)
	}
	refuses("no status", "EFFECTED", deleteRecord(nil))
	for _, st := range []int{200 - 1, 300, 302, 408, 429, 500, 503} {
		refuses("not accepted", "EFFECTED", deleteRecord(intp(st)))
	}
	for _, st := range []int{200, 202, 408, 429, 500, 503, 302} {
		refuses("not refused", "NOT_EFFECTED", deleteRecord(intp(st)))
	}
	refuses("unknown outcome", "RESOLVED", deleteRecord(intp(202)))
	mut := map[string]func(*hostsign.Record){
		"denied":            func(r *hostsign.Record) { r.Decision = "denied" },
		"another method":    func(r *hostsign.Record) { r.Method = "PUT" },
		"another path":      func(r *hostsign.Record) { r.PathSHA256 = sha([]byte("/20160918/vcns/other")) },
		"a body":            func(r *hostsign.Record) { b := sha([]byte("{}")); r.RequestBodySHA256 = &b },
		"another operation": func(r *hostsign.Record) { r.Intent.Operation = "other" },
		"another object":    func(r *hostsign.Record) { r.Intent.ResourceID = "ocid1.vcn.y" },
		"another binding":   func(r *hostsign.Record) { r.Intent.BindingDigest = sha([]byte("b")) },
		"another approval":  func(r *hostsign.Record) { x := sha([]byte("x")); r.Intent.ApprovalDigest = &x },
		"another decision":  func(r *hostsign.Record) { x := sha([]byte("x")); r.Intent.DecisionDigest = &x },
		"no write link":     func(r *hostsign.Record) { r.Intent.ApprovalDigest, r.Intent.DecisionDigest = nil, nil },
	}
	for label, f := range mut {
		r := deleteRecord(intp(202))
		f(&r)
		refuses(label, "EFFECTED", r)
	}
	// a record the host's log does not hold
	assert.Error(t, drJudge(false).Judge(drDecision("EFFECTED"), drEvidence(t, deleteRecord(intp(202)))))
	// a target that is not a delete of the pinned operation
	for _, tg := range []string{"other|delete@comp-1/vcn-main/ocid1.vcn.x", "delete-vcn|create@comp-1/vcn-main", "delete-vcn|delete@comp-1/vcn-main/"} {
		d := drDecision("EFFECTED")
		d.Target = tg
		assert.Error(t, j.Judge(d, drEvidence(t, deleteRecord(intp(202)))), tg)
	}
	// a judge that was not set decides nothing
	assert.Error(t, DeleteRequestJudge{}.Judge(drDecision("EFFECTED"), drEvidence(t, deleteRecord(intp(202)))))
}

// The evidence is a document of one shape: a listing, another kind, extra members or trailing data are not the record of a request.
func TestOnlyTheRecordOfARequestIsEvidenceOfIt(t *testing.T) {
	j := drJudge(true)
	good := drEvidence(t, deleteRecord(intp(202)))
	var m map[string]any
	require.NoError(t, json.Unmarshal(good, &m))
	bad := map[string][]byte{"not a document": []byte("absent"), "trailing data": append(append([]byte{}, good...), []byte(" {}")...)}
	m["kind"] = "CICResolutionReadV1"
	bad["another kind"], _ = json.Marshal(m)
	m["kind"] = DeleteRequestKind
	m["listing"] = []any{}
	bad["an extra member"], _ = json.Marshal(m)
	for label, b := range bad {
		assert.Error(t, j.Judge(drDecision("EFFECTED"), b), label)
		_, err := DeleteRequestDigest(b)
		assert.Error(t, err, label)
	}
	assert.NoError(t, j.Judge(drDecision("EFFECTED"), good))
}

// Which answers are an acceptance and a refusal is the pinned operation's semantics: the same status in another class decides nothing,
// and a judge with no pins decides nothing.
func TestOnlyTheOperationsPinnedAnswersDecide(t *testing.T) {
	j := drJudge(true)
	for _, st := range []int{200, 201, 203} {
		assert.Error(t, j.Judge(drDecision("EFFECTED"), drEvidence(t, deleteRecord(intp(st)))), "a 2xx the operation does not pin is no acceptance: %d", st)
	}
	for _, st := range []int{400, 401, 403, 404, 410} {
		assert.Error(t, j.Judge(drDecision("NOT_EFFECTED"), drEvidence(t, deleteRecord(intp(st)))), "a 4xx the operation does not pin is no refusal: %d", st)
	}
	assert.Error(t, j.Judge(drDecision("EFFECTED"), drEvidence(t, deleteRecord(intp(409)))), "a refusal is not an acceptance")
	assert.Error(t, j.Judge(drDecision("NOT_EFFECTED"), drEvidence(t, deleteRecord(intp(202)))), "an acceptance is not a refusal")
	j.AcceptedStatuses = nil
	assert.Error(t, j.Judge(drDecision("EFFECTED"), drEvidence(t, deleteRecord(intp(202)))))
}
