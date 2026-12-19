package o1verify

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

const (
	rqInst  = "ocid1.instance.oc1.eu-frankfurt-1.aaaa"
	rqCompA = "ocid1.compartment.oc1..aaaa"
	rqCompB = "ocid1.compartment.oc1..bbbb"
)

// rqOp lists the attachments of the requested instance in the context's scope: both query values come from the execution.
func rqOp() hostsign.OperationPolicy {
	return hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}}
}

func rqDigest(q map[string]string) string { return sha([]byte(hostsign.CanonicalQuery(q))) }

func formTwo(q any) map[string]any {
	return map[string]any{"record_version": json.Number("2"), "query_sha256": q}
}

// TestRecordQueryReasonBindsTheQueryToThisExecution: the record's query digest must be the digest of the query THIS execution's
// request determines (the requested object and the context's scope), not any query the operation could allow.
func TestRecordQueryReasonBindsTheQueryToThisExecution(t *testing.T) {
	p := hostsign.Policy{RecordVersion: 2}
	good := rqDigest(map[string]string{"compartmentId": rqCompA, "instanceId": rqInst})
	assert.Equal(t, "", RecordQueryReason(p, rqOp(), rqInst, rqCompA, formTwo(good)), "positive control")
	for name, c := range map[string]struct {
		res, scope string
		rec        map[string]any
	}{
		"the query of another instance":         {rqInst, rqCompA, formTwo(rqDigest(map[string]string{"compartmentId": rqCompA, "instanceId": "ocid1.instance.oc1..zzzz"}))},
		"the query of another scope":            {rqInst, rqCompA, formTwo(rqDigest(map[string]string{"compartmentId": rqCompB, "instanceId": rqInst}))},
		"a wider query":                         {rqInst, rqCompA, formTwo(rqDigest(map[string]string{"compartmentId": rqCompA}))},
		"an extra key":                          {rqInst, rqCompA, formTwo(rqDigest(map[string]string{"compartmentId": rqCompA, "instanceId": rqInst, "limit": "1"}))},
		"the record of another execution":       {"ocid1.instance.oc1..zzzz", rqCompA, formTwo(good)},
		"the record of another scope's run":     {rqInst, rqCompB, formTwo(good)},
		"the empty query":                       {rqInst, rqCompA, formTwo(sha([]byte("")))},
		"no digest":                             {rqInst, rqCompA, map[string]any{"record_version": json.Number("2")}},
		"no version":                            {rqInst, rqCompA, map[string]any{"query_sha256": good}},
		"another version":                       {rqInst, rqCompA, map[string]any{"record_version": json.Number("3"), "query_sha256": good}},
		"a version that is text":                {rqInst, rqCompA, map[string]any{"record_version": "2", "query_sha256": good}},
		"a digest that is not a digest":         {rqInst, rqCompA, formTwo("x")},
		"a digest that is not text":             {rqInst, rqCompA, formTwo(json.Number("1"))},
		"a form 1 record under a form 2 policy": {rqInst, rqCompA, map[string]any{}},
		"no scope to bind to":                   {rqInst, "", formTwo(good)},
	} {
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, rqOp(), c.res, c.scope, c.rec), name)
	}
	t.Run("a pinned key takes its one pinned value", func(t *testing.T) {
		op := rqOp()
		delete(op.QueryBind, "compartmentId")
		op.QueryPin = map[string][]string{"compartmentId": {rqCompA}}
		assert.Equal(t, "", RecordQueryReason(p, op, rqInst, rqCompB, formTwo(good)), "the pin, not the scope, decides")
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, op, rqInst, rqCompB, formTwo(rqDigest(map[string]string{"compartmentId": rqCompB, "instanceId": rqInst}))))
	})
	t.Run("a query the execution does not determine is not checkable", func(t *testing.T) {
		two := rqOp()
		delete(two.QueryBind, "compartmentId")
		two.QueryPin = map[string][]string{"compartmentId": {rqCompA, rqCompB}}
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, two, rqInst, rqCompA, formTwo(good)), "two pinned values: the choice is not recoverable")
		free := hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/x/{resource_id}", QueryKeys: []string{"limit"}}
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, free, rqInst, rqCompA, formTwo(rqDigest(map[string]string{"limit": "1"}))))
	})
	t.Run("an operation with no query keys sends the empty query", func(t *testing.T) {
		plain := hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/x/{resource_id}"}
		assert.Equal(t, "", RecordQueryReason(p, plain, rqInst, rqCompA, formTwo(sha([]byte("")))))
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(p, plain, rqInst, rqCompA, formTwo(good)))
	})
	t.Run("a form 1 policy: neither member may be there", func(t *testing.T) {
		old := hostsign.Policy{}
		assert.Equal(t, "", RecordQueryReason(old, rqOp(), rqInst, rqCompA, map[string]any{}))
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(old, rqOp(), rqInst, rqCompA, formTwo(good)))
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(old, rqOp(), rqInst, rqCompA, map[string]any{"record_version": json.Number("2")}))
		assert.Equal(t, ReasonQueryMismatch, RecordQueryReason(old, rqOp(), rqInst, rqCompA, map[string]any{"query_sha256": good}))
	})
}

// TestInteractionsDigestCoversTheRecordForm: a record without the members digests as before; with them the list digest covers
// the version and the value; one member without the other is not a record.
func TestInteractionsDigestCoversTheRecordForm(t *testing.T) {
	mk := func(version, q any) (string, error) {
		r := map[string]any{"seq": json.Number("0"), "intent": map[string]any{"operation": "observe", "resource_id": "r", "binding_digest": "sha256:"}}
		if version != nil {
			r["record_version"] = version
		}
		if q != nil {
			r["query_sha256"] = q
		}
		return InteractionsDigest([]map[string]any{r})
	}
	none, err := mk(nil, nil)
	require.NoError(t, err)
	assert.Equal(t, "sha256:a687c517f1a0b81acf3503852d63bc1ff9ab84d9e3212ee517f4d2b03ece98b5", none, "a record of form 1 digests as it always did")
	a, err := mk(json.Number("2"), sha([]byte("a=b")))
	require.NoError(t, err)
	b, _ := mk(json.Number("2"), sha([]byte("a=c")))
	assert.NotEqual(t, none, a)
	assert.NotEqual(t, a, b)
	for name, c := range map[string][2]any{
		"the query alone":           {nil, sha([]byte("a=b"))},
		"the version alone":         {json.Number("2"), nil},
		"another version":           {json.Number("1"), sha([]byte("a=b"))},
		"a query that is no digest": {json.Number("2"), "a=b"},
		"a query that is no text":   {json.Number("2"), json.Number("1")},
	} {
		_, err := mk(c[0], c[1])
		assert.Error(t, err, name)
	}
}

// TestTheVerifierAndTheHostDigestAFormTwoRecordAlike: the two implementations of the list digest (the host's, over its record,
// and the verifier's, over the record's JSON) agree on a record of form 1, form 2 and form 2 with signed_at.
func TestTheVerifierAndTheHostDigestAFormTwoRecordAlike(t *testing.T) {
	q := sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": rqCompA, "instanceId": rqInst})))
	at := "2026-12-12T10:30:00Z"
	status, rb := 200, sha([]byte("{}"))
	for name, mut := range map[string]func(*hostsign.Record){
		"form 1":               func(r *hostsign.Record) {},
		"form 2":               func(r *hostsign.Record) { r.RecordVersion, r.QuerySHA256 = 2, &q },
		"form 2 and signed_at": func(r *hostsign.Record) { r.RecordVersion, r.QuerySHA256, r.SignedAt = 2, &q, &at },
	} {
		r := hostsign.Record{InteractionID: "i-0001", Seq: 0, Decision: "allowed", Method: "GET", Host: "h.example", PathSHA256: sha([]byte("/p")),
			Status: &status, ResponseBodySHA256: &rb, PolicyDigest: sha([]byte("p")), ProfileDigest: sha([]byte("q")), SigningProfileDigest: sha([]byte("s")),
			Intent: hostsign.RecordIntent{Operation: "o", ResourceID: rqInst, BindingDigest: sha([]byte("b"))}}
		mut(&r)
		want, err := hostsign.InteractionsDigest([]hostsign.Record{r})
		require.NoError(t, err, name)
		raw, err := json.Marshal(r)
		require.NoError(t, err)
		doc, ok := document(raw)
		require.True(t, ok)
		got, err := InteractionsDigest([]map[string]any{doc})
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
}

func TestTheWriteLinkIsPartOfTheRecordDigestWhenItIsThere(t *testing.T) {
	rec := func(mut func(intent map[string]any)) (string, error) {
		r := map[string]any{"seq": json.Number("0"), "intent": map[string]any{"operation": "o", "resource_id": "r", "binding_digest": "sha256:"}}
		mut(r["intent"].(map[string]any))
		return InteractionsDigest([]map[string]any{r})
	}
	a, d := "sha256:"+strings.Repeat("ab", 32), "sha256:"+strings.Repeat("12", 32)
	plain, err := rec(func(map[string]any) {})
	require.NoError(t, err)
	linked, err := rec(func(i map[string]any) { i["approval_digest"], i["decision_digest"] = a, d })
	require.NoError(t, err)
	assert.NotEqual(t, plain, linked)
	other, _ := rec(func(i map[string]any) { i["approval_digest"], i["decision_digest"] = d, d })
	assert.NotEqual(t, linked, other, "the digest covers the Approval digest")
	other, _ = rec(func(i map[string]any) { i["approval_digest"], i["decision_digest"] = a, a })
	assert.NotEqual(t, linked, other, "and the Decision digest")
	for name, mut := range map[string]func(map[string]any){
		"approval only": func(i map[string]any) { i["approval_digest"] = a },
		"decision only": func(i map[string]any) { i["decision_digest"] = d },
		"not a digest":  func(i map[string]any) { i["approval_digest"], i["decision_digest"] = "x", d },
	} {
		_, err := rec(mut)
		assert.Error(t, err, name)
	}
}
