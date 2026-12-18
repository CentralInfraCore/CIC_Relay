package hostsign

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func baseRecord() Record {
	return Record{InteractionID: "i", Method: "GET", Host: testHost, PathSHA256: digD, PolicyDigest: digD, ProfileDigest: digD, SigningProfileDigest: digD,
		Intent: RecordIntent{Operation: "observe", ResourceID: resA, BindingDigest: digD}}
}

// TestRecordFormTwoIsAdditive: a record without the query digest has the bytes it had before the member existed; with it the
// digest covers the member, in a fixed position after signed_at.
func TestRecordFormTwoIsAdditive(t *testing.T) {
	r := baseRecord()
	b1, err := RecordBytes(r)
	require.NoError(t, err)
	assert.NotContains(t, string(b1), "query_sha256")
	q := sha([]byte("a=b"))
	r.RecordVersion, r.QuerySHA256 = 2, &q
	b2, err := RecordBytes(r)
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(string(b2), "record_version=2\nquery_sha256="+q+"\n"))
	assert.Equal(t, string(b1)+"record_version=2\nquery_sha256="+q+"\n", string(b2), "form 2 only appends")
	d1, _ := RecordDigest(baseRecord())
	d2, _ := RecordDigest(r)
	assert.NotEqual(t, d1, d2)
	other := sha([]byte("a=c"))
	r.RecordVersion, r.QuerySHA256 = 2, &other
	d3, _ := RecordDigest(r)
	assert.NotEqual(t, d2, d3, "the digest covers the value")
	// with signed_at too: signed_at first, then the query digest
	at := "2026-12-12T10:30:00Z"
	r.SignedAt, r.RecordVersion, r.QuerySHA256 = &at, 2, &q
	b, _ := RecordBytes(r)
	assert.Contains(t, string(b), "signed_at="+at+"\nrecord_version=2\nquery_sha256="+q+"\n")
}

// a form is its version and its member together: half of one is not a record, and no other version is one.
func TestARecordIsItsVersionAndItsMemberTogether(t *testing.T) {
	q := sha([]byte("a=b"))
	r := baseRecord()
	r.QuerySHA256 = &q
	_, err := RecordBytes(r)
	assert.ErrorIs(t, err, ErrBadValue)
	r = baseRecord()
	r.RecordVersion = 2
	_, err = RecordBytes(r)
	assert.ErrorIs(t, err, ErrBadValue)
	r = baseRecord()
	r.RecordVersion, r.QuerySHA256 = 3, &q
	_, err = RecordBytes(r)
	assert.ErrorIs(t, err, ErrBadValue)
	valid := func(v int) Policy {
		p := refPolicy()
		p.RecordVersion = v
		return p
	}
	assert.NoError(t, valid(0).Validate(), "positive control: no version")
	assert.NoError(t, valid(2).Validate(), "positive control: form 2")
	assert.Error(t, valid(3).Validate())
	assert.Error(t, valid(1).Validate())
}

func TestCanonicalQueryIsTheTargetsQuery(t *testing.T) {
	q := map[string]string{"b": "x y", "a": "ocid1.x&y=z", "": ""}
	pr := PrepRequest{Path: "/p", Query: q}
	assert.Equal(t, "/p?"+CanonicalQuery(q), pr.Target())
	assert.Equal(t, "", CanonicalQuery(nil))
	assert.Equal(t, "=&a="+url.QueryEscape("ocid1.x&y=z")+"&b=x+y", CanonicalQuery(q))
	assert.Equal(t, "/p", PrepRequest{Path: "/p"}.Target())
}

func TestEngineWritesTheQueryDigestOnlyUnderTheFlag(t *testing.T) {
	mk := func() map[string]any {
		req := baseReq()
		rq := sub(req, "request")
		rq["path"] = "/20160918/vnicAttachments"
		rq["query"] = map[string]any{"compartmentId": compA, "instanceId": instA}
		req["intent"] = map[string]any{"operation": "observe-attachments", "resource_id": instA, "binding_digest": digD}
		return req
	}
	want := sha([]byte(CanonicalQuery(map[string]string{"compartmentId": compA, "instanceId": instA})))
	flagged := func(c *Config) { c.Policy = collectionPolicy(); c.Policy.RecordVersion = 2 }
	r := newRig(t, flagged)
	resp, _ := r.do(t, mk())
	require.Equal(t, "completed", resp.Outcome)
	rec := r.e.Log().Records()[0]
	require.NotNil(t, rec.QuerySHA256)
	assert.Equal(t, want, *rec.QuerySHA256)
	assert.NotContains(t, string(mustJSON(t, rec)), compA, "the query values are not in the record (the resource id is, as the intent)")
	// a refusal is recorded with the digest of what was asked, too
	req := mk()
	sub(sub(req, "request"), "query")["compartmentId"] = compB
	r2 := newRig(t, flagged)
	resp, _ = r2.do(t, req)
	require.Equal(t, "denied", resp.Outcome)
	rec2 := r2.e.Log().Records()[0]
	require.NotNil(t, rec2.QuerySHA256)
	assert.Equal(t, sha([]byte(CanonicalQuery(map[string]string{"compartmentId": compB, "instanceId": instA}))), *rec2.QuerySHA256)
	// a request with no query under the flag: the digest of the empty query, never absent
	r3 := newRig(t, func(c *Config) { c.Policy.RecordVersion = 2 })
	r3.do(t, baseReq())
	require.NotNil(t, r3.e.Log().Records()[0].QuerySHA256)
	assert.Equal(t, sha([]byte("")), *r3.e.Log().Records()[0].QuerySHA256)
	// without the flag the record is the old form
	r4 := newRig(t, func(c *Config) { c.Policy = collectionPolicy() })
	r4.do(t, mk())
	assert.Nil(t, r4.e.Log().Records()[0].QuerySHA256)
	// the flag changes the policy digest; a policy without it keeps its digest and bytes
	p := collectionPolicy()
	p2 := p
	p2.RecordVersion = 2
	assert.NotEqual(t, p.Digest(), p2.Digest())
	assert.NotContains(t, string(p.Bytes()), "record_version")
}

func TestExpectedQueryIsTheOneTheExecutionSends(t *testing.T) {
	op := OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true,
		QueryKeys: []string{"compartmentId", "instanceId", "kind"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"},
		QueryPin: map[string][]string{"kind": {"primary"}}}
	q, ok := op.ExpectedQuery(instA, compA)
	require.True(t, ok)
	assert.Equal(t, map[string]string{"compartmentId": compA, "instanceId": instA, "kind": "primary"}, q)
	d, ok := op.ExpectedQueryDigest(instA, compA)
	require.True(t, ok)
	assert.Equal(t, sha([]byte(CanonicalQuery(q))), d)
	d2, _ := op.ExpectedQueryDigest(instA, compB)
	assert.NotEqual(t, d, d2, "the scope decides")
	d3, _ := op.ExpectedQueryDigest("ocid1.instance.oc1..zzzz", compA)
	assert.NotEqual(t, d, d3, "the object decides")
	_, ok = op.ExpectedQuery(instA, "")
	assert.False(t, ok, "a scope-bound key with no scope")
	_, ok = op.ExpectedQuery("", compA)
	assert.False(t, ok, "a resource-bound key with no resource")
	plain, ok := refPolicy().Operations["observe"].ExpectedQuery(resA, compA)
	require.True(t, ok)
	assert.Empty(t, plain)
	free := OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/x/{resource_id}", QueryKeys: []string{"limit"}}
	_, ok = free.ExpectedQuery(resA, compA)
	assert.False(t, ok)
	two := op
	two.QueryPin = map[string][]string{"kind": {"primary", "secondary"}}
	_, ok = two.ExpectedQuery(instA, compA)
	assert.False(t, ok, "two pinned values: not determined")
}

// TestAScopeBoundKeyCarriesTheContextsScope: the host enforces the same binding the verifier recomputes.
func TestAScopeBoundKeyCarriesTheContextsScope(t *testing.T) {
	p := collectionPolicy()
	op := p.Operations["observe-attachments"]
	op.QueryBind = map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}
	op.QueryPin = nil
	p.Operations["observe-attachments"] = op
	require.NoError(t, p.Validate())
	ti := TargetIntent{Operation: "observe-attachments", ResourceID: instA, BindingDigest: digD}
	q := map[string]string{"compartmentId": compA, "instanceId": instA}
	path := "/20160918/vnicAttachments"
	assert.Equal(t, "", p.ValidateTargetIn(compA, ti, "GET", testHost, path, q), "positive control")
	assert.Equal(t, CodePolicyPath, p.ValidateTargetIn(compB, ti, "GET", testHost, path, q), "another scope than the context's")
	assert.Equal(t, CodePolicyPath, p.ValidateTargetIn("", ti, "GET", testHost, path, q), "no scope: nothing to bind to")
	assert.Equal(t, CodePolicyPath, p.ValidateTarget(ti, "GET", testHost, path, q), "ValidateTarget has no scope")
	op.QueryBind["compartmentId"] = "tenancy"
	p.Operations["observe-attachments"] = op
	assert.Error(t, p.Validate(), "only resource_id and scope are binds")
	// through the engine: the realization's scope is the one that counts
	mk := func() map[string]any {
		req := baseReq()
		rq := sub(req, "request")
		rq["path"] = path
		rq["query"] = map[string]any{"compartmentId": compA, "instanceId": instA}
		req["intent"] = map[string]any{"operation": "observe-attachments", "resource_id": instA, "binding_digest": digD}
		return req
	}
	good := collectionPolicy()
	good.Operations["observe-attachments"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: path, Collection: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}}
	run := func(scope string) Response {
		r := newRig(t, func(c *Config) {
			c.Policy = good
			c.Realization = &Realization{Host: testHost, BasePath: "/20160918", Scope: scope}
		})
		resp, _ := r.do(t, mk())
		return resp
	}
	assert.Equal(t, "completed", run(compA).Outcome)
	denied := run(compB)
	require.NotNil(t, denied.Denial)
	assert.Equal(t, CodePolicyPath, denied.Denial.Code)
}
