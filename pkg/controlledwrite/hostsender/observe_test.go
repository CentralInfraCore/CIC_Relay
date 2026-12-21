package hostsender_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/hostsign/ociprofile"
)

// observeRig is the rig of the writes with one more operation: a collection read whose answer the operator's policy retains, and the
// record form that names the response headers of it.
func observeRig(t *testing.T, status int) *rig {
	t.Helper()
	r := &rig{sg: &fakeSigner{}, d: &fakeDoer{status: status}}
	p := policy()
	p.Operations["read-synthetic"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/synthetic/things", Collection: true, RetainResponse: true}
	p.RecordVersion, p.RecordWriteLink = hostsign.RecordFormHeaders, false
	p.RecordResponseHeaders = []string{"etag", "opc-request-id"}
	e, err := hostsign.NewEngine(hostsign.Config{
		Policy: p, Profiles: []hostsign.Profile{ociprofile.New()},
		Keys: func(ref string) (hostsign.Key, bool) {
			return hostsign.Key{Signer: r.sg, KeyID: "ten/usr/fp"}, ref == keyRef
		},
		Egress:        func(m, h string, port int, path string) bool { return h == host && port == 443 },
		Doer:          r.d,
		Now:           func() time.Time { return time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC) },
		ProfileDigest: digest, Realization: &hostsign.Realization{Host: host, BasePath: "/synthetic", Document: []byte(`{"realization":"synthetic"}`)},
		Log: hostsign.NewLog(),
		Evidence: func(ctx context.Context) (hostsign.Collector, bool) {
			bag, ok := evidencestore.BagFrom(ctx)
			if !ok {
				return nil, false
			}
			return bag, true
		},
	})
	require.NoError(t, err)
	r.e = e
	r.s = &hostsender.Sender{Engine: e, Host: host, SigningProfile: profile, KeyRef: keyRef}
	return r
}

func readReq() hostsender.ObserveRequest {
	return hostsender.ObserveRequest{Operation: "read-synthetic", Path: "/synthetic/things", ResourceID: "vcn-main", BindingDigest: digest}
}

// A read goes through the same engine as every write: signed by the host, recorded by the host, and what it leaves is the host's own
// record with the exact bytes the record digests: the body, and the response-headers document.
func TestAnObservationIsAReadOfTheHostWithItsOwnRecord(t *testing.T) {
	r := observeRig(t, 200)
	o, err := r.s.Observe(context.Background(), readReq())
	require.NoError(t, err)
	require.Len(t, r.d.seen, 1)
	assert.Equal(t, "GET", r.d.seen[0].Method)
	assert.NotEmpty(t, r.d.seen[0].Header.Get("Authorization"), "the host signed the read")
	assert.Equal(t, 1, r.sg.calls)
	require.Len(t, r.e.Log().Records(), 1)
	want, derr := hostsign.RecordDigest(r.e.Log().Records()[0])
	require.NoError(t, derr)
	assert.Equal(t, want, o.Digest, "the observation names the host's own record")
	assert.Equal(t, "allowed", o.Record.Decision)
	assert.Equal(t, `{}`, string(o.Body))
	require.NotNil(t, o.Record.ResponseBodySHA256)
	assert.NotEmpty(t, o.HeadersDoc, "the document of the response headers the record digests is kept beside the record")
	require.NotNil(t, o.Record.ResponseHeadersSHA256)
	assert.Equal(t, *o.Record.ResponseHeadersSHA256, evidencestore.Digest(o.HeadersDoc), "it is exactly the document the record digests, not another retained object")
	assert.Contains(t, string(o.HeadersDoc), "etag")
	assert.NotEmpty(t, o.Objects)
	assert.Contains(t, o.Objects, o.HeadersDoc)
	assert.Contains(t, o.Objects, o.Body, "the body is among what the retention kept")
}

// What is not a completed read is an error that names what the engine did, and nothing is left as an observation.
func TestAnObservationThatDidNotCompleteIsAnError(t *testing.T) {
	var se *hostsender.Error
	_, err := (*hostsender.Sender)(nil).Observe(context.Background(), readReq())
	assert.Error(t, err, "no sender")
	_, err = (&hostsender.Sender{}).Observe(context.Background(), readReq())
	assert.Error(t, err, "no engine")

	r := observeRig(t, 200)
	q := readReq()
	q.Operation = "drop"
	_, err = r.s.Observe(context.Background(), q)
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "denied", se.Outcome)
	assert.Equal(t, hostsign.CodePolicyTarget, se.Code)
	assert.NotEmpty(t, se.Interaction, "a refusal names the record that shows it")
	assert.Empty(t, r.d.seen, "nothing was sent")

	r = observeRig(t, 200)
	q = readReq()
	q.BindingDigest = "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000"
	_, err = r.s.Observe(context.Background(), q)
	require.ErrorAs(t, err, &se)
	assert.Equal(t, hostsign.CodePolicyBinding, se.Code)

	r = observeRig(t, 200)
	r.d.err = errors.New("reset")
	_, err = r.s.Observe(context.Background(), readReq())
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "failed", se.Outcome)
	assert.NotEmpty(t, se.Interaction)

	r = observeRig(t, 200)
	r.s.KeyRef = "NOT A KEY REF"
	_, err = r.s.Observe(context.Background(), readReq())
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "invalid", se.Outcome)
	assert.Equal(t, hostsign.CodeRequestInvalid, se.Code)
	assert.Empty(t, r.d.seen)
}

// A send without a body carries no body: not an empty one, which the engine would record as the digest of nothing.
func TestASendWithoutABodyCarriesNone(t *testing.T) {
	r := newRig(t, 200)
	q := updateReq()
	q.Body = nil
	_, err := r.s.Send(context.Background(), q)
	require.NoError(t, err)
	require.Len(t, r.e.Log().Records(), 1)
	assert.Nil(t, r.e.Log().Records()[0].RequestBodySHA256, "no body, no body digest")
	assert.Equal(t, "", r.d.bodies[0])

	r2 := newRig(t, 200)
	_, err = r2.s.Send(context.Background(), updateReq())
	require.NoError(t, err)
	require.NotNil(t, r2.e.Log().Records()[0].RequestBodySHA256, "a body has its digest in the record")
}
