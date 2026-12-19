package hostsender_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/hostsender"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/hostsign/ociprofile"
)

const (
	host    = "iaas.eu-frankfurt-1.oraclecloud.com"
	digest  = "sha256:7777777777777777777777777777777777777777777777777777777777777777"
	keyRef  = "oci/default"
	profile = "http-signature:oci:draft-cavage@1"
)

type fakeSigner struct {
	calls int
	// err, when set, is what signing fails with: the engine admitted the request and stopped before the transport.
	err error
}

func (s *fakeSigner) Sign(context.Context, []byte) (string, error) {
	s.calls++
	if s.err != nil {
		return "", s.err
	}
	return "c2ln", nil
}

// fakeDoer answers every request with status and records what it was asked.
type fakeDoer struct {
	mu     sync.Mutex
	status int
	err    error
	seen   []*http.Request
	bodies []string
}

func (d *fakeDoer) Do(r *http.Request) (*http.Response, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	d.seen = append(d.seen, r)
	d.bodies = append(d.bodies, string(b))
	if d.err != nil {
		return nil, d.err
	}
	return &http.Response{StatusCode: d.status, Header: http.Header{"Etag": {"etag-9"}, "Opc-Request-Id": {"opc-9"}}, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
}

type rig struct {
	s  *hostsender.Sender
	sg *fakeSigner
	d  *fakeDoer
	e  *hostsign.Engine
}

func policy() hostsign.Policy {
	return hostsign.Policy{
		Hosts: []string{host},
		Operations: map[string]hostsign.OperationPolicy{
			"update-synthetic": {Methods: []string{"PUT"}, PathTemplate: synthetic.PathTemplate},
			"create-synthetic": {Methods: []string{"POST"}, PathTemplate: "/synthetic/things", Collection: true},
		},
		Bindings:                map[string]string{synthetic.ResourceID: digest, "vcn-main": digest},
		ResponseHeaderAllowlist: []string{"etag", "opc-request-id"},
		Limits:                  hostsign.Limits{TimeoutMS: 2000, MaxRequestBytes: 4096, MaxResponseBytes: 4096},
		RecordVersion:           hostsign.RecordFormQuery, RecordWriteLink: true,
	}
}

func newRig(t *testing.T, status int) *rig {
	t.Helper()
	r := &rig{sg: &fakeSigner{}, d: &fakeDoer{status: status}}
	e, err := hostsign.NewEngine(hostsign.Config{
		Policy: policy(), Profiles: []hostsign.Profile{ociprofile.New()},
		Keys: func(ref string) (hostsign.Key, bool) {
			return hostsign.Key{Signer: r.sg, KeyID: "ten/usr/fp"}, ref == keyRef
		},
		Egress:        func(m, h string, p int, path string) bool { return h == host && p == 443 },
		Doer:          r.d,
		Now:           func() time.Time { return time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC) },
		ProfileDigest: digest, Realization: &hostsign.Realization{Host: host, BasePath: "/synthetic"},
		Log: hostsign.NewLog(),
	})
	require.NoError(t, err)
	r.e = e
	r.s = &hostsender.Sender{Engine: e, Host: host, SigningProfile: profile, KeyRef: keyRef}
	return r
}

func updateReq() controlledwrite.SendRequest {
	return controlledwrite.SendRequest{Method: "PUT", Path: strings.Replace(synthetic.PathTemplate, controlledwrite.ResourcePlaceholder, synthetic.ResourceID, 1),
		Headers: map[string]string{"if-match": "etag-1", "content-type": "application/json"}, Body: []byte(`{"labels":{}}`),
		Intent: controlledwrite.SendIntent{Operation: "update-synthetic", ResourceID: synthetic.ResourceID, BindingDigest: digest, ApprovalDigest: linkA, DecisionDigest: linkD}}
}

func TestUpdateAndCreateGoThroughTheEngine(t *testing.T) {
	r := newRig(t, 200)
	res, err := r.s.Send(context.Background(), updateReq())
	require.NoError(t, err)
	hostDigest, derr := hostsign.RecordDigest(r.e.Log().Records()[0])
	require.NoError(t, derr)
	assert.Equal(t, controlledwrite.SendResult{InteractionDigest: hostDigest, Status: 200, ETag: "etag-9", OpcRequestID: "opc-9"}, res,
		"the result names the host's own record of this send")
	require.Len(t, r.d.seen, 1)
	got := r.d.seen[0]
	assert.Equal(t, "PUT", got.Method)
	assert.Equal(t, "etag-1", got.Header.Get("If-Match"))
	assert.NotEmpty(t, got.Header.Get("Authorization"), "the host signed it")
	assert.Equal(t, `{"labels":{}}`, r.d.bodies[0])
	assert.Equal(t, 1, r.sg.calls)
	require.Len(t, r.e.Log().Records(), 1, "one interaction record, written by the engine")
	assert.Equal(t, "allowed", r.e.Log().Records()[0].Decision)

	c := controlledwrite.SendRequest{Method: "POST", Path: "/synthetic/things", Headers: map[string]string{"content-type": "application/json"}, Body: []byte(`{"a":1}`),
		Intent: controlledwrite.SendIntent{Operation: "create-synthetic", ResourceID: "vcn-main", BindingDigest: digest, ApprovalDigest: linkA, DecisionDigest: linkD}}
	res, err = r.s.Send(context.Background(), c)
	require.NoError(t, err)
	assert.Equal(t, 200, res.Status)
	assert.Equal(t, "POST", r.d.seen[1].Method)
}

// TestTheEnginesRefusalsAreNotBypassed: every check of the engine still applies, and a refusal reaches the controller as an error.
func TestTheEnginesRefusalsAreNotBypassed(t *testing.T) {
	cases := map[string]struct {
		mut  func(*controlledwrite.SendRequest)
		code string
	}{
		"a resource with no binding":                       {func(q *controlledwrite.SendRequest) { q.Intent.ResourceID = "ocid1.other" }, hostsign.CodePolicyTarget},
		"a wrong binding digest":                           {func(q *controlledwrite.SendRequest) { q.Intent.BindingDigest = "sha256:" + strings.Repeat("0", 64) }, hostsign.CodePolicyBinding},
		"the create operation named for an update request": {func(q *controlledwrite.SendRequest) { q.Intent.Operation = "create-synthetic" }, hostsign.CodePolicyMethod},
		"a method the operation lacks":                     {func(q *controlledwrite.SendRequest) { q.Method = "DELETE" }, hostsign.CodePolicyMethod},
		"an unknown operation":                             {func(q *controlledwrite.SendRequest) { q.Intent.Operation = "drop" }, hostsign.CodePolicyTarget},
		"a path outside the realization":                   {func(q *controlledwrite.SendRequest) { q.Path = "/other/things/" + synthetic.ResourceID }, hostsign.CodeRealizationMismatch},
		"a host-owned header":                              {func(q *controlledwrite.SendRequest) { q.Headers["authorization"] = "x" }, hostsign.CodeHeaderForbidden},
		"a method-override header":                         {func(q *controlledwrite.SendRequest) { q.Headers["x-http-method-override"] = "DELETE" }, hostsign.CodeStepEffect},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, 200)
			q := updateReq()
			c.mut(&q)
			_, err := r.s.Send(context.Background(), q)
			var se *hostsender.Error
			require.ErrorAs(t, err, &se)
			assert.Equal(t, "denied", se.Outcome)
			assert.Equal(t, c.code, se.Code)
			assert.Zero(t, r.sg.calls, "nothing was signed")
			assert.Empty(t, r.d.seen, "nothing was sent")
			require.Len(t, r.e.Log().Records(), 1, "the refusal is recorded: it is the evidence that nothing left the host")
			assert.Equal(t, "denied", r.e.Log().Records()[0].Decision)
		})
	}
	t.Run("positive control", func(t *testing.T) {
		_, err := newRig(t, 200).s.Send(context.Background(), updateReq())
		require.NoError(t, err)
	})
	t.Run("a transport failure is an error, not an answer", func(t *testing.T) {
		r := newRig(t, 200)
		r.d.err = errors.New("reset")
		_, err := r.s.Send(context.Background(), updateReq())
		var se *hostsender.Error
		require.ErrorAs(t, err, &se)
		assert.Equal(t, "failed", se.Outcome)
	})
	t.Run("a request the engine does not accept as well formed is an error", func(t *testing.T) {
		r := newRig(t, 200)
		r.s.KeyRef = "NOT A KEY REF"
		_, err := r.s.Send(context.Background(), updateReq())
		var se *hostsender.Error
		require.ErrorAs(t, err, &se)
		assert.Equal(t, "invalid", se.Outcome)
		assert.Equal(t, hostsign.CodeRequestInvalid, se.Code)
		assert.Empty(t, r.d.seen)
		assert.Contains(t, se.Error(), "invalid")
	})
	t.Run("an engine answer after the transport is never proof of a refusal, whatever its code", func(t *testing.T) {
		r := newRig(t, 200)
		r.d.err = errors.New("reset")
		_, err := r.s.Send(context.Background(), updateReq())
		var se *hostsender.Error
		require.ErrorAs(t, err, &se)
		_, _, ok := se.NotSent()
		assert.False(t, ok)
		rb := newRig(t, 200)
		rb.d.err = hostsign.ErrEgressBlockedAddr
		_, err = rb.s.Send(context.Background(), updateReq())
		require.ErrorAs(t, err, &se)
		assert.Equal(t, "denied", se.Outcome, "the engine denies it ...")
		assert.Equal(t, hostsign.CodeEgressBlocked, se.Code)
		_, _, ok = se.NotSent()
		assert.False(t, ok, "... but it came from the transport, so it proves nothing")
		r2 := newRig(t, 200)
		q := updateReq()
		q.Intent.ResourceID = "ocid1.other"
		_, err = r2.s.Send(context.Background(), q)
		require.ErrorAs(t, err, &se)
		code, dg, ok := se.NotSent()
		assert.True(t, ok)
		assert.Equal(t, hostsign.CodePolicyTarget, code)
		want, derr := hostsign.RecordDigest(r2.e.Log().Records()[0])
		require.NoError(t, derr)
		assert.Equal(t, want, dg, "the digest names the engine's own interaction record")
	})
	t.Run("no engine", func(t *testing.T) {
		_, err := (&hostsender.Sender{}).Send(context.Background(), updateReq())
		assert.Error(t, err)
	})
}

// TestControllerThroughTheEngine: the controller's whole sequence with the engine as its Sender, on the synthetic update scenario.
func TestControllerThroughTheEngine(t *testing.T) {
	w := synthetic.NewWorld(t)
	w.MustAdmit(w.BundleJSON(5, nil, -1))
	p := synthetic.NewProvider()
	a, _, _ := synthetic.PinnedContract(t, synthetic.ContractDoc())
	sc := synthetic.NewScenario(w, p, a)
	sc.Target.BindingDigest = digest
	sc.Decision["target"] = map[string]any{"operation": sc.Target.Operation, "resource_id": synthetic.ResourceID, "binding_digest": digest}
	sc.SignDecision()
	led, err := approvalledger.Open(t.TempDir())
	require.NoError(t, err)
	defer led.Close()
	r := newRig(t, 200)
	pol := policy()
	pol.Operations[sc.Target.Operation] = pol.Operations["update-synthetic"]
	e, err := hostsign.NewEngine(hostsign.Config{Policy: pol, Profiles: []hostsign.Profile{ociprofile.New()},
		Keys:   func(ref string) (hostsign.Key, bool) { return hostsign.Key{Signer: r.sg, KeyID: "k"}, ref == keyRef },
		Egress: func(string, string, int, string) bool { return true }, Doer: r.d, ProfileDigest: digest,
		Realization: &hostsign.Realization{Host: host, BasePath: "/synthetic"}, Log: hostsign.NewLog()})
	require.NoError(t, err)
	c, err := controlledwrite.New(controlledwrite.Config{Contract: a, Ledger: led, Target: sc.Target, View: w.View, Now: func() time.Time { return w.Now },
		Sender: &hostsender.Sender{Engine: e, Host: host, SigningProfile: profile, KeyRef: keyRef}})
	require.NoError(t, err)
	out, err := c.Execute(context.Background(), sc.Input)
	require.NoError(t, err)
	require.True(t, out.Succeeded(), "%+v", out)
	assert.Equal(t, 1, len(r.d.seen))
	assert.Equal(t, "etag-9", out.Record.ETag)
	st, _ := led.State(out.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateCompleted, st)
	require.Len(t, e.Log().Records(), 1)
	// the controller's record names the host's own record of the send, and that record names the controller's Approval and Decision
	hostRec := e.Log().Records()[0]
	hostDigest, derr := hostsign.RecordDigest(hostRec)
	require.NoError(t, derr)
	assert.Equal(t, hostDigest, out.Record.InteractionDigest)
	require.NotNil(t, hostRec.Intent.ApprovalDigest)
	assert.Equal(t, out.Record.ApprovalDigest, *hostRec.Intent.ApprovalDigest)
	assert.Equal(t, out.Record.DecisionDigest, *hostRec.Intent.DecisionDigest)

	// a policy that does not list the object: the engine refuses, the controller records UNCERTAIN, never retries
	sc2 := synthetic.NewScenario(w, p, a)
	sc2.ApprovalNonce = "nonce-second-0123456789"
	sc2.Target.BindingDigest = digest
	sc2.Decision["target"] = map[string]any{"operation": sc2.Target.Operation, "resource_id": synthetic.ResourceID, "binding_digest": digest}
	sc2.SignDecision()
	pol2 := pol
	pol2.Bindings = map[string]string{"ocid-unrelated": digest}
	e2, err := hostsign.NewEngine(hostsign.Config{Policy: pol2, Profiles: []hostsign.Profile{ociprofile.New()},
		Keys:   func(ref string) (hostsign.Key, bool) { return hostsign.Key{Signer: r.sg, KeyID: "k"}, true },
		Egress: func(string, string, int, string) bool { return true }, Doer: r.d, ProfileDigest: digest,
		Realization: &hostsign.Realization{Host: host, BasePath: "/synthetic"}, Log: hostsign.NewLog()})
	require.NoError(t, err)
	led2, err := approvalledger.Open(t.TempDir())
	require.NoError(t, err)
	defer led2.Close()
	c2, err := controlledwrite.New(controlledwrite.Config{Contract: a, Ledger: led2, Target: sc2.Target, View: w.View, Now: func() time.Time { return w.Now },
		Sender: &hostsender.Sender{Engine: e2, Host: host, SigningProfile: profile, KeyRef: keyRef}})
	require.NoError(t, err)
	seenBefore := len(r.d.seen)
	out2, err := c2.Execute(context.Background(), sc2.Input)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateRefused, out2.State, "refused before the transport: nothing happened")
	assert.Equal(t, seenBefore, len(r.d.seen), "the refused request never left the host")
	assert.Equal(t, "denied", e2.Log().Records()[0].Decision)
	st2, _ := led2.State(out2.Record.ApprovalDigest)
	assert.Equal(t, approvalledger.StateRefused, st2)
	assert.Equal(t, approvalledger.StateRefused, st2, "the Approval is consumed")

	// a failure AFTER the transport was reached leaves the outcome unknown: UNCERTAIN, never a refusal
	sc3 := synthetic.NewScenario(w, p, a)
	sc3.ApprovalNonce = "nonce-third-01234567890"
	sc3.Target.BindingDigest = digest
	sc3.Decision["target"] = map[string]any{"operation": sc3.Target.Operation, "resource_id": synthetic.ResourceID, "binding_digest": digest}
	sc3.SignDecision()
	led3, err := approvalledger.Open(t.TempDir())
	require.NoError(t, err)
	defer led3.Close()
	r3 := newRig(t, 200)
	r3.d.err = errors.New("connection reset")
	e3, err := hostsign.NewEngine(hostsign.Config{Policy: pol, Profiles: []hostsign.Profile{ociprofile.New()},
		Keys:   func(ref string) (hostsign.Key, bool) { return hostsign.Key{Signer: r3.sg, KeyID: "k"}, true },
		Egress: func(string, string, int, string) bool { return true }, Doer: r3.d, ProfileDigest: digest,
		Realization: &hostsign.Realization{Host: host, BasePath: "/synthetic"}, Log: hostsign.NewLog()})
	require.NoError(t, err)
	c3, err := controlledwrite.New(controlledwrite.Config{Contract: a, Ledger: led3, Target: sc3.Target, View: w.View, Now: func() time.Time { return w.Now },
		Sender: &hostsender.Sender{Engine: e3, Host: host, SigningProfile: profile, KeyRef: keyRef}})
	require.NoError(t, err)
	out3, err := c3.Execute(context.Background(), sc3.Input)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.StateUncertain, out3.State)
	assert.Equal(t, 1, len(r3.d.seen), "the request was handed to the transport")
	_ = approval.KindDecision
	_ = approvalid.CodeTargetBusy
}

var (
	linkA = "sha256:" + strings.Repeat("ab", 32)
	linkD = "sha256:" + strings.Repeat("12", 32)
)

func TestAWriteWithoutItsLinkIsRefusedBeforeTheTransport(t *testing.T) {
	r := newRig(t, 200)
	q := updateReq()
	q.Intent.ApprovalDigest, q.Intent.DecisionDigest = "", ""
	_, err := r.s.Send(context.Background(), q)
	var se *hostsender.Error
	require.ErrorAs(t, err, &se)
	code, _, ok := se.NotSent()
	assert.True(t, ok)
	assert.Equal(t, hostsign.CodeWriteLinkRequired, code)
	assert.Empty(t, r.d.seen)
}

// The host keeps its record of a write that reached the transport BEFORE the controller sees the answer, through one mechanism for
// create, update and delete alike; a record that cannot be kept makes the send an error that is no proof of non-delivery, so the
// controller records UNCERTAIN and nothing is sent again.
func TestTheHostKeepsItsRecordBeforeTheControllerSeesTheAnswer(t *testing.T) {
	r := newRig(t, 200)
	var kept []hostsign.Record
	r.s.Keep = func(_ context.Context, rec hostsign.Record) error { kept = append(kept, rec); return nil }
	res, err := r.s.Send(context.Background(), updateReq())
	require.NoError(t, err)
	require.Len(t, kept, 1, "one record kept for one send")
	d, derr := hostsign.RecordDigest(kept[0])
	require.NoError(t, derr)
	assert.Equal(t, res.InteractionDigest, d, "the kept record is the one the answer names")
	assert.Equal(t, "allowed", kept[0].Decision)
	require.NotNil(t, kept[0].Status)
	assert.Equal(t, 200, *kept[0].Status)
	c := controlledwrite.SendRequest{Method: "POST", Path: "/synthetic/things", Headers: map[string]string{"content-type": "application/json"}, Body: []byte(`{"a":1}`),
		Intent: controlledwrite.SendIntent{Operation: "create-synthetic", ResourceID: "vcn-main", BindingDigest: digest, ApprovalDigest: linkA, DecisionDigest: linkD}}
	_, err = r.s.Send(context.Background(), c)
	require.NoError(t, err)
	assert.Len(t, kept, 2, "the same mechanism keeps the create's record")
}

// The answer is not handed over when the host could not keep its record, and that is not a proof that nothing was sent.
func TestARecordThatCannotBeKeptMakesTheSendUncertain(t *testing.T) {
	r := newRig(t, 200)
	r.s.Keep = func(context.Context, hostsign.Record) error { return errors.New("disk full") }
	res, err := r.s.Send(context.Background(), updateReq())
	require.Error(t, err)
	assert.Equal(t, controlledwrite.SendResult{}, res, "nothing of the answer is handed over")
	var se *hostsender.Error
	require.ErrorAs(t, err, &se)
	assert.Equal(t, hostsender.ErrNotRetained, se.Code)
	_, _, notSent := se.NotSent()
	assert.False(t, notSent, "the request reached the provider: the write is not refused, it is unknown")
	assert.Len(t, r.d.seen, 1, "and it was sent once")
}

// A refusal before the transport leaves nothing to keep, and nothing is kept for a record the host did not allow.
func TestNothingIsKeptForARequestThatWasNeverSent(t *testing.T) {
	r := newRig(t, 200)
	called := 0
	r.s.Keep = func(context.Context, hostsign.Record) error { called++; return nil }
	q := updateReq()
	q.Intent.ApprovalDigest, q.Intent.DecisionDigest = "", ""
	_, err := r.s.Send(context.Background(), q)
	require.Error(t, err)
	assert.Zero(t, called)
	q = updateReq()
	q.Intent.ResourceID = "ocid1.other"
	_, err = r.s.Send(context.Background(), q)
	require.Error(t, err)
	assert.Zero(t, called)
}

// A transport that failed after the engine admitted the request: the host keeps what it did (the request and that no answer came), but the
// send is an error, so the write is UNCERTAIN and is not sent again.
func TestARequestThatGotNoAnswerIsKeptAsSuch(t *testing.T) {
	r := newRig(t, 200)
	r.d.err = errors.New("connection reset")
	var kept []hostsign.Record
	r.s.Keep = func(_ context.Context, rec hostsign.Record) error { kept = append(kept, rec); return nil }
	_, err := r.s.Send(context.Background(), updateReq())
	require.Error(t, err)
	require.Len(t, kept, 1)
	assert.Nil(t, kept[0].Status, "no answer is claimed")
}

// A request the engine admitted and then failed before it reached the transport (the key could not sign) was never made: its record is
// not kept as a record of a request, and the controller is told it was not sent.
func TestARequestThatFailedBeforeTheTransportIsNotKept(t *testing.T) {
	r := newRig(t, 200)
	r.sg.err = errors.New("vault sealed")
	called := 0
	r.s.Keep = func(context.Context, hostsign.Record) error { called++; return nil }
	_, err := r.s.Send(context.Background(), updateReq())
	var se *hostsender.Error
	require.ErrorAs(t, err, &se)
	_, _, notSent := se.NotSent()
	require.True(t, notSent, "it never reached the transport")
	assert.Zero(t, called, "nothing is kept of a request that was not made")
	assert.Empty(t, r.d.seen)
}
