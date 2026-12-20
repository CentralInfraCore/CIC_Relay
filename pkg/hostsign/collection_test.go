package hostsign

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	instA = "ocid1.instance.oc1.eu-frankfurt-1.aaaa"
	compA = "ocid1.compartment.oc1..aaaa"
	compB = "ocid1.compartment.oc1..bbbb"
)

// collectionPolicy adds a list read (the attachments of a bound instance in a pinned compartment) and a create (a collection
// POST for a bound logical target) to the reference policy.
func collectionPolicy() Policy {
	p := refPolicy()
	p.Bindings[instA] = digD
	p.Bindings["vcn-main"] = digD
	p.Operations["observe-attachments"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id"},
		QueryPin: map[string][]string{"compartmentId": {compA}}}
	p.Operations["create"] = OperationPolicy{Methods: []string{"POST"}, PathTemplate: "/20160918/vcns", Collection: true}
	return p
}

func TestCollectionPolicyValidates(t *testing.T) {
	require.NoError(t, collectionPolicy().Validate())
	bad := map[string]func(*OperationPolicy){
		"a placeholder in a collection path":          func(o *OperationPolicy) { o.PathTemplate = "/20160918/x/{resource_id}" },
		"a query in the path":                         func(o *OperationPolicy) { o.PathTemplate = "/20160918/x?a=b" },
		"a free query key (neither bound nor pinned)": func(o *OperationPolicy) { o.QueryKeys = append(o.QueryKeys, "limit") },
		"a key both bound and pinned":                 func(o *OperationPolicy) { o.QueryPin["instanceId"] = []string{"x"} },
		"a pin of no value":                           func(o *OperationPolicy) { o.QueryPin["compartmentId"] = nil },
		"a bind that is not resource_id":              func(o *OperationPolicy) { o.QueryBind["instanceId"] = "other" },
		"a bind of an unlisted key":                   func(o *OperationPolicy) { o.QueryBind["extra"] = "resource_id" },
		"a pin of an unlisted key":                    func(o *OperationPolicy) { o.QueryPin["extra"] = []string{"v"} },
		"a retained raw response of a POST":           func(o *OperationPolicy) { o.RetainResponse = true; o.Methods = []string{"POST"} },
	}
	for name, mut := range bad {
		t.Run(name, func(t *testing.T) {
			p := collectionPolicy()
			op := p.Operations["observe-attachments"]
			op.QueryBind = map[string]string{"instanceId": "resource_id"}
			op.QueryPin = map[string][]string{"compartmentId": {compA}}
			op.QueryKeys = []string{"compartmentId", "instanceId"}
			mut(&op)
			p.Operations["observe-attachments"] = op
			assert.Error(t, p.Validate())
		})
	}
	t.Run("a collection read may keep its raw response", func(t *testing.T) {
		p := collectionPolicy()
		op := p.Operations["observe-attachments"]
		op.RetainResponse = true
		p.Operations["observe-attachments"] = op
		assert.NoError(t, p.Validate())
	})
	t.Run("a plain operation with query keys may not", func(t *testing.T) {
		p := refPolicy()
		p.Operations["observe"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", QueryKeys: []string{"a"}, RetainResponse: true}
		assert.Error(t, p.Validate())
	})
	t.Run("query_bind on a plain operation", func(t *testing.T) {
		p := refPolicy()
		p.Operations["observe"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", QueryBind: map[string]string{"a": "resource_id"}}
		assert.Error(t, p.Validate())
	})
	t.Run("a policy without a collection operation keeps its digest", func(t *testing.T) {
		assert.Equal(t, refPolicy().Digest(), refPolicy().Digest())
		assert.NotContains(t, string(refPolicy().Bytes()), "collection")
	})
}

func TestCollectionValidateTarget(t *testing.T) {
	p := collectionPolicy()
	ti := TargetIntent{Operation: "observe-attachments", ResourceID: instA, BindingDigest: digD}
	good := map[string]string{"compartmentId": compA, "instanceId": instA}
	assert.Equal(t, "", p.ValidateTarget(ti, "GET", testHost, "/20160918/vnicAttachments", good), "positive control")
	cases := map[string]struct {
		mut   func(*TargetIntent, *string, map[string]string)
		wants string
	}{
		"another instance than the intent's": {func(_ *TargetIntent, _ *string, q map[string]string) { q["instanceId"] = "ocid1.instance.oc1..zzzz" }, CodePolicyPath},
		"a compartment outside the pin":      {func(_ *TargetIntent, _ *string, q map[string]string) { q["compartmentId"] = compB }, CodePolicyPath},
		"no compartment (a wider read)":      {func(_ *TargetIntent, _ *string, q map[string]string) { delete(q, "compartmentId") }, CodePolicyPath},
		"no instance filter (a wider read)":  {func(_ *TargetIntent, _ *string, q map[string]string) { delete(q, "instanceId") }, CodePolicyPath},
		"an unlisted query key":              {func(_ *TargetIntent, _ *string, q map[string]string) { q["limit"] = "1000" }, CodePolicyPath},
		"the collection path with a suffix":  {func(_ *TargetIntent, path *string, _ map[string]string) { *path += "/x" }, CodePolicyPath},
		"an instance with no binding": {func(i *TargetIntent, _ *string, q map[string]string) {
			i.ResourceID = "ocid1.instance.oc1..nobind"
			q["instanceId"] = i.ResourceID
		}, CodePolicyTarget},
		"a wrong binding digest": {func(i *TargetIntent, _ *string, _ map[string]string) {
			i.BindingDigest = "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000"
		}, CodePolicyBinding},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			in, path, q := ti, "/20160918/vnicAttachments", map[string]string{"compartmentId": compA, "instanceId": instA}
			c.mut(&in, &path, q)
			assert.Equal(t, c.wants, p.ValidateTarget(in, "GET", testHost, path, q))
		})
	}
	t.Run("the create path takes no query and only its method", func(t *testing.T) {
		ci := TargetIntent{Operation: "create", ResourceID: "vcn-main", BindingDigest: digD}
		assert.Equal(t, "", p.ValidateTarget(ci, "POST", testHost, "/20160918/vcns", nil), "positive control")
		assert.Equal(t, CodePolicyPath, p.ValidateTarget(ci, "POST", testHost, "/20160918/vcns", map[string]string{"x": "y"}))
		assert.Equal(t, CodePolicyMethod, p.ValidateTarget(ci, "PUT", testHost, "/20160918/vcns", nil))
		assert.Equal(t, CodePolicyPath, p.ValidateTarget(ci, "POST", testHost, "/20160918/vcns/vcn-main", nil))
		ci.ResourceID = "vcn-other" // a logical target the operator did not list
		assert.Equal(t, CodePolicyTarget, p.ValidateTarget(ci, "POST", testHost, "/20160918/vcns", nil))
	})
	t.Run("an update operation is unchanged by collection support", func(t *testing.T) {
		ui := TargetIntent{Operation: "execute", ResourceID: resA, BindingDigest: digD}
		assert.Equal(t, "", p.ValidateTarget(ui, "PUT", testHost, "/20160918/vcns/"+resA, nil))
		assert.Equal(t, CodePolicyPath, p.ValidateTarget(ui, "PUT", testHost, "/20160918/vcns", nil))
	})
}

// TestCollectionThroughTheEngine: a list read and a create go through the production Handle path; a request outside the
// pin is refused before the signer is called and before anything is sent.
func TestCollectionThroughTheEngine(t *testing.T) {
	mk := func(op string, method, path string, q map[string]any, res string) map[string]any {
		req := baseReq()
		rq := sub(req, "request")
		rq["method"], rq["path"] = method, path
		if q != nil {
			rq["query"] = q
		}
		req["intent"] = map[string]any{"operation": op, "resource_id": res, "binding_digest": digD}
		return req
	}
	r := newRig(t, func(c *Config) { c.Policy = collectionPolicy() })
	resp, _ := r.do(t, mk("observe-attachments", "GET", "/20160918/vnicAttachments", map[string]any{"compartmentId": compA, "instanceId": instA}, instA))
	assert.Equal(t, "completed", resp.Outcome, "positive control")
	assert.Equal(t, 1, r.dc.calls)

	r2 := newRig(t, func(c *Config) { c.Policy = collectionPolicy() })
	resp, _ = r2.do(t, mk("observe-attachments", "GET", "/20160918/vnicAttachments", map[string]any{"compartmentId": compB, "instanceId": instA}, instA))
	assert.Equal(t, "denied", resp.Outcome)
	assert.Equal(t, CodePolicyPath, resp.Denial.Code)
	r2.assertNothingLeft(t)
}

// TestHandleWithPhaseSaysWhetherTheTransportWasReached: the second result is the engine's own statement about its control flow.
// EGRESS_BLOCKED is raised both before the transport (the manifest check) and after it (a blocked destination address), so the
// code alone is not the proof; the flag is.
func TestHandleWithPhaseSaysWhetherTheTransportWasReached(t *testing.T) {
	handle := func(r *rig, req map[string]any) (Response, bool) {
		raw, err := json.Marshal(req)
		require.NoError(t, err)
		out, reached := r.e.HandleWithPhase(stepFor(context.Background(), raw), raw)
		var resp Response
		require.NoError(t, json.Unmarshal(out, &resp), string(out))
		return resp, reached
	}
	t.Run("completed: reached", func(t *testing.T) {
		r := newRig(t, nil)
		resp, reached := handle(r, baseReq())
		assert.Equal(t, "completed", resp.Outcome)
		assert.True(t, reached)
		assert.Equal(t, 1, r.dc.calls)
	})
	t.Run("policy refusal: not reached", func(t *testing.T) {
		r := newRig(t, nil)
		req := baseReq()
		sub(req, "intent")["binding_digest"] = digOther
		resp, reached := handle(r, req)
		assert.Equal(t, "denied", resp.Outcome)
		assert.False(t, reached)
		r.assertNothingLeft(t)
	})
	t.Run("egress refused by the manifest: not reached", func(t *testing.T) {
		r := newRig(t, func(c *Config) { c.Egress = func(string, string, int, string) bool { return false } })
		resp, reached := handle(r, baseReq())
		require.NotNil(t, resp.Denial)
		assert.Equal(t, CodeEgressBlocked, resp.Denial.Code)
		assert.False(t, reached)
		r.assertNothingLeft(t)
	})
	t.Run("a transport failure: reached", func(t *testing.T) {
		r := newRig(t, nil)
		r.dc.err = errors.New("reset")
		resp, reached := handle(r, baseReq())
		assert.Equal(t, "failed", resp.Outcome)
		assert.True(t, reached)
	})
	t.Run("the same code after the transport: reached", func(t *testing.T) {
		r := newRig(t, nil)
		r.dc.err = ErrEgressBlockedAddr
		resp, reached := handle(r, baseReq())
		require.NotNil(t, resp.Denial, "%+v", resp)
		assert.Equal(t, CodeEgressBlocked, resp.Denial.Code)
		assert.True(t, reached, "an EGRESS_BLOCKED after the transport was called is not a proof that nothing was sent")
	})
	t.Run("Handle agrees with HandleWithPhase", func(t *testing.T) {
		r := newRig(t, nil)
		raw, _ := json.Marshal(baseReq())
		a := r.e.Handle(stepFor(context.Background(), raw), raw)
		var resp Response
		require.NoError(t, json.Unmarshal(a, &resp))
		assert.Equal(t, "completed", resp.Outcome)
	})
}

// companionPolicy is the collection policy with the attachment list a companion read of the observation.
func companionPolicy() Policy {
	p := collectionPolicy()
	op := p.Operations["observe-attachments"]
	op.ReadsFor, op.PagingHeader = "observe", "opc-next-page"
	p.Operations["observe-attachments"] = op
	p.RecordVersion, p.RecordResponseHeaders, p.ResponseHeaderAllowlist = RecordFormHeaders, []string{"opc-next-page"}, []string{"opc-next-page"}
	return p
}

// A companion read is declared by the operator, of one other operation, as a GET collection read; nothing else is one, and a policy without
// one keeps its digest.
func TestACompanionReadIsAGetCollectionReadOfAnotherOperation(t *testing.T) {
	require.NoError(t, companionPolicy().Validate())
	assert.NotEqual(t, collectionPolicy().Digest(), companionPolicy().Digest())
	assert.NotContains(t, string(collectionPolicy().Bytes()), "reads_for")
	for name, mut := range map[string]func(*Policy){
		"of itself": func(p *Policy) {
			o := p.Operations["observe-attachments"]
			o.ReadsFor = "observe-attachments"
			p.Operations["observe-attachments"] = o
		},
		"of an operation not in policy": func(p *Policy) {
			o := p.Operations["observe-attachments"]
			o.ReadsFor = "nothing"
			p.Operations["observe-attachments"] = o
		},
		"of a companion": func(p *Policy) {
			o := p.Operations["observe"]
			o.ReadsFor = "observe-attachments"
			p.Operations["observe"] = o
		},
		"a write": func(p *Policy) { o := p.Operations["create"]; o.ReadsFor = "observe"; p.Operations["create"] = o },
		"not a collection read": func(p *Policy) {
			o := p.Operations["observe"]
			o.ReadsFor = "observe-attachments"
			p.Operations["observe"] = o
			a := p.Operations["observe-attachments"]
			a.ReadsFor = ""
			p.Operations["observe-attachments"] = a
		},
	} {
		p := companionPolicy()
		mut(&p)
		assert.Error(t, p.Validate(), name)
	}
}

// Through the engine, the companion read is made inside the step of the operation it names, is recorded under its own operation, and is
// refused in a step of any other operation, in a step that writes, and with no step at all.
func TestACompanionReadThroughTheEngine(t *testing.T) {
	mk := func(op string) map[string]any {
		req := baseReq()
		rq := sub(req, "request")
		rq["method"], rq["path"] = "GET", "/20160918/vnicAttachments"
		rq["query"] = map[string]any{"compartmentId": compA, "instanceId": instA}
		req["intent"] = map[string]any{"operation": op, "resource_id": instA, "binding_digest": digD}
		return req
	}
	run := func(a StepAuthority) (Response, *rig) {
		r := newRig(t, func(c *Config) { c.Policy = companionPolicy() })
		raw, err := json.Marshal(mk("observe-attachments"))
		require.NoError(t, err)
		out := r.e.Handle(WithStepAuthority(context.Background(), a), raw)
		var resp Response
		require.NoError(t, json.Unmarshal(out, &resp), string(out))
		return resp, r
	}
	resp, r := run(StepAuthority{Operation: "observe", Effect: EffectExternalRead, HostBoundary: BoundarySignSend})
	assert.Equal(t, "completed", resp.Outcome, "inside the observation step")
	assert.Equal(t, 1, r.dc.calls)
	for name, a := range map[string]StepAuthority{
		"another operation's step": {Operation: "poll", Effect: EffectExternalRead, HostBoundary: BoundarySignSend},
		"a step that writes":       {Operation: "observe", Effect: EffectExternalWrite, HostBoundary: BoundarySignSend},
		"no step":                  {},
	} {
		resp, r := run(a)
		assert.Equal(t, "denied", resp.Outcome, name)
		r.assertNothingLeft(t)
	}
}

// A companion read whose paging header the policy hides from the guest, or does not record, or that is named in a case the wire does not use, is
// refused when the policy is loaded: the guest's "no paging header" must be a real absence, and a policy without a paging header on a read that
// is not a companion has no use for one.
func TestACompanionReadMustPassAndRecordItsPagingHeader(t *testing.T) {
	require.NoError(t, companionPolicy().Validate())
	for name, mut := range map[string]func(p *Policy){
		"hidden from the guest":  func(p *Policy) { p.ResponseHeaderAllowlist = nil },
		"not recorded":           func(p *Policy) { p.RecordResponseHeaders = nil },
		"record form without it": func(p *Policy) { p.RecordVersion = RecordFormQuery },
		"no paging header named": func(p *Policy) {
			op := p.Operations["observe-attachments"]
			op.PagingHeader = ""
			p.Operations["observe-attachments"] = op
		},
		"named in upper case": func(p *Policy) {
			op := p.Operations["observe-attachments"]
			op.PagingHeader = "Opc-Next-Page"
			p.Operations["observe-attachments"] = op
		},
		"on a read that is no companion": func(p *Policy) {
			op := p.Operations["observe"]
			op.PagingHeader = "opc-next-page"
			p.Operations["observe"] = op
		},
	} {
		p := companionPolicy()
		mut(&p)
		assert.Error(t, p.Validate(), name)
	}
}
