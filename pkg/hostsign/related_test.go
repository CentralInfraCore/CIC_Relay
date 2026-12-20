// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	bvA = "ocid1.bootvolume.oc1.eu-frankfurt-1.bvaaaa"
	bvB = "ocid1.bootvolume.oc1.eu-frankfurt-1.bvbbbb"
)

// relatedPolicy adds the boot volume companion pair to the companion policy: the list of the boot volume attachments of the instance, and the
// read of the one boot volume that list names for it.
func relatedPolicy() Policy {
	p := companionPolicy()
	p.Operations["observe-boot-attachments"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumeAttachments", Collection: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id"},
		QueryPin: map[string][]string{"compartmentId": {compA}}, ReadsFor: "observe", PagingHeader: "opc-next-page"}
	p.Operations["observe-boot-volume"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumes/{related_id}", ReadsFor: "observe",
		RelatedFrom: "observe-boot-attachments", RelatedPick: "bootVolumeId", RelatedWhere: map[string]string{"instanceId": "$resource_id", "lifecycleState": "ATTACHED"},
		RelatedPattern: `^ocid1\.bootvolume\.[a-z0-9.-]+$`}
	return p
}

func TestARelatedReadIsDeclaredAsAGetOfOneIdentifierDerivedFromACompanionList(t *testing.T) {
	require.NoError(t, relatedPolicy().Validate())
	assert.NotContains(t, string(companionPolicy().Bytes()), "related", "a policy without one keeps its digest")
	for name, mut := range map[string]func(*OperationPolicy){
		"a source that is no operation":     func(o *OperationPolicy) { o.RelatedFrom = "nothing" },
		"itself as the source":              func(o *OperationPolicy) { o.RelatedFrom = "observe-boot-volume" },
		"a source that is no companion":     func(o *OperationPolicy) { o.RelatedFrom = "observe" },
		"another step operation":            func(o *OperationPolicy) { o.ReadsFor = "destroy" },
		"no step operation":                 func(o *OperationPolicy) { o.ReadsFor = "" },
		"a write":                           func(o *OperationPolicy) { o.Methods = []string{"DELETE"} },
		"a method besides GET":              func(o *OperationPolicy) { o.Methods = []string{"GET", "HEAD"} },
		"a query key":                       func(o *OperationPolicy) { o.QueryKeys = []string{"a"} },
		"a resource placeholder":            func(o *OperationPolicy) { o.PathTemplate = "/20160918/bootVolumes/{resource_id}" },
		"both placeholders":                 func(o *OperationPolicy) { o.PathTemplate = "/20160918/{resource_id}/{related_id}" },
		"no placeholder":                    func(o *OperationPolicy) { o.PathTemplate = "/20160918/bootVolumes" },
		"a trick in the path":               func(o *OperationPolicy) { o.PathTemplate = "/20160918/../bootVolumes/{related_id}" },
		"no pick":                           func(o *OperationPolicy) { o.RelatedPick = "" },
		"no condition":                      func(o *OperationPolicy) { o.RelatedWhere = nil },
		"no form":                           func(o *OperationPolicy) { o.RelatedPattern = "" },
		"a form that is not anchored":       func(o *OperationPolicy) { o.RelatedPattern = `ocid1\.bootvolume\.` },
		"a form that is not a pattern":      func(o *OperationPolicy) { o.RelatedPattern = `^(ocid$` },
		"a collection":                      func(o *OperationPolicy) { o.Collection = true },
		"a paging header of its own":        func(o *OperationPolicy) { o.PagingHeader = "opc-next-page" },
		"an id prefix":                      func(o *OperationPolicy) { o.IDPrefix = "ocid1.bootvolume." },
		"a source that is not a collection": func(o *OperationPolicy) { o.RelatedFrom = "observe" },
		"a query bind":                      func(o *OperationPolicy) { o.QueryBind = map[string]string{"a": "resource_id"} },
	} {
		p := relatedPolicy()
		op := p.Operations["observe-boot-volume"]
		mut(&op)
		p.Operations["observe-boot-volume"] = op
		assert.Error(t, p.Validate(), name)
	}
	p := relatedPolicy()
	list := p.Operations["observe-boot-attachments"]
	list.RelatedPick = "x"
	p.Operations["observe-boot-attachments"] = list
	assert.Error(t, p.Validate(), "the members of a related read belong to a related read")
	p = relatedPolicy()
	list = p.Operations["observe-boot-attachments"]
	list.ReadsFor, list.PagingHeader = "", ""
	p.Operations["observe-boot-attachments"] = list
	vol := p.Operations["observe-boot-volume"]
	vol.ReadsFor = ""
	p.Operations["observe-boot-volume"] = vol
	assert.Error(t, p.Validate(), "a list that is no companion, and a read of no step operation")
	p = relatedPolicy()
	list = p.Operations["observe-boot-attachments"]
	list.ReadsFor = "poll"
	p.Operations["observe-boot-attachments"] = list
	assert.Error(t, p.Validate(), "a source of another step operation")
}

// relatedRun is one engine whose doer gives the answers in turn.
type relatedRun struct {
	t   *testing.T
	r   *rig
	ctx context.Context
}

func newRelatedRun(t *testing.T) *relatedRun {
	return &relatedRun{t: t, r: newRig(t, func(c *Config) { c.Policy = relatedPolicy() }), ctx: WithLog(WithStepAuthority(context.Background(), StepAuthority{Operation: "observe", Effect: EffectExternalRead, HostBoundary: BoundarySignSend}), NewLog())}
}

func (x *relatedRun) list(inst, body string, code int, paged bool) Response {
	x.t.Helper()
	req := baseReq()
	rq := sub(req, "request")
	rq["method"], rq["path"] = "GET", "/20160918/bootVolumeAttachments"
	rq["query"] = map[string]any{"compartmentId": compA, "instanceId": inst}
	req["intent"] = map[string]any{"operation": "observe-boot-attachments", "resource_id": inst, "binding_digest": digD}
	x.r.dc.body, x.r.dc.code, x.r.dc.hdr = body, code, http.Header{}
	if paged {
		x.r.dc.hdr.Set("opc-next-page", "p2")
	}
	return x.send(req)
}

func (x *relatedRun) volume(inst, id string, ctx context.Context) Response {
	x.t.Helper()
	req := baseReq()
	rq := sub(req, "request")
	rq["method"], rq["path"] = "GET", "/20160918/bootVolumes/"+id
	req["intent"] = map[string]any{"operation": "observe-boot-volume", "resource_id": inst, "binding_digest": digD}
	x.r.dc.body, x.r.dc.code, x.r.dc.hdr = `{"id":"`+id+`"}`, 200, http.Header{}
	if ctx != nil {
		x.ctx = ctx
	}
	return x.send(req)
}

func (x *relatedRun) send(req map[string]any) Response {
	raw, err := json.Marshal(req)
	require.NoError(x.t, err)
	var resp Response
	require.NoError(x.t, json.Unmarshal(x.r.e.Handle(x.ctx, raw), &resp))
	return resp
}

func attachment(inst, vol, state string) string {
	return `{"instanceId":"` + inst + `","bootVolumeId":"` + vol + `","lifecycleState":"` + state + `","availabilityDomain":"AD-1"}`
}

// A boot volume is read only under the identifier the host derived in this step, for this instance, from a single-page list in which exactly one
// attached attachment names it. Every other way to an identifier is a denial before anything is signed.
func TestABootVolumeIsReadOnlyUnderTheIdentifierTheHostDerivedFromTheAttachmentList(t *testing.T) {
	ok := "[" + attachment(instA, bvA, "ATTACHED") + "," + attachment(instA, bvB, "DETACHED") + "," + attachment(instB, bvB, "ATTACHED") + "]"

	x := newRelatedRun(t)
	assert.Equal(t, "completed", x.list(instA, ok, 200, false).Outcome)
	assert.Equal(t, "completed", x.volume(instA, bvA, nil).Outcome, "the one attached attachment of this instance names it")
	calls := x.r.dc.calls
	for name, id := range map[string]string{"a volume of another attachment": bvB, "a volume nobody named": "ocid1.bootvolume.oc1.eu-frankfurt-1.bvcccc", "a form the policy does not name": "ocid1.volume.oc1.x"} {
		resp := x.volume(instA, id, nil)
		assert.Equal(t, "denied", resp.Outcome, name)
	}
	assert.Equal(t, calls, x.r.dc.calls, "nothing left for a denied read")

	cases := map[string]struct {
		body     string
		code     int
		paged    bool
		inst, id string
	}{
		"no list read at all":          {},
		"a paged list":                 {body: "[" + attachment(instA, bvA, "ATTACHED") + "]", code: 200, paged: true, inst: instA, id: bvA},
		"two attached attachments":     {body: "[" + attachment(instA, bvA, "ATTACHED") + "," + attachment(instA, bvB, "ATTACHED") + "]", code: 200, inst: instA, id: bvA},
		"no attached attachment":       {body: "[" + attachment(instA, bvA, "DETACHED") + "]", code: 200, inst: instA, id: bvA},
		"an attachment of another one": {body: "[" + attachment(instB, bvA, "ATTACHED") + "]", code: 200, inst: instA, id: bvA},
		"a refused list":               {body: "[" + attachment(instA, bvA, "ATTACHED") + "]", code: 404, inst: instA, id: bvA},
		"an answer that is no list":    {body: `{"items":[]}`, code: 200, inst: instA, id: bvA},
		"a list with a repeated key":   {body: `[{"instanceId":"` + instA + `","bootVolumeId":"` + bvA + `","bootVolumeId":"` + bvB + `","lifecycleState":"ATTACHED"}]`, code: 200, inst: instA, id: bvB},
		"a member of the wrong form":   {body: "[" + attachment(instA, "not-an-ocid", "ATTACHED") + "]", code: 200, inst: instA, id: "not-an-ocid"},
		"a member that is no string":   {body: `[{"instanceId":"` + instA + `","bootVolumeId":7,"lifecycleState":"ATTACHED"}]`, code: 200, inst: instA, id: bvA},
	}
	for name, c := range cases {
		x := newRelatedRun(t)
		if c.body != "" {
			x.list(instA, c.body, c.code, c.paged)
		}
		id := c.id
		if id == "" {
			id = bvA
		}
		resp := x.volume(instA, id, nil)
		assert.Equal(t, "denied", resp.Outcome, name)
	}

	x = newRelatedRun(t)
	x.list(instA, ok, 200, false)
	assert.Equal(t, "denied", x.volume(instB, bvA, nil).Outcome, "the identifier derived for one instance is not one for another (it has no binding here either)")
	other := WithLog(WithStepAuthority(context.Background(), StepAuthority{Operation: "observe", Effect: EffectExternalRead, HostBoundary: BoundarySignSend}), NewLog())
	assert.Equal(t, "denied", x.volume(instA, bvA, other).Outcome, "another step's log holds nothing")

	x = newRelatedRun(t)
	x.list(instA, ok, 200, false)
	x.list(instA, "["+attachment(instA, bvA, "ATTACHED")+","+attachment(instA, bvB, "ATTACHED")+"]", 200, false)
	assert.Equal(t, "denied", x.volume(instA, bvA, nil).Outcome, "a later list that proves nothing removes the permission")

	x = newRelatedRun(t)
	x.ctx = WithStepAuthority(context.Background(), StepAuthority{Operation: "observe", Effect: EffectExternalRead, HostBoundary: BoundarySignSend})
	x.list(instA, ok, 200, false)
	assert.Equal(t, "denied", x.volume(instA, bvA, nil).Outcome, "with no step log nothing is kept, so nothing is carried from one step to another")
}

func TestARelatedReadIsNotAQueryAndNotAStepOfItsOwn(t *testing.T) {
	x := newRelatedRun(t)
	x.list(instA, "["+attachment(instA, bvA, "ATTACHED")+"]", 200, false)
	req := baseReq()
	rq := sub(req, "request")
	rq["method"], rq["path"], rq["query"] = "GET", "/20160918/bootVolumes/"+bvA, map[string]any{"x": "y"}
	req["intent"] = map[string]any{"operation": "observe-boot-volume", "resource_id": instA, "binding_digest": digD}
	assert.Equal(t, "denied", x.send(req).Outcome, "a query")
	for name, a := range map[string]StepAuthority{"another step's operation": {Operation: "poll", Effect: EffectExternalRead, HostBoundary: BoundarySignSend},
		"a step that writes": {Operation: "observe", Effect: EffectExternalWrite, HostBoundary: BoundarySignSend}, "no step": {}} {
		y := newRelatedRun(t)
		y.list(instA, "["+attachment(instA, bvA, "ATTACHED")+"]", 200, false)
		y.ctx = WithLog(WithStepAuthority(y.ctx, a), mustLog(y.ctx))
		assert.Equal(t, "denied", y.volume(instA, bvA, nil).Outcome, name)
	}
}

func mustLog(ctx context.Context) *Log { l, _ := LogFrom(ctx); return l }

// The path of a related read is judged on its own: a policy whose pattern would admit an empty or a path-shaped identifier does not make one.
func TestARelatedPathCarriesOneIdentifierOfTheDeclaredFormAndNothingElse(t *testing.T) {
	op := OperationPolicy{PathTemplate: "/20160918/bootVolumes/{related_id}", RelatedPattern: `^.*$`}
	assert.Equal(t, "", op.relatedPathDenial("/20160918/bootVolumes/"+bvA, nil))
	for name, path := range map[string]string{"an empty identifier": "/20160918/bootVolumes/", "a path in the identifier": "/20160918/bootVolumes/a/b",
		"a query in it": "/20160918/bootVolumes/a?x=y", "a space": "/20160918/bootVolumes/a b", "an escape": "/20160918/bootVolumes/a%2Fb", "another prefix": "/20160918/volumes/" + bvA,
		"a dot segment": "/20160918/bootVolumes/.."} {
		assert.Equal(t, CodePolicyPath, op.relatedPathDenial(path, nil), name)
	}
	assert.Equal(t, CodePolicyPath, op.relatedPathDenial("/20160918/bootVolumes/"+bvA, map[string]string{"a": "b"}), "a query")
}
