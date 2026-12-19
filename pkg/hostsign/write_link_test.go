package hostsign

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	linkApproval = "sha256:" + strings.Repeat("ab", 32)
	linkDecision = "sha256:" + strings.Repeat("12", 32)
)

func writeReq(link bool) map[string]any {
	req := baseReq()
	req["request"] = map[string]any{"method": "PUT", "host": testHost, "path": "/20160918/vcns/" + resA,
		"headers": map[string]any{"content-type": "application/json"}, "body": map[string]any{"base64": "e30="}}
	req["intent"] = map[string]any{"operation": "execute", "resource_id": resA, "binding_digest": digD}
	if link {
		req["intent"].(map[string]any)["approval_digest"] = linkApproval
		req["intent"].(map[string]any)["decision_digest"] = linkDecision
	}
	return req
}

func linking(c *Config) { c.Policy.RecordVersion, c.Policy.RecordWriteLink = RecordFormQuery, true }

func TestAWriteNamesItsApprovalAndDecisionInTheRecord(t *testing.T) {
	r := newRig(t, linking)
	resp, _ := r.do(t, writeReq(true))
	require.Equal(t, "completed", resp.Outcome, "%+v", resp.Denial)
	rec := r.e.Log().Records()[0]
	require.NotNil(t, rec.Intent.ApprovalDigest)
	assert.Equal(t, linkApproval, *rec.Intent.ApprovalDigest)
	assert.Equal(t, linkDecision, *rec.Intent.DecisionDigest)
	b, err := RecordBytes(rec)
	require.NoError(t, err)
	assert.Contains(t, string(b), "intent.binding_digest="+digD+"\nintent.approval_digest="+linkApproval+"\nintent.decision_digest="+linkDecision+"\n")
}

func TestTheWriteLinkIsRequiredOfWritesAndOfWritesOnly(t *testing.T) {
	cases := map[string]struct {
		mut  func(*Config)
		req  func() map[string]any
		code string
	}{
		"a write without the link": {linking, func() map[string]any { return writeReq(false) }, CodeWriteLinkRequired},
		"a read with the link": {linking, func() map[string]any {
			r := baseReq()
			r["intent"].(map[string]any)["approval_digest"] = linkApproval
			r["intent"].(map[string]any)["decision_digest"] = linkDecision
			return r
		}, CodeWriteLinkRequired},
		"a link under a policy that records none": {nil, func() map[string]any { return writeReq(true) }, CodeWriteLinkRequired},
	}
	for name, c := range cases {
		r := newRig(t, c.mut)
		resp, _ := r.do(t, c.req())
		require.Equal(t, "denied", resp.Outcome, name)
		assert.Equal(t, c.code, resp.Denial.Code, name)
		r.assertNothingLeft(t)
	}
	// controls: a read under the policy, a write without a link under a policy that records none
	r := newRig(t, linking)
	resp, _ := r.do(t, baseReq())
	assert.Equal(t, "completed", resp.Outcome)
	assert.Nil(t, r.e.Log().Records()[0].Intent.ApprovalDigest)
	r = newRig(t, nil)
	resp, _ = r.do(t, writeReq(false))
	assert.Equal(t, "completed", resp.Outcome)
}

func TestAHalfOrMalformedLinkIsNotARequest(t *testing.T) {
	for name, mut := range map[string]func(map[string]any){
		"approval only":       func(i map[string]any) { delete(i, "decision_digest") },
		"decision only":       func(i map[string]any) { delete(i, "approval_digest") },
		"not a digest":        func(i map[string]any) { i["approval_digest"] = "approval" },
		"an uppercase digest": func(i map[string]any) { i["decision_digest"] = "sha256:" + strings.Repeat("AB", 32) },
	} {
		r := newRig(t, linking)
		req := writeReq(true)
		mut(req["intent"].(map[string]any))
		raw, _ := json.Marshal(req)
		out := r.e.Handle(stepFor(context.Background(), raw), raw)
		assert.Contains(t, string(out), "REQUEST_INVALID", name)
		r.assertNothingLeft(t)
	}
	// a record that carries only half the link cannot be written
	a := linkApproval
	rec := baseRecord()
	rec.Intent.ApprovalDigest = &a
	_, err := RecordBytes(rec)
	assert.ErrorIs(t, err, ErrBadValue)
	// a policy that records the link needs a record form
	p := refPolicy()
	p.RecordWriteLink = true
	assert.Error(t, p.Validate())
	p.RecordVersion = RecordFormQuery
	assert.NoError(t, p.Validate())
	assert.NotContains(t, string(refPolicy().Bytes()), "record_write_link")
}
