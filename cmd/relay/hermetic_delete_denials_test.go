package main

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A delete the controller denies is answered with the stage and the code of the denial, sends nothing, and leaves the object free: each of the
// ways a Decision can be wrong about the object, the binding, the window or the observed state.

func TestADeleteTheControllerDeniesSendsNothingAndLeavesTheObjectFree(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.hermeticCreated(t)
	e.d.writeStatus = 202
	sent, signed := len(e.d.seen), len(e.sg.signed)
	for name, mut := range map[string]func(m map[string]any){
		"another resource": func(m map[string]any) { m["resource_id"] = "ocid1.vcn.oc1..another" },
		"another binding": func(m map[string]any) {
			m["binding_digest"] = "sha256:" + "00000000000000000000000000000000000000000000000000000000000000ff"
		},
		"an operation nobody pins": func(m map[string]any) { m["operation"] = "delete_everything" },
		"the window not yet open": func(m map[string]any) {
			m["not_before"], m["not_after"] = "2026-12-12T11:00:00Z", "2026-12-12T11:30:00Z"
		},
		"the window closed": func(m map[string]any) {
			m["not_before"], m["not_after"] = "2026-12-12T08:00:00Z", "2026-12-12T09:00:00Z"
		},
		"another observed state": func(m map[string]any) {
			m["observe_digest"] = "sha256:00000000000000000000000000000000000000000000000000000000000000ee"
		},
		"another contract": func(m map[string]any) {
			m["member_contract_digest"] = "sha256:00000000000000000000000000000000000000000000000000000000000000dd"
		},
		"another bundle version":    func(m map[string]any) { m["bundle_version"] = uint64(99) },
		"declared effects not told": func(m map[string]any) { m["declared_effects"] = []any{"something"} },
	} {
		d := e.deleteDocuments(t, marker, mut)
		code, body := e.deleteVCN(d, hermeticDeleteInput(t, vcnEtagBefore))
		assert.GreaterOrEqual(t, code, 400, "%s: %v", name, body)
		assert.Len(t, e.d.seen, sent, "%s: nothing reached the provider", name)
		assert.Len(t, e.sg.signed, signed, "%s: nothing was signed", name)
		st, _ := controlledWriteLedger.State(d.approvalDigest)
		assert.NotEqual(t, "REQUESTED", string(st), name)
	}
	// a Decision that is right is still taken after all of them
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, hermeticDeleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "REQUESTED", body["state"])

	// the Approval of a Decision that was not made for it
	d1 := e.deleteDocuments(t, marker, nil)
	d2 := e.deleteDocuments(t, marker, func(m map[string]any) { m["resource_id"] = vcnID })
	d1.approval = d2.approval
	code, body = e.deleteVCN(d1, hermeticDeleteInput(t, vcnEtagBefore))
	assert.GreaterOrEqual(t, code, 400, "%v", body)
}
