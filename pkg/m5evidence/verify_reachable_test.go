// Reachable verifier behaviour that no other test pinned: found by killing mutants once claimed equivalent (CIR-01 review).
package m5evidence_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// With two parents neither held by the parent's kind, the refusal names the parent of the first member in sorted order, every time.
func TestAnUnheldParentIsReportedInSortedMemberOrder(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(parentItem, nil)
	two := parentsPolicy(d, map[string]string{"a": "create-subnet", "b": "create-subnet"}, map[string]string{"a": "otherId", "b": "subnetId"})
	before := append(adoptedParent("parent-1", "create-subnet", "create-other"), adoptedParent("parent-2", "create-subnet", "create-other")...)
	files := withParents(t, good, before, "obj|parent-1 obj|parent-2")
	for i := 0; i < 64; i++ {
		r := m5evidence.VerifyAdoption(mapFS(files), two)
		require.Equal(t, m5evidence.ReasonReferenceUnbound, r.Code, r.Detail)
		require.True(t, strings.Contains(r.Detail, "obj|parent-2 "), "run %d: %s", i, r.Detail)
	}
}

// line 715: the create the Decision names, BOUND to another object after the delete was reserved (and before the release), is accepted by
// parseLedger (the logical target is still occupied by the create, the other object is not held), and the delete step refuses it
// (kills a942f9a9 condition-to-false).
func TestTheCreatorBoundToAnotherObjectAfterTheDeleteReservationIsRefused(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	ap := approvalOf(t, good)
	creator := d.marker
	files := copyFiles(good)
	relinkLedger(t, files, func(l []map[string]any) []map[string]any {
		var out []map[string]any
		var cre map[string]any
		for _, m := range l {
			if m["approval_digest"] == creator && m["state"] == "RESERVED" {
				cre = m
			}
			out = append(out, m)
			if m["approval_digest"] == ap && m["state"] == "RESERVED" {
				require.NotNil(t, cre)
				out = append(out, map[string]any{"state": "BOUND", "approval_digest": creator, "decision_digest": cre["decision_digest"], "target": cre["target"],
					"object": "obj|thing-other", "evidence_digest": hexOf([]byte("bind"))})
			}
		}
		return out
	})
	r := m5evidence.VerifyDelete(mapFS(files), d.policy())
	refusedAt(t, r, m5evidence.ReasonBindingNotProven, "ledger")
	assert.Contains(t, r.Detail, "is bound to another object than the one deleted")
}
