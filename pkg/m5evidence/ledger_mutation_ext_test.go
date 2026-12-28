package m5evidence_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
)

// The binding of a created object is a later entry of the create, not its outcome: a create package whose ledger has since bound the
// object still verifies on the create's COMPLETED entry.
func TestACreatePackageVerifiesOnItsCompletionAfterTheLedgerBoundItsObject(t *testing.T) {
	x := newWorld(t)
	good := x.createPackage(x.create(e2eName))
	lines := strings.Split(strings.TrimSuffix(string(good["ledger.log"]), "\n"), "\n")
	var res map[string]any
	for _, l := range lines {
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m))
		if m["state"] == "RESERVED" && m["creates"] == true {
			res = m
		}
	}
	require.NotNil(t, res, "the create's reservation")
	prev := hexOf([]byte(lines[len(lines)-1]))
	bound := js(t, map[string]any{"seq": len(lines) + 1, "state": "BOUND", "approval_digest": res["approval_digest"], "decision_digest": res["decision_digest"],
		"target": res["target"], "prev_digest": prev, "object": "obj|ocid1.vcn.oc1..bound", "evidence_digest": hexOf([]byte("the read that bound it"))})
	files := map[string][]byte{}
	for k, v := range good {
		files[k] = v
	}
	files["ledger.log"] = append(append([]byte{}, good["ledger.log"]...), append(bound, '\n')...)
	files["ledger.highwater"] = js(t, map[string]any{"seq": len(lines) + 1, "head_digest": hexOf(bound)})
	r := m5evidence.VerifyCreate(mapFS(files), x.policy())
	require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
}
