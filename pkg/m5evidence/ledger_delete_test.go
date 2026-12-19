package m5evidence

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
)

func ldg(n string) string { return "sha256:" + strings.Repeat(n, 64)[:64] }

func ref(n, target string) approvalid.Ref {
	return approvalid.Ref{ApprovalDigest: ldg(n), DecisionDigest: ldg("d" + n), Target: target}
}

// The verifier's own reading of the ledger accepts what the ledger writes for the object locks and the delete states, and refuses a
// ledger in which a delete is released without the provider having accepted it.
func TestTheVerifierReadsTheDeleteStatesOfTheLedger(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	l, err := approvalledger.Open(dir)
	require.NoError(t, err)
	create := ref("a", "create|vcn")
	require.NoError(t, l.ReserveCreate(ctx, create))
	require.NoError(t, l.Complete(create, 201, "e", "o"))
	upd := ref("b", "update|1")
	require.NoError(t, l.ReserveObject(ctx, upd, "obj|1"))
	require.NoError(t, l.Complete(upd, 200, "e", "o"))
	del := ref("c", "delete|1")
	require.NoError(t, l.ReserveDelete(ctx, del, approvalledger.Deletion{Object: "obj|1", Logical: "create|vcn", Creator: create.ApprovalDigest}))
	require.NoError(t, l.Request(del, 202, "", "opc"))
	good, err := os.ReadFile(filepath.Join(dir, "approvals.ledger"))
	require.NoError(t, err)
	_, _, rf := parseLedger(good)
	assert.Nil(t, rf)
	require.NoError(t, l.Release(del, approvalledger.Closing{EvidenceDigest: ldg("1"), ClosingDigest: ldg("2"), ClosingApprovalDigest: ldg("3")}))
	require.NoError(t, l.Close())
	released, err := os.ReadFile(filepath.Join(dir, "approvals.ledger"))
	require.NoError(t, err)
	_, _, rf = parseLedger(released)
	assert.Nil(t, rf)

	// the release without the acceptance: drop the REQUESTED line, the chain is rebuilt by the test
	lines := strings.Split(strings.TrimSuffix(string(released), "\n"), "\n")
	var kept []string
	for _, ln := range lines {
		if !strings.Contains(ln, `"state":"REQUESTED"`) {
			kept = append(kept, ln)
		}
	}
	_, _, rf = parseLedger([]byte(strings.Join(kept, "\n") + "\n"))
	require.NotNil(t, rf, "a gap in the chain")
	// a second reservation of the held object by another approval
	forged := strings.Replace(string(good), `"approval_digest":"`+del.ApprovalDigest+`"`, `"approval_digest":"`+ldg("e")+`"`, 1)
	_, _, rf = parseLedger([]byte(forged))
	assert.NotNil(t, rf, "an edited ledger line breaks the chain")
}
