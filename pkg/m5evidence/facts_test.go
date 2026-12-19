package m5evidence_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/m5evidence"
)

func TestTheFactsAreThoseOfTheVerifiedPackage(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	require.Equal(t, controlledwrite.StateCompleted, out.State)
	res, f := m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(x.createPackage(out)), x.policy())
	require.True(t, res.Accepted)
	require.NotNil(t, f)
	assert.Equal(t, m5evidence.KindCreate, f.Kind)
	assert.Equal(t, out.Record.ApprovalDigest, f.Approval)
	assert.Equal(t, out.Record.DecisionDigest, f.Decision)
	assert.Equal(t, out.Record.RequestBodySHA256, f.RequestBodySHA256)
	assert.Equal(t, out.Record.Status, f.Status)
	assert.Equal(t, e2eTarget, f.Target)
	require.Len(t, f.Ledger, 2)
	assert.Equal(t, "RESERVED", f.Ledger[0].State)
	assert.Equal(t, "COMPLETED", f.Ledger[1].State)
	assert.Equal(t, out.Record.ApprovalDigest, f.Ledger[1].Approval)
	// a refused package has no facts, and an unknown kind is refused
	bad := x.createPackage(out)
	bad["sent_body.bin"] = append(bad["sent_body.bin"], ' ')
	res, f = m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(bad), x.policy())
	assert.False(t, res.Accepted)
	assert.Nil(t, f)
	res, f = m5evidence.VerifyFacts("delete", mapFS(x.createPackage(out)), x.policy())
	assert.False(t, res.Accepted)
	assert.Nil(t, f)
}

func TestTheFactsOfAResolutionNameTheWriteItClosed(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	files, _ := x.resolve(out, "EFFECTED", []byte("the provider says: EFFECTED"))
	res, f := m5evidence.VerifyFacts(m5evidence.KindResolution, mapFS(files), x.policy())
	require.True(t, res.Accepted, "%s %s", res.Code, res.Detail)
	assert.Equal(t, out.Record.ApprovalDigest, f.ResolvesApproval)
	assert.Equal(t, out.Record.DecisionDigest, f.ResolvesDecision)
	assert.NotEqual(t, f.Approval, f.ResolvesApproval, "the resolver's own Approval is another one")
	states := []string{}
	for _, e := range f.Ledger {
		states = append(states, e.State)
	}
	assert.Equal(t, []string{"RESERVED", "UNCERTAIN", "RESOLVED"}, states)
}
