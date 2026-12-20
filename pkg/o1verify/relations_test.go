package o1verify

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
)

const (
	rlSubnet  = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaprod"
	rlOther   = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaother"
	rlGone    = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaagone"
	rlInst    = "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaaexample"
	rlAdopted = "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaaadopted"
	rlBare    = "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaabare"
)

// relLedger writes the ledger of a host: two subnets, an instance created in the first, an instance created with no parent, an adopted
// instance, and the first subnet's instance gone later together with a third subnet that ends.
func relLedger(t *testing.T, realization string) []byte {
	t.Helper()
	dir := t.TempDir()
	l, err := approvalledger.Open(dir)
	require.NoError(t, err)
	ctx := context.Background()
	ref := func(n, target string) approvalid.Ref {
		return approvalid.Ref{ApprovalDigest: rrDigest(n), DecisionDigest: rrDigest("d" + n), Target: target}
	}
	create := func(n, op, name, id string, parents ...string) approvalid.Ref {
		r := ref(n, op+"|create@"+rrScope+"/"+name)
		if len(parents) > 0 {
			require.NoError(t, l.ReserveCreateRefs(ctx, r, parents, realization))
		} else {
			require.NoError(t, l.ReserveCreate(ctx, r))
		}
		require.NoError(t, l.Complete(r, 201, "e", "o"))
		require.NoError(t, l.BindCreated(r.ApprovalDigest, approvalledger.Binding{Object: "obj|" + id, EvidenceDigest: rrDigest("e" + n), Realization: realization}))
		return r
	}
	create("1", "create_subnet", "prod-subnet", rlSubnet)
	create("2", "create_subnet", "other-subnet", rlOther)
	gone := create("3", "create_subnet", "gone-subnet", rlGone)
	create("4", "create_instance", "prod-instance", rlInst, "obj|"+rlSubnet)
	create("5", "create_instance", "bare-instance", rlBare)
	require.NoError(t, l.Adopt(ref("6", "create_instance|adopt@"+rrScope+"/x/"+rlAdopted), approvalledger.Adoption{Object: "obj|" + rlAdopted,
		Logical: "create_instance|create@" + rrScope + "/adopted-instance", EvidenceDigest: rrDigest("e6"), Realization: realization, Refs: []string{"obj|" + rlSubnet}}))
	del := ref("7", "delete_subnet|delete@"+rrScope+"/gone-subnet/"+rlGone)
	require.NoError(t, l.ReserveDelete(ctx, del, approvalledger.Deletion{Object: "obj|" + rlGone, Logical: gone.Target, Creator: gone.ApprovalDigest}))
	require.NoError(t, l.Request(del, 202, "", "opc"))
	require.NoError(t, l.Release(del, approvalledger.Closing{EvidenceDigest: rrDigest("1"), ClosingDigest: rrDigest("b"), ClosingApprovalDigest: rrDigest("c")}))
	require.NoError(t, l.Close())
	raw, err := os.ReadFile(filepath.Join(dir, "approvals.ledger"))
	require.NoError(t, err)
	return raw
}

// The subnet an instance's answer names is compared with the parents its create was reserved with: the expected one is conformant, another
// held subnet is drift, and an unbound, ended, foreign or unnamed parent, an instance without an authorised expectation and an adopted one
// are never conformant.
func TestAnObservedRelationIsComparedWithTheAuthorisedExpectation(t *testing.T) {
	real := rrDigest("9")
	ledger := relLedger(t, real)
	pin := *rrPin(real)
	rel := RelationPin{ObservedKind: "cic:compute:instance", Member: "subnetId", ParentOperation: "create_subnet"}
	n := uint64(len(splitLines(ledger)))
	for name, c := range map[string]struct {
		through       uint64
		child, parent string
		verdict       string
	}{
		"the expected subnet":                    {0, rlInst, rlSubnet, RelationConformant},
		"another held subnet":                    {0, rlInst, rlOther, RelationDrift},
		"a subnet nobody bound":                  {0, rlInst, "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaanobody", RelationNotVerified},
		"a subnet whose binding ended":           {0, rlInst, rlGone, RelationNotVerified},
		"the answer names no parent":             {0, rlInst, "", RelationNotVerified},
		"an instance created with no parent":     {0, rlBare, rlSubnet, RelationNotVerified},
		"an adopted instance":                    {0, rlAdopted, rlSubnet, RelationNotVerified},
		"an object the ledger does not hold":     {0, "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaazzzz", rlSubnet, RelationNotVerified},
		"before the instance was bound":          {3, rlInst, rlSubnet, RelationNotVerified},
		"the subnet that ended, before it ended": {n - 3, rlInst, rlGone, RelationDrift},
	} {
		verdict, detail := judgeRelation(ledger, c.through, pin, rel, c.child, c.parent)
		assert.Equal(t, c.verdict, verdict, "%s: %s", name, detail)
		if c.verdict != RelationConformant {
			assert.NotEmpty(t, detail, name)
		}
	}
	other := pin
	other.Realization = rrDigest("8")
	verdict, _ := judgeRelation(ledger, 0, other, rel, rlInst, rlSubnet)
	assert.Equal(t, RelationNotVerified, verdict, "another realization's bindings are not read")
	third := pin
	third.ScopeID = "ocid1.compartment.oc1..other"
	verdict, _ = judgeRelation(ledger, 0, third, rel, rlInst, rlSubnet)
	assert.Equal(t, RelationNotVerified, verdict, "another scope's parents are not the parents")
}

// splitLines are the lines of a ledger.
func splitLines(raw []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, b := range raw {
		if b == '\n' {
			out = append(out, raw[start:i])
			start = i + 1
		}
	}
	return out
}

// The claim exists where a relation is pinned, is mandatory then, holds only when every observed relation is conformant, and says why not.
func TestTheRelationClaimNamesWhatWasNotShown(t *testing.T) {
	assert.Equal(t, ClaimNotEstablished, relationClaim(nil, nil, true).Status)
	assert.False(t, relationClaim(nil, nil, true).Mandatory)
	pin := &ReferencePolicy{Relations: []RelationPin{{ObservedKind: "k"}}}
	c := relationClaim(pin, nil, true)
	assert.True(t, c.Mandatory)
	assert.Equal(t, ReasonNoRelationObserved, c.Reason)
	assert.Equal(t, ReasonEvidenceNotVerified, relationClaim(pin, []relationResult{{verdict: RelationConformant}}, false).Reason)
	c = relationClaim(pin, []relationResult{{step: 1, verdict: RelationConformant}}, true)
	assert.Equal(t, ClaimEstablished, c.Status)
	c = relationClaim(pin, []relationResult{{step: 1, verdict: RelationConformant}, {step: 2, verdict: RelationDrift, detail: "x"}}, true)
	assert.Equal(t, ClaimNotEstablished, c.Status)
	assert.Contains(t, c.Reason, RelationDrift)
	assert.Equal(t, AcceptanceNotAccepted, fullAcceptance(AcceptanceAccepted, []Claim{c}), "a mandatory relation claim that is open refuses the full acceptance")
}
