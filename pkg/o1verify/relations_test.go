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
	"centralrelay/pkg/m5evidence"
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

// roleOf is the expected relation of one binding, by the role of the parent's logical name.
func roleOf(approval, member, op, name string) map[string][]m5evidence.Role {
	return map[string][]m5evidence.Role{approval: {{Member: member, Op: op, Token: "cic-ref:" + rrScope + ":" + name}}}
}

// The subnet an answer names is compared with the role the signer expected, for a created object (the signed desired state's reference) and
// for an adopted one (the signed AdoptDecision): the role's current holder is conformant, another held subnet is drift, and an unbound,
// ended, foreign or unnamed parent, a role nobody holds, an object with no signed expectation (an adopted one included) are never
// conformant. What an adoption observed proves nothing.
func TestAnObservedRelationIsComparedWithTheSignedRole(t *testing.T) {
	real := rrDigest("9")
	ledger := relLedger(t, real)
	pin := *rrPin(real)
	rel := RelationPin{ObservedKind: "cic:compute:instance", Member: "subnetId", ParentOperation: "create_subnet"}
	created := roleOf(rrDigest("4"), "/subnet", "create_subnet", "prod-subnet")
	adopted := roleOf(rrDigest("6"), "subnetId", "", "prod-subnet")
	n := uint64(len(splitLines(ledger)))
	for name, c := range map[string]struct {
		roles         map[string][]m5evidence.Role
		through       uint64
		child, parent string
		verdict       string
	}{
		"a created object, the role's holder":     {created, 0, rlInst, rlSubnet, RelationConformant},
		"a created object, another held subnet":   {created, 0, rlInst, rlOther, RelationDrift},
		"an adopted object, the role's holder":    {adopted, 0, rlAdopted, rlSubnet, RelationConformant},
		"an adopted object, another held subnet":  {adopted, 0, rlAdopted, rlOther, RelationDrift},
		"an adopted object with no signed role":   {nil, 0, rlAdopted, rlSubnet, RelationNotVerified},
		"an adopted object, the role it observed": {nil, 0, rlAdopted, rlSubnet, RelationNotVerified},
		"an object of another kind is named":      {created, 0, rlInst, rlBare, RelationNotVerified},
		"a role whose holder's binding ended":     {roleOf(rrDigest("4"), "/subnet", "create_subnet", "gone-subnet"), 0, rlInst, rlSubnet, RelationNotVerified},
		"a subnet nobody bound":                   {created, 0, rlInst, "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaanobody", RelationNotVerified},
		"a subnet whose binding ended":            {created, 0, rlInst, rlGone, RelationNotVerified},
		"the answer names no parent":              {created, 0, rlInst, "", RelationNotVerified},
		"a role nobody holds":                     {roleOf(rrDigest("4"), "/subnet", "create_subnet", "nobody-subnet"), 0, rlInst, rlSubnet, RelationNotVerified},
		"a role of another scope":                 {map[string][]m5evidence.Role{rrDigest("4"): {{Op: "create_subnet", Token: "cic-ref:ocid1.compartment.oc1..zzzzzzzz:prod-subnet"}}}, 0, rlInst, rlSubnet, RelationNotVerified},
		"a role of another operation is not read": {roleOf(rrDigest("4"), "/subnet", "create_vcn", "prod-subnet"), 0, rlInst, rlSubnet, RelationNotVerified},
		"an object the ledger does not hold":      {created, 0, "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaazzzz", rlSubnet, RelationNotVerified},
		"before the instance was bound":           {created, 3, rlInst, rlSubnet, RelationNotVerified},
		"the subnet that ended, before it ended":  {roleOf(rrDigest("4"), "/subnet", "create_subnet", "prod-subnet"), n - 3, rlInst, rlGone, RelationDrift},
	} {
		verdict, detail := judgeRelation(ledger, c.through, pin, rel, c.roles, c.child, c.parent)
		assert.Equal(t, c.verdict, verdict, "%s: %s", name, detail)
		if c.verdict != RelationConformant {
			assert.NotEmpty(t, detail, name)
		}
	}
	other := pin
	other.Realization = rrDigest("8")
	verdict, _ := judgeRelation(ledger, 0, other, rel, created, rlInst, rlSubnet)
	assert.Equal(t, RelationNotVerified, verdict, "another realization's bindings are not read")
	// a parent recreated under the same name: the role is met by the new holder, not by the identifier the signer never wrote
	recreated := relLedgerRecreated(t, real)
	verdict, detail := judgeRelation(recreated, 0, pin, rel, created, rlInst, rlOther)
	assert.Equal(t, RelationConformant, verdict, detail)
	verdict, _ = judgeRelation(recreated, 0, pin, rel, created, rlInst, rlSubnet)
	assert.Equal(t, RelationNotVerified, verdict, "the old identifier no longer holds the role")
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
	assert.Equal(t, ClaimNotEstablished, relationClaim(nil, nil, true, true).Status)
	assert.False(t, relationClaim(nil, nil, true, true).Mandatory)
	pin := &ReferencePolicy{Relations: []RelationPin{{ObservedKind: "k"}}}
	c := relationClaim(pin, nil, true, true)
	assert.True(t, c.Mandatory)
	assert.Equal(t, ReasonNoRelationObserved, c.Reason)
	assert.Equal(t, ReasonEvidenceNotVerified, relationClaim(pin, []relationResult{{verdict: RelationConformant}}, false, true).Reason)
	c = relationClaim(pin, []relationResult{{step: 1, verdict: RelationConformant}}, true, true)
	assert.Equal(t, ClaimEstablished, c.Status)
	c = relationClaim(pin, []relationResult{{step: 1, verdict: RelationConformant}, {step: 2, verdict: RelationDrift, detail: "x"}}, true, true)
	assert.Equal(t, ClaimNotEstablished, c.Status)
	assert.Contains(t, c.Reason, RelationDrift)
	assert.Equal(t, AcceptanceNotAccepted, fullAcceptance(AcceptanceAccepted, []Claim{c}), "a mandatory relation claim that is open refuses the full acceptance")
}

// F-02 (independent review): a conformant relation read from an effective configuration that is not established is not a shown relation.
// The same observation with the configuration established is the positive control; the claim is mandatory either way.
func TestARelationReadFromAnUnestablishedEffectiveConfigIsNotShown(t *testing.T) {
	pin := &ReferencePolicy{Relations: []RelationPin{{ObservedKind: "k"}}}
	conformant := []relationResult{{step: 1, verdict: RelationConformant}}
	c := relationClaim(pin, conformant, true, false)
	assert.Equal(t, ClaimNotEstablished, c.Status)
	assert.True(t, c.Mandatory)
	assert.Equal(t, ReasonRelationNeedsEffectiveConfig, c.Reason)
	assert.Equal(t, AcceptanceNotAccepted, fullAcceptance(AcceptanceAccepted, []Claim{c}), "the full acceptance is refused too")
	c = relationClaim(pin, conformant, true, true)
	assert.Equal(t, ClaimEstablished, c.Status, "positive control: the same observation with the configuration established")
	assert.Equal(t, ReasonEvidenceNotVerified, relationClaim(pin, conformant, false, false).Reason, "unverified evidence is named first")
}

// relLedgerRecreated is a ledger where the logical name of the production subnet is held by another identifier than the one the instance's
// create was first reserved with: the role is the same, its holder is not.
func relLedgerRecreated(t *testing.T, realization string) []byte {
	t.Helper()
	dir := t.TempDir()
	l, err := approvalledger.Open(dir)
	require.NoError(t, err)
	ctx := context.Background()
	mk := func(n, target string) approvalid.Ref {
		return approvalid.Ref{ApprovalDigest: rrDigest(n), DecisionDigest: rrDigest("d" + n), Target: target}
	}
	for _, c := range []struct{ n, target, id string }{
		{"1", "create_subnet|create@" + rrScope + "/prod-subnet", rlOther},
		{"4", "create_instance|create@" + rrScope + "/prod-instance", rlInst},
	} {
		ref := mk(c.n, c.target)
		require.NoError(t, l.ReserveCreate(ctx, ref))
		require.NoError(t, l.Complete(ref, 201, "e", "o"))
		require.NoError(t, l.BindCreated(ref.ApprovalDigest, approvalledger.Binding{Object: "obj|" + c.id, EvidenceDigest: rrDigest("e" + c.n), Realization: realization}))
	}
	require.NoError(t, l.Close())
	raw, err := os.ReadFile(filepath.Join(dir, "approvals.ledger"))
	require.NoError(t, err)
	return raw
}
