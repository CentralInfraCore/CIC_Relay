package m5evidence

import (
	"github.com/stretchr/testify/require"
	"testing"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
)

// the target of the baseline execution
const baseTarget = "update-resource|res-1"

// pl is a ledger entry of an earlier approval ("e") on the target of the baseline execution.
func pl(l ledgerLine) ledgerLine {
	l.Approval, l.Decision, l.Target = hx("e"), hx("f"), baseTarget
	return l
}

var (
	reservedPrior  = pl(ledgerLine{State: "RESERVED"})
	createdPrior   = pl(ledgerLine{State: "RESERVED", Creates: true})
	uncertainPrior = pl(ledgerLine{State: "UNCERTAIN", Reason: "timeout"})
	refusedPrior   = pl(ledgerLine{State: "REFUSED", Reason: "POLICY_BINDING", Evidence: hx("4")})
	resolvedPrior  = pl(ledgerLine{State: "RESOLVED", Outcome: "NOT_EFFECTED", Evidence: hx("1"), Document: hx("2"), Resolver: hx("3")})
)

func with(l ledgerLine, f func(*ledgerLine)) ledgerLine { f(&l); return l }

// TestLedgerResolution covers the v6 ledger entries: a target that an UNCERTAIN write left is closed until a resolution.
func TestLedgerResolution(t *testing.T) {
	t.Run("an UNCERTAIN write resolved before this execution is accepted", func(t *testing.T) {
		s := newSpec()
		s.prior = []ledgerLine{reservedPrior, uncertainPrior, resolvedPrior}
		accept(t, build(t, s).check())
	})
	t.Run("a create that completed with 201 occupies the target", func(t *testing.T) {
		s := newSpec()
		s.prior = []ledgerLine{createdPrior, pl(ledgerLine{State: "COMPLETED", Status: 201, ETag: "e", OPC: "o"})}
		need(t, build(t, s).check(), approvalid.CodeLedgerCorrupt)
	})
	t.Run("a create that completed with a 400 does not occupy it", func(t *testing.T) {
		s := newSpec()
		s.prior = []ledgerLine{createdPrior, pl(ledgerLine{State: "COMPLETED", Status: 400, ETag: "e", OPC: "o"})}
		accept(t, build(t, s).check())
	})
	t.Run("an update that completed does not occupy it", func(t *testing.T) {
		s := newSpec()
		s.prior = []ledgerLine{reservedPrior, pl(ledgerLine{State: "COMPLETED", Status: 200, ETag: "e", OPC: "o"})}
		accept(t, build(t, s).check())
	})
	t.Run("an effected create resolved before this execution occupies the target", func(t *testing.T) {
		s := newSpec()
		s.prior = []ledgerLine{createdPrior, uncertainPrior, with(resolvedPrior, func(l *ledgerLine) { l.Outcome = "EFFECTED" })}
		need(t, build(t, s).check(), approvalid.CodeLedgerCorrupt)
	})
	t.Run("a write refused before the transport frees the target", func(t *testing.T) {
		s := newSpec()
		s.prior = []ledgerLine{reservedPrior, refusedPrior}
		accept(t, build(t, s).check())
	})
	cases := []struct {
		name  string
		prior []ledgerLine
		want  string
	}{
		{"a refusal without the interaction digest", []ledgerLine{reservedPrior, with(refusedPrior, func(l *ledgerLine) { l.Evidence = "" })}, approvalid.CodeLedgerCorrupt},
		{"a refusal without a code", []ledgerLine{reservedPrior, with(refusedPrior, func(l *ledgerLine) { l.Reason = "" })}, approvalid.CodeLedgerCorrupt},
		{"a refusal for an approval that is not reserved", []ledgerLine{refusedPrior}, approvalid.CodeLedgerCorrupt},
		{"a refusal that carries an outcome", []ledgerLine{reservedPrior, with(refusedPrior, func(l *ledgerLine) { l.Outcome = "EFFECTED" })}, approvalid.CodeLedgerCorrupt},
		{"this execution reserved a target an unresolved UNCERTAIN write holds", []ledgerLine{reservedPrior, uncertainPrior}, approvalid.CodeLedgerCorrupt},
		{"a resolution with an unknown outcome", []ledgerLine{reservedPrior, uncertainPrior, with(resolvedPrior, func(l *ledgerLine) { l.Outcome = "MAYBE" })}, approvalid.CodeLedgerCorrupt},
		{"a resolution without an evidence digest", []ledgerLine{reservedPrior, uncertainPrior, with(resolvedPrior, func(l *ledgerLine) { l.Evidence = "" })}, approvalid.CodeLedgerCorrupt},
		{"a resolution of an approval that is not UNCERTAIN", []ledgerLine{reservedPrior, resolvedPrior}, approvalid.CodeLedgerCorrupt},
		{"the resolver approval was used before", []ledgerLine{reservedPrior, uncertainPrior, with(resolvedPrior, func(l *ledgerLine) { l.Resolver = hx("a") })}, ReasonApprovalReused},
		{"a resolution member on a RESERVED entry", []ledgerLine{with(reservedPrior, func(l *ledgerLine) { l.Outcome = "EFFECTED" })}, approvalid.CodeLedgerCorrupt},
		{"the creates mark on an UNCERTAIN entry", []ledgerLine{reservedPrior, with(uncertainPrior, func(l *ledgerLine) { l.Creates = true })}, approvalid.CodeLedgerCorrupt},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newSpec()
			s.prior = c.prior
			need(t, build(t, s).check(), c.want)
		})
	}
}

// TestAContractOfTheCreateOnlyKindIsVerifiedLikeAnyOther: the offline verifier admits a KindContractV3 contract through the same
// pinned admission and runs the whole derivation on it; the V2 baseline is unchanged.
func TestAContractOfTheCreateOnlyKindIsVerifiedLikeAnyOther(t *testing.T) {
	s := newSpec()
	c := baseContract()
	c["kind"] = realizationrel.KindContractV3
	for _, m := range c["members"].([]any) {
		m.(map[string]any)["create_only"] = []any{}
	}
	s.contract = c
	accept(t, build(t, s).check())
	// an UPDATE that changes a path the contract classes create-only is refused by the verifier too
	s2 := newSpec()
	c2 := baseContract()
	c2["kind"] = realizationrel.KindContractV3
	for _, m := range c2["members"].([]any) {
		m.(map[string]any)["create_only"] = []any{}
	}
	mem := c2["members"].([]any)[0].(map[string]any)
	mem["mutable"], mem["create_only"] = []any{}, []any{"freeformTags.env"}
	s2.contract = c2
	r := build(t, s2).check()
	need(t, r, "PRR_DERIVATION_MISMATCH")
	require.Contains(t, r.Detail, "DERIVE_CREATE_ONLY", "the derivation refuses it for the create-only class, not for another reason")
}
