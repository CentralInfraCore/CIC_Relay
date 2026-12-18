package approvalledger

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"centralrelay/pkg/approvalid"
)

// uncertainCreate leaves an UNCERTAIN create on target and returns its ref.
func uncertainCreate(t *testing.T, l *Ledger, n, target string) approvalid.Ref {
	t.Helper()
	r := mkref(n, target)
	wantCode(t, l.ReserveCreate(context.Background(), r), "")
	wantCode(t, l.MarkUncertain(r, "timeout"), "")
	return r
}

func resolution(outcome, n string) Resolution {
	return Resolution{Outcome: outcome, EvidenceDigest: dg("evidence-" + n), ResolutionDigest: dg("resolution-" + n), ResolverApprovalDigest: dg("resolver-" + n)}
}

// TestUncertainBlocksNewApproval: the E2 rule. An UNCERTAIN write closes its target for every later approval, for a
// create and for an update alike, and neither a new approval nor the passing of the process does reopen it.
func TestUncertainBlocksNewApproval(t *testing.T) {
	for _, create := range []bool{true, false} {
		l, dir := openDir(t)
		r := mkref("a", "op|t")
		if create {
			wantCode(t, l.ReserveCreate(context.Background(), r), "")
		} else {
			wantCode(t, l.Reserve(context.Background(), r), "")
		}
		wantCode(t, l.MarkUncertain(r, "timeout"), "")
		wantCode(t, l.Reserve(context.Background(), mkref("b", "op|t")), approvalid.CodeTargetUncertain)
		wantCode(t, l.ReserveCreate(context.Background(), mkref("c", "op|t")), approvalid.CodeTargetUncertain)
		wantCode(t, l.Reserve(context.Background(), mkref("d", "op|other")), "") // control: another target is not affected
		l.Close()
		l2, err := Open(dir) // a restart does not release it either
		if err != nil {
			t.Fatal(err)
		}
		wantCode(t, l2.Reserve(context.Background(), mkref("e", "op|t")), approvalid.CodeTargetUncertain)
		l2.Close()
	}
}

// TestResolveNotEffectedFreesTarget: a resolution is the only way out, and it never makes the used approval usable.
func TestResolveNotEffectedFreesTarget(t *testing.T) {
	l, dir := openDir(t)
	r := uncertainCreate(t, l, "a", "op|t")
	wantCode(t, l.Resolve(r, resolution(OutcomeNotEffected, "a")), "")
	if s, _ := l.State(r.ApprovalDigest); s != StateResolved {
		t.Fatal(s)
	}
	wantCode(t, l.ReserveCreate(context.Background(), r), approvalid.CodeAlreadyConsumed)                                                                                   // the used approval stays consumed
	wantCode(t, l.ReserveCreate(context.Background(), mkref("b", "op|t")), "")                                                                                              // a new approval may use the freed target
	wantCode(t, l.Reserve(context.Background(), mkref("res", "op|x")), "")                                                                                                  // control: unrelated
	wantCode(t, l.Reserve(context.Background(), approvalid.Ref{ApprovalDigest: dg("resolver-a"), DecisionDigest: dg("d"), Target: "op|y"}), approvalid.CodeAlreadyConsumed) // the resolver approval is consumed
	l.Close()
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if s, _ := l2.State(r.ApprovalDigest); s != StateResolved {
		t.Fatal("a restart changed the state: ", s)
	}
	wantCode(t, l2.Reserve(context.Background(), r), approvalid.CodeAlreadyConsumed)
}

// TestResolveRefusals: N4, N5, N6 and the shape of a resolution.
func TestResolveRefusals(t *testing.T) {
	l, _ := openDir(t)
	reserved := mkref("r", "op|r")
	wantCode(t, l.Reserve(context.Background(), reserved), "")
	done := mkref("c", "op|c")
	wantCode(t, l.Reserve(context.Background(), done), "")
	wantCode(t, l.Complete(done, 200, "e", "o"), "")
	unc := uncertainCreate(t, l, "u", "op|u")

	good := resolution(OutcomeNotEffected, "u")
	cases := []struct {
		name string
		ref  approvalid.Ref
		res  Resolution
		want string
	}{
		{"approval is RESERVED", reserved, good, approvalid.CodeNotUncertain},
		{"approval is COMPLETED", done, good, approvalid.CodeNotUncertain},
		{"approval unknown", mkref("zz", "op|zz"), good, approvalid.CodeBadRef},
		{"ref of another decision", approvalid.Ref{ApprovalDigest: unc.ApprovalDigest, DecisionDigest: dg("other"), Target: unc.Target}, good, approvalid.CodeBadRef},
		{"unknown outcome", unc, Resolution{Outcome: "MAYBE", EvidenceDigest: good.EvidenceDigest, ResolutionDigest: good.ResolutionDigest, ResolverApprovalDigest: good.ResolverApprovalDigest}, approvalid.CodeBadRef},
		{"empty outcome", unc, Resolution{EvidenceDigest: good.EvidenceDigest, ResolutionDigest: good.ResolutionDigest, ResolverApprovalDigest: good.ResolverApprovalDigest}, approvalid.CodeBadRef},
		{"malformed evidence digest", unc, Resolution{Outcome: OutcomeEffected, EvidenceDigest: "x", ResolutionDigest: good.ResolutionDigest, ResolverApprovalDigest: good.ResolverApprovalDigest}, approvalid.CodeBadRef},
		{"missing resolver", unc, Resolution{Outcome: OutcomeEffected, EvidenceDigest: good.EvidenceDigest, ResolutionDigest: good.ResolutionDigest}, approvalid.CodeBadRef},
		{"the approval resolves itself", unc, Resolution{Outcome: OutcomeEffected, EvidenceDigest: good.EvidenceDigest, ResolutionDigest: good.ResolutionDigest, ResolverApprovalDigest: unc.ApprovalDigest}, approvalid.CodeBadRef},
		{"resolver is an already used approval", unc, Resolution{Outcome: OutcomeEffected, EvidenceDigest: good.EvidenceDigest, ResolutionDigest: good.ResolutionDigest, ResolverApprovalDigest: done.ApprovalDigest}, approvalid.CodeAlreadyConsumed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			seq, head := l.Head()
			wantCode(t, l.Resolve(c.ref, c.res), c.want)
			if s, h := l.Head(); s != seq || h != head {
				t.Fatal("a refused Resolve changed the ledger")
			}
		})
	}
	wantCode(t, l.Resolve(unc, good), "") // positive control after all refusals
	t.Run("second resolution of the same approval", func(t *testing.T) {
		wantCode(t, l.Resolve(unc, resolution(OutcomeNotEffected, "other")), approvalid.CodeNotUncertain)
	})
	t.Run("a resolver approval cannot resolve another uncertainty", func(t *testing.T) {
		u2 := uncertainCreate(t, l, "u2", "op|u2")
		r2 := resolution(OutcomeNotEffected, "u2")
		r2.ResolverApprovalDigest = good.ResolverApprovalDigest
		wantCode(t, l.Resolve(u2, r2), approvalid.CodeAlreadyConsumed)
	})
}

// TestCreateOccupiesTarget: N9, N10, N11.
func TestCreateOccupiesTarget(t *testing.T) {
	t.Run("a completed create occupies the logical target", func(t *testing.T) {
		l, _ := openDir(t)
		r := mkref("a", "op|@scope/t")
		wantCode(t, l.ReserveCreate(context.Background(), r), "")
		wantCode(t, l.Complete(r, 200, "e", "o"), "")
		wantCode(t, l.ReserveCreate(context.Background(), mkref("b", "op|@scope/t")), approvalid.CodeTargetOccupied)
		wantCode(t, l.Reserve(context.Background(), mkref("c", "op|@scope/t")), approvalid.CodeTargetOccupied)
		wantCode(t, l.ReserveCreate(context.Background(), mkref("d", "op|@scope/u")), "") // control
	})
	t.Run("a create that ended with a non-2xx status does not occupy", func(t *testing.T) {
		l, _ := openDir(t)
		r := mkref("a", "op|@scope/t")
		wantCode(t, l.ReserveCreate(context.Background(), r), "")
		wantCode(t, l.Complete(r, 400, "", "o"), "")
		wantCode(t, l.ReserveCreate(context.Background(), mkref("b", "op|@scope/t")), "")
	})
	t.Run("an update never occupies", func(t *testing.T) {
		l, _ := openDir(t)
		r := mkref("a", "op|t")
		wantCode(t, l.Reserve(context.Background(), r), "")
		wantCode(t, l.Complete(r, 200, "e", "o"), "")
		wantCode(t, l.Reserve(context.Background(), mkref("b", "op|t")), "") // the M5 behaviour is kept
	})
	t.Run("an effected create occupies, also after a restart", func(t *testing.T) {
		l, dir := openDir(t)
		u := uncertainCreate(t, l, "a", "op|@scope/t")
		wantCode(t, l.Resolve(u, resolution(OutcomeEffected, "a")), "")
		wantCode(t, l.ReserveCreate(context.Background(), mkref("b", "op|@scope/t")), approvalid.CodeTargetOccupied)
		l.Close()
		l2, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer l2.Close()
		wantCode(t, l2.ReserveCreate(context.Background(), mkref("c", "op|@scope/t")), approvalid.CodeTargetOccupied)
	})
	t.Run("an effected update frees the target", func(t *testing.T) {
		l, _ := openDir(t)
		r := mkref("a", "op|t")
		wantCode(t, l.Reserve(context.Background(), r), "")
		wantCode(t, l.MarkUncertain(r, "timeout"), "")
		wantCode(t, l.Resolve(r, resolution(OutcomeEffected, "a")), "")
		wantCode(t, l.Reserve(context.Background(), mkref("b", "op|t")), "")
	})
}

// TestResolutionIsCorruptionChecked: N12 and N13. The reader of the file refuses what the writer would not have written.
func TestResolutionIsCorruptionChecked(t *testing.T) {
	l, dir := openDir(t)
	u := uncertainCreate(t, l, "a", "op|t")
	wantCode(t, l.Resolve(u, resolution(OutcomeNotEffected, "a")), "")
	l.Close()
	path := filepath.Join(dir, ledgerName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"state":"RESOLVED"`) {
		t.Fatal("the resolution is not in the file")
	}
	for name, mut := range map[string]func(string) string{
		"an unknown outcome":                  func(s string) string { return strings.Replace(s, `"outcome":"NOT_EFFECTED"`, `"outcome":"MAYBE"`, 1) },
		"a changed evidence digest":           func(s string) string { return strings.Replace(s, dg("evidence-a"), dg("evidence-b"), 1) },
		"a resolver turned into the approval": func(s string) string { return strings.Replace(s, dg("resolver-a"), u.ApprovalDigest, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			dir2 := filepath.Join(t.TempDir(), "l")
			if err := os.MkdirAll(dir2, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{ledgerName, highWaterName} {
				b, err := os.ReadFile(filepath.Join(dir, f))
				if err != nil {
					t.Fatal(err)
				}
				if f == ledgerName {
					b = []byte(mut(string(b)))
				}
				if err := os.WriteFile(filepath.Join(dir2, f), b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if l2, err := Open(dir2); err == nil {
				l2.Close()
				t.Fatal("a tampered ledger was accepted")
			}
		})
	}
	t.Run("the untouched file opens", func(t *testing.T) {
		l2, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		l2.Close()
	})
}

// TestRefusedFreesTheTargetAndConsumesTheApproval: a write the host refused before the transport is not uncertain. The
// Approval is consumed for good, the target is free at once, and nothing needs resolving.
func TestRefusedFreesTheTargetAndConsumesTheApproval(t *testing.T) {
	for _, create := range []bool{true, false} {
		l, dir := openDir(t)
		r := mkref("a", "op|t")
		if create {
			wantCode(t, l.ReserveCreate(context.Background(), r), "")
		} else {
			wantCode(t, l.Reserve(context.Background(), r), "")
		}
		wantCode(t, l.MarkRefused(r, "POLICY_BINDING", dg("interaction")), "")
		if s, _ := l.State(r.ApprovalDigest); s != StateRefused {
			t.Fatal(s)
		}
		wantCode(t, l.Reserve(context.Background(), r), approvalid.CodeAlreadyConsumed)             // the Approval is not reusable
		wantCode(t, l.MarkUncertain(r, "late"), approvalid.CodeAlreadyConsumed)                     // and no other end follows
		wantCode(t, l.Resolve(r, resolution(OutcomeNotEffected, "a")), approvalid.CodeNotUncertain) // nothing to resolve
		wantCode(t, l.ReserveCreate(context.Background(), mkref("b", "op|t")), "")                  // the target is free: nothing happened
		l.Close()
		l2, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		if s, _ := l2.State(r.ApprovalDigest); s != StateRefused {
			t.Fatal("a restart changed the state: ", s)
		}
		wantCode(t, l2.Reserve(context.Background(), r), approvalid.CodeAlreadyConsumed)
		l2.Close()
	}
}

func TestRefusedRefusals(t *testing.T) {
	l, _ := openDir(t)
	free := mkref("f", "op|f")
	wantCode(t, l.Reserve(context.Background(), mkref("r", "op|r")), "") // reserved, so only the malformed refusal itself can fail
	for name, f := range map[string]func() error{
		"not reserved":          func() error { return l.MarkRefused(free, "C", dg("i")) },
		"empty code":            func() error { return l.MarkRefused(mkref("r", "op|r"), "", dg("i")) },
		"malformed interaction": func() error { return l.MarkRefused(mkref("r", "op|r"), "C", "x") },
	} {
		if err := f(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	wantCode(t, l.MarkRefused(mkref("r", "op|r"), "C", dg("i")), "") // positive control after the refusals
	done := mkref("d", "op|d")
	wantCode(t, l.Reserve(context.Background(), done), "")
	wantCode(t, l.Complete(done, 200, "e", "o"), "")
	wantCode(t, l.MarkRefused(done, "C", dg("i")), approvalid.CodeAlreadyConsumed)
}
