package approvalledger

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"centralrelay/pkg/approvalid"
)

func dg(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mkref(n, target string) approvalid.Ref {
	return approvalid.Ref{ApprovalDigest: dg("approval-" + n), DecisionDigest: dg("decision-" + n), Target: target}
}

func openDir(t *testing.T) (*Ledger, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ledger")
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, dir
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if code == "" {
		if err != nil {
			t.Fatalf("want success, got %v", err)
		}
		return
	}
	if CodeOf(err) != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

// TestReserveRefusals: every refusal has a positive control (the same input minus the defect succeeds). M36, M37.
func TestReserveRefusals(t *testing.T) {
	bad := mkref("x", "op|r1")
	cases := []struct {
		name    string
		prep    func(t *testing.T, l *Ledger)
		ref     approvalid.Ref
		want    string
		control approvalid.Ref // the same situation without the defect
	}{
		{"bad approval digest", nil, approvalid.Ref{ApprovalDigest: "sha256:XYZ", DecisionDigest: bad.DecisionDigest, Target: "t"}, approvalid.CodeBadRef, bad},
		{"bad decision digest", nil, approvalid.Ref{ApprovalDigest: bad.ApprovalDigest, DecisionDigest: "", Target: "t"}, approvalid.CodeBadRef, bad},
		{"empty target", nil, approvalid.Ref{ApprovalDigest: bad.ApprovalDigest, DecisionDigest: bad.DecisionDigest}, approvalid.CodeBadRef, bad},
		{"target too long", nil, approvalid.Ref{ApprovalDigest: bad.ApprovalDigest, DecisionDigest: bad.DecisionDigest, Target: strings.Repeat("t", 513)}, approvalid.CodeBadRef, bad},
		{"approval already RESERVED", func(t *testing.T, l *Ledger) { wantCode(t, l.Reserve(context.Background(), mkref("a", "op|a")), "") },
			mkref("a", "op|other"), approvalid.CodeAlreadyConsumed, mkref("b", "op|other")},
		{"approval already COMPLETED", func(t *testing.T, l *Ledger) {
			r := mkref("a", "op|a")
			wantCode(t, l.Reserve(context.Background(), r), "")
			wantCode(t, l.Complete(r, 200, "e", "o"), "")
		}, mkref("a", "op|a"), approvalid.CodeAlreadyConsumed, mkref("b", "op|a")},
		{"approval already UNCERTAIN", func(t *testing.T, l *Ledger) {
			r := mkref("a", "op|a")
			wantCode(t, l.Reserve(context.Background(), r), "")
			wantCode(t, l.MarkUncertain(r, "timeout"), "")
		}, mkref("a", "op|a"), approvalid.CodeAlreadyConsumed, mkref("b", "op|b")},
		{"target busy, other approval", func(t *testing.T, l *Ledger) { wantCode(t, l.Reserve(context.Background(), mkref("a", "op|a")), "") },
			mkref("b", "op|a"), approvalid.CodeTargetBusy, mkref("b", "op|b")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, _ := openDir(t)
			if c.prep != nil {
				c.prep(t, l)
			}
			seq0, head0 := l.Head()
			wantCode(t, l.Reserve(context.Background(), c.ref), c.want)
			if seq, head := l.Head(); seq != seq0 || head != head0 {
				t.Fatal("a refused Reserve changed the ledger")
			}
			// positive control
			wantCode(t, l.Reserve(context.Background(), c.control), "")
		})
	}
}

func TestReserveCancelledContextWritesNothing(t *testing.T) {
	l, _ := openDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.Reserve(ctx, mkref("a", "t")); err == nil {
		t.Fatal("want ctx error")
	}
	if _, ok := l.State(mkref("a", "t").ApprovalDigest); ok {
		t.Fatal("cancelled Reserve left an entry")
	}
	wantCode(t, l.Reserve(context.Background(), mkref("a", "t")), "") // control
}

func TestTransitions(t *testing.T) {
	r := mkref("a", "op|a")
	setup := func(t *testing.T) *Ledger {
		l, _ := openDir(t)
		wantCode(t, l.Reserve(context.Background(), r), "")
		return l
	}
	t.Run("complete once", func(t *testing.T) {
		l := setup(t)
		wantCode(t, l.Complete(r, 200, "etag1", "opc1"), "")
		if s, _ := l.State(r.ApprovalDigest); s != StateCompleted {
			t.Fatal(s)
		}
		wantCode(t, l.Complete(r, 200, "etag1", "opc1"), approvalid.CodeAlreadyConsumed)
		wantCode(t, l.MarkUncertain(r, "late"), approvalid.CodeAlreadyConsumed)
	})
	t.Run("uncertain once", func(t *testing.T) {
		l := setup(t)
		wantCode(t, l.MarkUncertain(r, "timeout"), "")
		wantCode(t, l.Complete(r, 200, "", ""), approvalid.CodeAlreadyConsumed)
		wantCode(t, l.MarkUncertain(r, "again"), approvalid.CodeAlreadyConsumed)
	})
	t.Run("unknown approval", func(t *testing.T) {
		l := setup(t)
		wantCode(t, l.Complete(mkref("zz", "op|a"), 200, "", ""), approvalid.CodeBadRef)
	})
	t.Run("ref mismatch", func(t *testing.T) {
		l := setup(t)
		o := r
		o.Target = "op|other"
		wantCode(t, l.Complete(o, 200, "", ""), approvalid.CodeBadRef)
		wantCode(t, l.Complete(r, 200, "", ""), "") // control
	})
	t.Run("bad outcome", func(t *testing.T) {
		l := setup(t)
		wantCode(t, l.Complete(r, 42, "", ""), approvalid.CodeBadRef)
		wantCode(t, l.MarkUncertain(r, ""), approvalid.CodeBadRef)
		wantCode(t, l.Complete(r, 412, "", ""), "") // control: still RESERVED after the refusals
	})
	t.Run("target freed after terminal state", func(t *testing.T) {
		l := setup(t)
		wantCode(t, l.Reserve(context.Background(), mkref("b", "op|a")), approvalid.CodeTargetBusy)
		wantCode(t, l.Complete(r, 200, "", ""), "")
		wantCode(t, l.Reserve(context.Background(), mkref("b", "op|a")), "")
	})
}

// TestRestartConvertsReserved: M38. A RESERVED left by an earlier process is UNCERTAIN, never unused.
func TestRestartConvertsReserved(t *testing.T) {
	l, dir := openDir(t)
	a, b, c := mkref("a", "op|a"), mkref("b", "op|b"), mkref("c", "op|c")
	for _, r := range []approvalid.Ref{a, b, c} {
		wantCode(t, l.Reserve(context.Background(), r), "")
	}
	wantCode(t, l.Complete(b, 200, "e", "o"), "")
	l.Close() // the process ends with a and c still RESERVED
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	for r, want := range map[string]string{a.ApprovalDigest: StateUncertain, b.ApprovalDigest: StateCompleted, c.ApprovalDigest: StateUncertain} {
		if s, _ := l2.State(r); s != want {
			t.Fatalf("%s: got %s want %s", r, s, want)
		}
	}
	wantCode(t, l2.Reserve(context.Background(), a), approvalid.CodeAlreadyConsumed)
	wantCode(t, l2.Reserve(context.Background(), b), approvalid.CodeAlreadyConsumed)
	// v6: the target of an UNCERTAIN write stays closed until a resolution; a new approval does not reopen it
	wantCode(t, l2.Reserve(context.Background(), mkref("d", "op|a")), approvalid.CodeTargetUncertain)
	wantCode(t, l2.Reserve(context.Background(), mkref("d", "op|d")), "") // a target nobody left uncertain is free
	l2.Close()
	l3, err := Open(dir) // a third process sees the same, durably
	if err != nil {
		t.Fatal(err)
	}
	defer l3.Close()
	wantCode(t, l3.Reserve(context.Background(), a), approvalid.CodeAlreadyConsumed)
	if s, _ := l3.State(mkref("d", "op|d").ApprovalDigest); s != StateUncertain {
		t.Fatal(s)
	}
	wantCode(t, l3.Reserve(context.Background(), mkref("e", "op|a")), approvalid.CodeTargetUncertain) // durable across the restart
}

func TestHeadAdvancesAndChainsAcrossRestart(t *testing.T) {
	l, dir := openDir(t)
	seq, head := l.Head()
	if seq != 0 || head != GenesisDigest {
		t.Fatal(seq, head)
	}
	wantCode(t, l.Reserve(context.Background(), mkref("a", "t")), "")
	s1, h1 := l.Head()
	if s1 != 1 || h1 == head {
		t.Fatal(s1, h1)
	}
	l.Close()
	l2, _ := Open(dir) // converts RESERVED -> UNCERTAIN: one more entry
	defer l2.Close()
	s2, h2 := l2.Head()
	if s2 != 2 || h2 == h1 {
		t.Fatal(s2, h2)
	}
}

func TestFilePermissions(t *testing.T) {
	l, dir := openDir(t)
	wantCode(t, l.Reserve(context.Background(), mkref("a", "t")), "")
	for _, n := range []string{ledgerName, highWaterName, lockName} {
		st, err := os.Stat(filepath.Join(dir, n))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", n, st, err)
		}
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatal(st.Mode())
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), tmpPrefix) {
			t.Fatalf("stale temp file %s", e.Name())
		}
	}
}

// ---- hand-built ledger files for the fail-closed tests ----

func buildLine(e entry) []byte { b, _ := json.Marshal(e); return b }

// chain builds a correctly chained ledger from entries (seq and prev_digest are filled in unless preset by fix).
func chain(es []entry, fix func(i int, e *entry)) (raw []byte, lines [][]byte) {
	prev := GenesisDigest
	for i, e := range es {
		e.Seq = uint64(i + 1)
		e.PrevDigest = prev
		if fix != nil {
			fix(i, &e)
		}
		line := buildLine(e)
		lines = append(lines, line)
		raw = append(append(raw, line...), '\n')
		prev = lineDigest(line)
	}
	return raw, lines
}

func hwFor(raw []byte, lines [][]byte) []byte {
	h := highWater{Seq: uint64(len(lines)), HeadDigest: GenesisDigest}
	if len(lines) > 0 {
		h.HeadDigest = lineDigest(lines[len(lines)-1])
	}
	b, _ := json.Marshal(h)
	return b
}

func ent(state string, r approvalid.Ref) entry {
	e := entry{State: state, ApprovalDigest: r.ApprovalDigest, DecisionDigest: r.DecisionDigest, Target: r.Target}
	switch state {
	case StateCompleted:
		e.Status = 200
	case StateUncertain:
		e.Reason = "r"
	}
	return e
}

func writeFiles(t *testing.T, dir string, ledger, hw []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if ledger != nil {
		os.WriteFile(filepath.Join(dir, ledgerName), ledger, 0o600)
	}
	if hw != nil {
		os.WriteFile(filepath.Join(dir, highWaterName), hw, 0o600)
	}
}

// TestFailClosed: M41, M49. Damaged state never opens; the same shape undamaged does (positive control).
func TestFailClosed(t *testing.T) {
	a, b := mkref("a", "op|a"), mkref("b", "op|b")
	good := func() []entry { return []entry{ent(StateReserved, a), ent(StateCompleted, a), ent(StateReserved, b)} }
	type tc struct {
		name  string
		build func() (ledger, hw []byte)
		want  string
	}
	std := func(es []entry, fix func(int, *entry)) (ledger, hw []byte) {
		raw, lines := chain(es, fix)
		return raw, hwFor(raw, lines)
	}
	cases := []tc{
		{"control: untouched", func() ([]byte, []byte) { return std(good(), nil) }, ""},
		{"truncated mid-line", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			return raw[:len(raw)-20], hwFor(raw, lines)
		}, approvalid.CodeLedgerCorrupt},
		{"missing final newline", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			return raw[:len(raw)-1], hwFor(raw, lines)
		}, approvalid.CodeLedgerCorrupt},
		{"not json", func() ([]byte, []byte) { return []byte("garbage\n"), hwFor(nil, nil) }, approvalid.CodeLedgerCorrupt},
		{"empty line", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			return append([]byte("\n"), raw...), hwFor(raw, lines)
		}, approvalid.CodeLedgerCorrupt},
		{"broken prev_digest", func() ([]byte, []byte) {
			return std(good(), func(i int, e *entry) {
				if i == 1 {
					e.PrevDigest = dg("forged")
				}
			})
		}, approvalid.CodeLedgerCorrupt},
		{"entry body edited, chain not recomputed", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			raw = bytes.Replace(raw, []byte(`"status":200`), []byte(`"status":201`), 1)
			return raw, hwFor(raw, lines)
		}, approvalid.CodeLedgerCorrupt},
		{"duplicate seq", func() ([]byte, []byte) {
			return std(good(), func(i int, e *entry) {
				if i == 2 {
					e.Seq = 2
				}
			})
		}, approvalid.CodeLedgerCorrupt},
		{"seq gap", func() ([]byte, []byte) {
			return std(good(), func(i int, e *entry) {
				if i == 2 {
					e.Seq = 7
				}
			})
		}, approvalid.CodeLedgerCorrupt},
		{"unknown state", func() ([]byte, []byte) {
			return std(good(), func(i int, e *entry) {
				if i == 2 {
					e.State = "RELEASED"
				}
			})
		}, approvalid.CodeLedgerCorrupt},
		{"unknown key", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			raw = bytes.Replace(raw, []byte(`"seq":1`), []byte(`"seq":1,"extra":1`), 1)
			return raw, hwFor(raw, lines)
		}, approvalid.CodeLedgerCorrupt},
		{"duplicate key", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			raw = bytes.Replace(raw, []byte(`"seq":1`), []byte(`"seq":1,"seq":1`), 1)
			return raw, hwFor(raw, lines)
		}, approvalid.CodeLedgerCorrupt},
		{"backward state COMPLETED -> RESERVED", func() ([]byte, []byte) {
			return std([]entry{ent(StateReserved, a), ent(StateCompleted, a), ent(StateReserved, a)}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"backward state UNCERTAIN -> RESERVED", func() ([]byte, []byte) {
			return std([]entry{ent(StateReserved, a), ent(StateUncertain, a), ent(StateReserved, a)}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"backward state, fully re-played (RESERVED, COMPLETED, RESERVED, COMPLETED)", func() ([]byte, []byte) {
			return std([]entry{ent(StateReserved, a), ent(StateCompleted, a), ent(StateReserved, a), ent(StateCompleted, a)}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"terminal twice", func() ([]byte, []byte) {
			return std([]entry{ent(StateReserved, a), ent(StateCompleted, a), ent(StateUncertain, a)}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"terminal without reservation", func() ([]byte, []byte) { return std([]entry{ent(StateCompleted, a)}, nil) }, approvalid.CodeLedgerCorrupt},
		{"transition for another target", func() ([]byte, []byte) {
			x := ent(StateCompleted, a)
			x.Target = "op|elsewhere"
			return std([]entry{ent(StateReserved, a), x}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"two RESERVED on one target", func() ([]byte, []byte) {
			return std([]entry{ent(StateReserved, a), ent(StateReserved, mkref("c", a.Target))}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"COMPLETED without status", func() ([]byte, []byte) {
			x := ent(StateCompleted, a)
			x.Status = 0
			return std([]entry{ent(StateReserved, a), x}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"RESERVED carrying an outcome", func() ([]byte, []byte) {
			x := ent(StateReserved, a)
			x.Status = 200
			return std([]entry{x}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"malformed ref in entry", func() ([]byte, []byte) {
			x := ent(StateReserved, a)
			x.ApprovalDigest = "nope"
			return std([]entry{x}, nil)
		}, approvalid.CodeLedgerCorrupt},
		{"high-water malformed", func() ([]byte, []byte) {
			raw, _ := chain(good(), nil)
			return raw, []byte(`{"seq":3}`)
		}, approvalid.CodeLedgerCorrupt},
		{"high-water unknown key", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			return raw, bytes.Replace(hwFor(raw, lines), []byte(`"seq"`), []byte(`"x":1,"seq"`), 1)
		}, approvalid.CodeLedgerCorrupt},
		{"high-water head not in ledger", func() ([]byte, []byte) {
			raw, _ := chain(good(), nil)
			h, _ := json.Marshal(highWater{Seq: 2, HeadDigest: dg("other")})
			return raw, h
		}, approvalid.CodeLedgerCorrupt},
		{"high-water file missing for a ledger with entries", func() ([]byte, []byte) {
			raw, _ := chain(good(), nil)
			return raw, nil
		}, approvalid.CodeLedgerCorrupt},
		{"ledger ahead of high-water (crash between the two writes) is accepted", func() ([]byte, []byte) {
			raw, lines := chain(good(), nil)
			return raw, hwFor(nil, lines[:1])
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "l")
			ledger, hw := c.build()
			writeFiles(t, dir, ledger, hw)
			l, err := Open(dir)
			wantCode(t, err, c.want)
			if err == nil {
				l.Close()
				return
			}
			// no write mode, and the damaged bytes are untouched (no silent reset)
			got, _ := os.ReadFile(filepath.Join(dir, ledgerName))
			if !bytes.Equal(got, ledger) {
				t.Fatal("a refused Open rewrote the ledger")
			}
			// the lock was released: a later Open reaches the same verdict, not LOCKED
			_, err2 := Open(dir)
			wantCode(t, err2, c.want)
		})
	}
}

func TestUnreadableLedger(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "l")
	writeFiles(t, dir, nil, nil)
	if err := os.Mkdir(filepath.Join(dir, ledgerName), 0o700); err != nil { // a directory where the file should be
		t.Fatal(err)
	}
	_, err := Open(dir)
	wantCode(t, err, approvalid.CodeLedgerCorrupt)
}

// TestRollback: M48, doc 09 section 3 a) and b).
func TestRollback(t *testing.T) {
	l, dir := openDir(t)
	ctx := context.Background()
	wantCode(t, l.Reserve(ctx, mkref("a", "op|a")), "")
	old, _ := os.ReadFile(filepath.Join(dir, ledgerName))
	oldHW, _ := os.ReadFile(filepath.Join(dir, highWaterName))
	wantCode(t, l.Complete(mkref("a", "op|a"), 200, "", ""), "")
	wantCode(t, l.Reserve(ctx, mkref("b", "op|b")), "")
	l.Close()
	newer, _ := os.ReadFile(filepath.Join(dir, ledgerName))
	newHW, _ := os.ReadFile(filepath.Join(dir, highWaterName))

	t.Run("positive control: untouched pair opens", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "l")
		writeFiles(t, d, newer, newHW)
		l, err := Open(d)
		wantCode(t, err, "")
		l.Close()
	})
	t.Run("older ledger, newer high-water -> ROLLBACK", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "l")
		writeFiles(t, d, old, newHW)
		_, err := Open(d)
		wantCode(t, err, approvalid.CodeLedgerRollback)
	})
	t.Run("ledger missing, high-water present -> ROLLBACK", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "l")
		writeFiles(t, d, nil, newHW)
		_, err := Open(d)
		wantCode(t, err, approvalid.CodeLedgerRollback)
	})
	t.Run("emptied ledger, high-water present -> ROLLBACK", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "l")
		writeFiles(t, d, []byte{}, newHW)
		_, err := Open(d)
		wantCode(t, err, approvalid.CodeLedgerRollback)
	})
	t.Run("both missing -> empty ledger", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "l")
		l, err := Open(d)
		wantCode(t, err, "")
		if s, _ := l.Head(); s != 0 {
			t.Fatal(s)
		}
		l.Close()
	})
	t.Run("KNOWN LIMIT: both files restored to the older state is accepted", func(t *testing.T) {
		// Doc 09 section 3 b): a machine-level restore of both files cannot be detected by the ledger alone. The
		// consumed approval "b" is free again here; the defence is outside this package (etag, short validity, the
		// head digest in the execution evidence). This test pins the limit so that nobody reads it as covered.
		d := filepath.Join(t.TempDir(), "l")
		writeFiles(t, d, old, oldHW)
		l, err := Open(d)
		wantCode(t, err, "")
		defer l.Close()
		if _, ok := l.State(mkref("b", "op|b").ApprovalDigest); ok {
			t.Fatal("the restored ledger should not know approval b")
		}
		wantCode(t, l.Reserve(context.Background(), mkref("b", "op|b")), "")
	})
}

func TestGuardDetectsChangesWhileOpen(t *testing.T) {
	ctx := context.Background()
	t.Run("control: untouched files", func(t *testing.T) {
		l, _ := openDir(t)
		wantCode(t, l.Reserve(ctx, mkref("a", "op|a")), "")
		wantCode(t, l.Reserve(ctx, mkref("b", "op|b")), "")
	})
	t.Run("ledger replaced by an older copy while open", func(t *testing.T) {
		l, dir := openDir(t)
		wantCode(t, l.Reserve(ctx, mkref("a", "op|a")), "")
		old, _ := os.ReadFile(filepath.Join(dir, ledgerName))
		wantCode(t, l.Reserve(ctx, mkref("b", "op|b")), "")
		os.WriteFile(filepath.Join(dir, ledgerName), old, 0o600)
		wantCode(t, l.Reserve(ctx, mkref("c", "op|c")), approvalid.CodeLedgerRollback)
		wantCode(t, l.Reserve(ctx, mkref("d", "op|d")), approvalid.CodeLedgerWrite) // and stays refused
	})
	t.Run("ledger edited while open", func(t *testing.T) {
		l, dir := openDir(t)
		wantCode(t, l.Reserve(ctx, mkref("a", "op|a")), "")
		os.WriteFile(filepath.Join(dir, ledgerName), []byte("junk\n"), 0o600)
		wantCode(t, l.Reserve(ctx, mkref("c", "op|c")), approvalid.CodeLedgerCorrupt)
	})
}

// TestConcurrency: M36, M37. Run with -race.
func TestConcurrency(t *testing.T) {
	const n = 32
	ctx := context.Background()
	run := func(t *testing.T, refs []approvalid.Ref) (ok, consumed, busy int) {
		l, _ := openDir(t)
		var wg sync.WaitGroup
		var o, c, b atomic.Int32
		start := make(chan struct{})
		for _, r := range refs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				switch CodeOf(l.Reserve(ctx, r)) {
				case "":
					o.Add(1)
				case approvalid.CodeAlreadyConsumed:
					c.Add(1)
				case approvalid.CodeTargetBusy:
					b.Add(1)
				default:
					t.Error("unexpected refusal")
				}
			}()
		}
		close(start)
		wg.Wait()
		return int(o.Load()), int(c.Load()), int(b.Load())
	}
	t.Run("same approval", func(t *testing.T) {
		refs := make([]approvalid.Ref, n)
		for i := range refs {
			refs[i] = mkref("same", "op|t")
		}
		if ok, c, _ := run(t, refs); ok != 1 || c != n-1 {
			t.Fatal(ok, c)
		}
	})
	t.Run("different approvals, same target", func(t *testing.T) {
		refs := make([]approvalid.Ref, n)
		for i := range refs {
			refs[i] = mkref(itoa(i), "op|t")
		}
		if ok, _, b := run(t, refs); ok != 1 || b != n-1 {
			t.Fatal(ok, b)
		}
	})
	t.Run("different targets all succeed", func(t *testing.T) {
		refs := make([]approvalid.Ref, n)
		for i := range refs {
			refs[i] = mkref(itoa(i), "op|t"+itoa(i))
		}
		if ok, _, _ := run(t, refs); ok != n {
			t.Fatal(ok)
		}
	})
}
