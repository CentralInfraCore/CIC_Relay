package approvalledger

import (
	"context"
	"fmt"
	"testing"

	"centralrelay/pkg/approvalid"
)

const simDir = "/sim"

type crashMode struct {
	name string
	snap func(*simFS) *simFS
}

// Both ways a process can end: only the process dies (the OS keeps what was written) or the machine loses power (only
// what was fsynced, under fsynced directory entries, survives).
var crashModes = []crashMode{
	{"process-kill", (*simFS).afterKill},
	{"power-loss", (*simFS).afterPowerLoss},
}

func mustOpenSim(t *testing.T, fs *simFS) *Ledger {
	t.Helper()
	l, err := OpenFS(simDir, fs)
	if err != nil {
		t.Fatalf("open on the surviving state: %v", err)
	}
	return l
}

// crashMatrix runs action with a crash injected before each mutating filesystem operation in turn (and once without a
// crash), then restarts on both survivor models and calls check. setup runs first, crash-free, on an open ledger.
func crashMatrix(t *testing.T, setup func(l *Ledger), action func(l *Ledger) error,
	check func(t *testing.T, l2 *Ledger, returnedNil, crashed bool)) {
	t.Helper()
	for k := 1; ; k++ {
		fs := newSimFS()
		l, err := OpenFS(simDir, fs)
		if err != nil {
			t.Fatal(err)
		}
		if setup != nil {
			setup(l)
		}
		fs.crashAt = fs.ops + k
		err = action(l)
		crashed := fs.dead
		if crashed && err == nil {
			t.Fatalf("k=%d: the action returned nil although the process crashed during it", k)
		}
		for _, m := range crashModes {
			t.Run(fmt.Sprintf("k=%d/%s", k, m.name), func(t *testing.T) {
				l2 := mustOpenSim(t, m.snap(fs))
				defer l2.Close()
				check(t, l2, err == nil, crashed)
			})
		}
		if !crashed {
			if k < 4 {
				t.Fatalf("only %d operations: the matrix did not exercise the write path", k)
			}
			return
		}
	}
}

// TestCrashDuringReserve: M38 (crash after reservation, before send), doc 09 invariant: after any crash either the old
// or the new state holds, and a Reserve that returned nil is never lost.
func TestCrashDuringReserve(t *testing.T) {
	a, b := mkref("a", "op|a"), mkref("b", "op|b")
	crashMatrix(t,
		func(l *Ledger) {
			if err := l.Reserve(context.Background(), a); err != nil {
				t.Fatal(err)
			}
		},
		func(l *Ledger) error { return l.Reserve(context.Background(), b) },
		func(t *testing.T, l2 *Ledger, returnedNil, crashed bool) {
			// a was durably reserved earlier: it is UNCERTAIN now, never unused
			if s, ok := l2.State(a.ApprovalDigest); !ok || s != StateUncertain {
				t.Fatalf("a: %q %v", s, ok)
			}
			wantCode(t, l2.Reserve(context.Background(), a), approvalid.CodeAlreadyConsumed)
			s, present := l2.State(b.ApprovalDigest)
			if returnedNil && (!present || s != StateUncertain) {
				t.Fatalf("a Reserve that returned nil was lost or not converted: %q %v", s, present)
			}
			if present && s != StateUncertain {
				t.Fatalf("b: %q", s)
			}
			if present {
				wantCode(t, l2.Reserve(context.Background(), b), approvalid.CodeAlreadyConsumed)
			} else {
				// old state: nothing was sent, b is reservable and the target is free
				wantCode(t, l2.Reserve(context.Background(), b), "")
			}
		})
}

// TestCrashDuringComplete: M39 (crash after send, before the record). A COMPLETED written before the crash holds; if
// not, the approval is UNCERTAIN. Either way it can never be reserved again.
func TestCrashDuringComplete(t *testing.T) {
	a := mkref("a", "op|a")
	crashMatrix(t,
		func(l *Ledger) {
			if err := l.Reserve(context.Background(), a); err != nil {
				t.Fatal(err)
			}
		},
		func(l *Ledger) error { return l.Complete(a, 200, "etag", "opc") },
		func(t *testing.T, l2 *Ledger, returnedNil, crashed bool) {
			s, ok := l2.State(a.ApprovalDigest)
			if !ok {
				t.Fatal("the reservation vanished")
			}
			if returnedNil && s != StateCompleted {
				t.Fatalf("a Complete that returned nil was lost: %s", s)
			}
			if s != StateCompleted && s != StateUncertain {
				t.Fatalf("state %s", s)
			}
			wantCode(t, l2.Reserve(context.Background(), a), approvalid.CodeAlreadyConsumed)
		})
}

func TestCrashDuringMarkUncertain(t *testing.T) {
	a := mkref("a", "op|a")
	crashMatrix(t,
		func(l *Ledger) {
			if err := l.Reserve(context.Background(), a); err != nil {
				t.Fatal(err)
			}
		},
		func(l *Ledger) error { return l.MarkUncertain(a, "timeout after send") },
		func(t *testing.T, l2 *Ledger, returnedNil, crashed bool) {
			if s, ok := l2.State(a.ApprovalDigest); !ok || s != StateUncertain {
				t.Fatalf("%q %v", s, ok)
			}
			wantCode(t, l2.Reserve(context.Background(), a), approvalid.CodeAlreadyConsumed)
		})
}

// TestCrashDuringRestartConversion: a crash while Open converts RESERVED to UNCERTAIN never turns it back into unused.
func TestCrashDuringRestartConversion(t *testing.T) {
	a, b := mkref("a", "op|a"), mkref("b", "op|b")
	for k := 1; ; k++ {
		fs := newSimFS()
		l, _ := OpenFS(simDir, fs)
		for _, r := range []approvalid.Ref{a, b} {
			if err := l.Reserve(context.Background(), r); err != nil {
				t.Fatal(err)
			}
		}
		l.Close() // process 1 ends with both RESERVED
		fs.crashAt = fs.ops + k
		l2, err := OpenFS(simDir, fs)
		crashed := fs.dead
		if l2 != nil {
			l2.Close()
		}
		if crashed && err == nil {
			t.Fatalf("k=%d: Open succeeded although it crashed", k)
		}
		for _, m := range crashModes {
			t.Run(fmt.Sprintf("k=%d/%s", k, m.name), func(t *testing.T) {
				l3 := mustOpenSim(t, m.snap(fs))
				defer l3.Close()
				for _, r := range []approvalid.Ref{a, b} {
					if s, ok := l3.State(r.ApprovalDigest); !ok || s != StateUncertain {
						t.Fatalf("%q %v", s, ok)
					}
					wantCode(t, l3.Reserve(context.Background(), r), approvalid.CodeAlreadyConsumed)
				}
			})
		}
		if !crashed {
			if k < 4 {
				t.Fatal("the conversion wrote nothing")
			}
			return
		}
	}
}

// TestCrashDuringFirstOpen: a crash while the two files are first created leaves an openable, empty ledger.
func TestCrashDuringFirstOpen(t *testing.T) {
	for k := 1; ; k++ {
		fs := newSimFS()
		fs.crashAt = k
		l, err := OpenFS(simDir, fs)
		crashed := fs.dead
		if l != nil {
			l.Close()
		}
		for _, m := range crashModes {
			t.Run(fmt.Sprintf("k=%d/%s", k, m.name), func(t *testing.T) {
				l2 := mustOpenSim(t, m.snap(fs))
				defer l2.Close()
				if seq, _ := l2.Head(); seq != 0 {
					t.Fatal(seq)
				}
				wantCode(t, l2.Reserve(context.Background(), mkref("a", "t")), "")
			})
		}
		if !crashed {
			if err != nil {
				t.Fatal(err)
			}
			return
		}
	}
}

// TestWriteFailureIsFailClosed: M40-adjacent. A failing write at any step returns CodeLedgerWrite, releases nothing in
// memory, accepts nothing more, and after a restart nothing is reserved unless it was durably written (then it is
// UNCERTAIN, never usable).
func TestWriteFailureIsFailClosed(t *testing.T) {
	a, b := mkref("a", "op|a"), mkref("b", "op|b")
	for k := 1; ; k++ {
		fs := newSimFS()
		l, err := OpenFS(simDir, fs)
		if err != nil {
			t.Fatal(err)
		}
		fs.failAt = fs.ops + k
		err = l.Reserve(context.Background(), a)
		injected := fs.failAt != 0 && fs.ops >= fs.failAt
		if !injected {
			wantCode(t, err, "") // positive control: no failure injected, Reserve succeeds
			if k < 4 {
				t.Fatal("too few operations")
			}
			return
		}
		t.Run(fmt.Sprintf("k=%d", k), func(t *testing.T) {
			wantCode(t, err, approvalid.CodeLedgerWrite)
			// the same ledger accepts nothing more and does not treat the approval as free
			wantCode(t, l.Reserve(context.Background(), a), approvalid.CodeLedgerWrite)
			wantCode(t, l.Reserve(context.Background(), b), approvalid.CodeLedgerWrite)
			// restart on what is on disk (the process stays alive: no data lost)
			l.Close()
			l2 := mustOpenSim(t, fs.afterKill())
			defer l2.Close()
			if s, ok := l2.State(a.ApprovalDigest); ok {
				if s != StateUncertain {
					t.Fatalf("a durable entry must be UNCERTAIN after restart, got %s", s)
				}
				wantCode(t, l2.Reserve(context.Background(), a), approvalid.CodeAlreadyConsumed)
			} else {
				wantCode(t, l2.Reserve(context.Background(), a), "") // nothing durable, nothing sent
			}
		})
	}
}
