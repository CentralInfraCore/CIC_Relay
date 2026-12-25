package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	gomutants "github.com/P4suta/go-mutants"
)

// fake answers Exec from a table keyed by mutant and package, and records the calls.
type fake struct {
	mu         sync.Mutex
	answers    map[string]gomutants.Outcome
	wholeKills map[string]bool
	calls      []gomutants.ExecRequest
}

func (f *fake) Exec(_ context.Context, r gomutants.ExecRequest) (gomutants.MutantResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r)
	o, ok := f.answers[r.Mutant+"@"+r.Package]
	if len(r.Args) == 0 && f.wholeKills[r.Mutant+"@"+r.Package] {
		o, ok = gomutants.OutcomeKilled, true
	}
	if !ok {
		o = gomutants.OutcomeSurvived
	}
	return gomutants.MutantResult{ID: r.Mutant, Outcome: o, KilledBy: "TestX", Duration: time.Millisecond}, nil
}

func id(c byte) string { return strings.Repeat(string(c), 64) }

func newExecutor(f *fake) *executor {
	return &executor{
		session:  f,
		accepted: map[string]bool{id('a'): true, id('b'): true, id('c'): true, id('d'): false, id('e'): true, id('f'): true, id('g'): true},
		pkgOf:    map[string]string{id('a'): "m/p", id('b'): "m/own", id('g'): "m/p"},
		covering: map[string][]gomutants.TestRef{
			id('a'): {{Package: "m/p", Name: "TestB"}, {Package: "m/p", Name: "TestA"}, {Package: "m/q", Name: "TestQ"}},
			id('b'): {{Package: "m/p", Name: "TestA"}},
			id('e'): {{Package: "m/p", Name: "TestA"}},
			id('f'): {{Package: "m/p", Name: "TestA"}},
			id('g'): {{Package: "m/p", Name: "TestA"}},
		},
		timeout: 7 * time.Second,
		jobs:    2,
	}
}

func TestMeasureFollowsTheCoveringTests(t *testing.T) {
	f := &fake{answers: map[string]gomutants.Outcome{
		id('a') + "@m/q": gomutants.OutcomeKilled,
		id('e') + "@m/p": gomutants.OutcomeTimedOut,
		id('f') + "@m/p": gomutants.OutcomeInconclusive,
	}}
	e := newExecutor(f)
	ctx := context.Background()
	cases := map[string]string{id('a'): "KILLED", id('b'): "LIVED", id('c'): "NOT COVERED", id('d'): "NOT VIABLE", id('e'): "TIMED OUT"}
	for m, want := range cases {
		v, err := e.measure(ctx, m)
		if err != nil || v.Status != want {
			t.Fatalf("%s: got %q, %v; want %q", m[:1], v.Status, err, want)
		}
	}
	// a: m/p first (survived, with both its tests, sorted), then m/q (killed); c and d are never executed
	var forA []gomutants.ExecRequest
	for _, c := range f.calls {
		if c.Mutant == id('a') {
			forA = append(forA, c)
		}
		if c.Mutant == id('c') || c.Mutant == id('d') {
			t.Fatalf("executed %s", c.Mutant[:1])
		}
		if c.Timeout != 7*time.Second {
			t.Fatalf("timeout %v", c.Timeout)
		}
	}
	if len(forA) != 2 || forA[0].Package != "m/p" || forA[0].Args[0] != "-test.run=^(TestA|TestB)$" || forA[1].Package != "m/q" {
		t.Fatalf("calls for a: %+v", forA)
	}
	if _, err := e.measure(ctx, id('f')); err == nil {
		t.Fatal("an inconclusive outcome became a verdict")
	}
	if _, err := e.measure(ctx, id('z')); err == nil {
		t.Fatal("a mutant outside the catalogue was measured")
	}
}

func TestLoopAnswersEveryRequestInOrderAndFailsAnUndecidedOne(t *testing.T) {
	f := &fake{answers: map[string]gomutants.Outcome{id('f') + "@m/p": gomutants.OutcomeErrored}}
	e := newExecutor(f)
	in := strings.NewReader(`{"task":"t1","mutants":["` + id('b') + `","` + id('c') + `","` + id('d') + `"]}` + "\n" +
		`{"task":"t2","mutants":["` + id('f') + `"]}` + "\n")
	var out bytes.Buffer
	if err := e.loop(context.Background(), in, json.NewEncoder(&out)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var r1, r2 Response
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &r1) != nil || json.Unmarshal([]byte(lines[1]), &r2) != nil {
		t.Fatalf("output %q", out.String())
	}
	got := []string{}
	for _, v := range r1.Mutants {
		got = append(got, v.Status)
	}
	if r1.Task != "t1" || strings.Join(got, ",") != "LIVED,NOT COVERED,NOT VIABLE" || r1.Error != "" {
		t.Fatalf("t1: %+v", r1)
	}
	if r2.Task != "t2" || r2.Error == "" || r2.Mutants != nil {
		t.Fatalf("t2: %+v", r2)
	}
}

func TestTestPatternQuotesAndAnchors(t *testing.T) {
	if p := testPattern([]string{"TestB", "Test.A"}); p != `-test.run=^(Test\.A|TestB)$` {
		t.Fatal(p)
	}
}

func TestASurvivorIsConfirmedAgainstTheWholeBinaries(t *testing.T) {
	// g survives TestA alone but is killed by the whole m/p binary; b survives everything, own package included
	f := &fake{answers: map[string]gomutants.Outcome{}}
	f.wholeKills = map[string]bool{id('g') + "@m/p": true}
	e := newExecutor(f)
	v, err := e.measure(context.Background(), id('g'))
	if err != nil || v.Status != "KILLED" || !v.Widened {
		t.Fatalf("g: %+v %v", v, err)
	}
	v, err = e.measure(context.Background(), id('b'))
	if err != nil || v.Status != "LIVED" || v.Widened {
		t.Fatalf("b: %+v %v", v, err)
	}
	var whole []string
	for _, c := range f.calls {
		if c.Mutant == id('b') && len(c.Args) == 0 {
			whole = append(whole, c.Package)
		}
	}
	if strings.Join(whole, ",") != "m/own,m/p" {
		t.Fatalf("whole binaries run for b: %v", whole)
	}
}

func TestASharedCoveringMapRoundTripsAndIsRefusedForAnotherSession(t *testing.T) {
	cov := map[string][]gomutants.TestRef{
		id('a'): {{Package: "m/p", Name: "TestB"}, {Package: "m/q", Name: "TestQ"}},
		id('b'): {{Package: "m/p", Name: "TestB"}},
	}
	sh := packShared("P1", cov, 12*time.Second)
	if len(sh.Tests) != 2 || sh.Tests[0] != [2]string{"m/p", "TestB"} {
		t.Fatalf("tests %v", sh.Tests)
	}
	raw, _ := json.Marshal(sh)
	var back Shared
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	got, timeout, err := unpackShared(&back, "P1")
	if err != nil || timeout != 12*time.Second || len(got[id('a')]) != 2 || got[id('b')][0].Name != "TestB" {
		t.Fatalf("%v %v %v", got, timeout, err)
	}
	if _, _, err := unpackShared(&back, "P2"); err == nil {
		t.Fatal("a covering map of another prepared session was accepted")
	}
	back.Covering[id('b')] = []uint32{9}
	if _, _, err := unpackShared(&back, "P1"); err == nil {
		t.Fatal("an out-of-range test index was accepted")
	}
	if p := coveringPackages(cov); strings.Join(p, ",") != "m/p,m/q" {
		t.Fatal(p)
	}
}

func TestAFailedVerificationSaysWhichTestFailed(t *testing.T) {
	out := "ok  \tm/a\t0.004s\n--- FAIL: TestX (0.10s)\n    x_test.go:12: got 1\nFAIL\nFAIL\tm/b\t0.2s\nok  \tm/c\t0.1s\n# m/d\nd/d.go:3:9: undefined: y\nFAIL\tm/d [build failed]\n# m/e\ncompile: writing output: disk quota exceeded\n"
	err := withVerificationOutput(fmt.Errorf("wrap: %w", &gomutants.VerificationError{ExitCode: 1, Output: []byte(out)}))
	for _, want := range []string{"--- FAIL: TestX", "x_test.go:12: got 1", "FAIL\tm/b", "# m/d", "d/d.go:3:9: undefined: y", "compile: writing output: disk quota exceeded"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q missing from %q", want, err)
		}
	}
	if strings.Contains(err.Error(), "m/c") {
		t.Fatalf("a passing package is not a failure: %q", err)
	}
	other := errors.New("not a verification")
	if withVerificationOutput(other) != other {
		t.Fatal("other errors pass through")
	}
}

func TestAFlakyVerificationIsPreparedOnceMore(t *testing.T) {
	flaky := &gomutants.VerificationError{ExitCode: 1, Output: []byte("--- FAIL: TestFlaky (0.34s)\n    w_test.go:9: \n        \tError:      \tshould have 1 item(s), but has 0\nFAIL\n")}
	var log strings.Builder
	calls := 0
	s, retried, err := prepareRetrying(func() (int, error) {
		calls++
		if calls == 1 {
			return 0, fmt.Errorf("wrap: %w", flaky)
		}
		return 7, nil
	}, &log)
	if err != nil || s != 7 || !retried || calls != 2 {
		t.Fatalf("got %v %v %v after %d calls", s, retried, err, calls)
	}
	if !strings.Contains(log.String(), "TestFlaky") || !strings.Contains(log.String(), "but has 0") {
		t.Fatalf("the first failure is logged with its message: %q", log.String())
	}

	calls = 0
	_, retried, err = prepareRetrying(func() (int, error) { calls++; return 0, fmt.Errorf("wrap: %w", flaky) }, &log)
	if err == nil || retried || calls != 2 || !strings.Contains(err.Error(), "TestFlaky") {
		t.Fatalf("a test failing twice refuses: %v %v after %d calls", err, retried, calls)
	}

	for _, e := range []error{errors.New("not a verification"), &gomutants.VerificationError{TimedOut: true}} {
		calls = 0
		_, _, err = prepareRetrying(func() (int, error) { calls++; return 0, e }, &log)
		if err == nil || calls != 1 {
			t.Fatalf("%v is not retried (%d calls)", e, calls)
		}
	}
}

// A real go-mutants session over a module whose test fails on its first run only: serve prepares again in a fresh
// workspace (a workspace is prepared once) and says so on the ready line.
func TestServeRetriesAFlakyVerificationInAFreshWorkspace(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod":    "module flaky\n\ngo 1.26\n",
		"a.go":      "package flaky\n\n// F is positive.\nfunc F(x int) bool { return x > 0 }\n",
		"a_test.go": "package flaky\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestF(t *testing.T) {\n\tif !F(1) || F(0) {\n\t\tt.Fatal(\"F\")\n\t}\n\tm := os.Getenv(\"OBJMUTEXEC_FLAKY_MARKER\")\n\tif m == \"\" {\n\t\treturn\n\t}\n\tif _, err := os.Stat(m); err != nil {\n\t\t_ = os.WriteFile(m, nil, 0o600)\n\t\tt.Fatal(\"the first run fails\")\n\t}\n}\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	marker := filepath.Join(t.TempDir(), "ran")
	var out, stderr bytes.Buffer
	in := strings.NewReader("{\"compute\":true}\n")
	t.Setenv("OBJMUTEXEC_FLAKY_MARKER", marker) // absent: the first test run fails and creates it
	err := serveLogging(context.Background(), root, []string{"a.go"}, "all", 1, in, &out, &stderr)
	if err != nil {
		t.Fatalf("serve: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "preparing once more") || !strings.Contains(stderr.String(), "the first run fails") {
		t.Fatalf("the first failure is logged: %q", stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var ready Ready
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &ready); err != nil || !ready.PrepareRetried {
		t.Fatalf("the ready line says prepare_retried: %v %q", err, lines[len(lines)-1])
	}
}

// timeoutSession times out every execution whose timeout is below slow, and answers outcome otherwise.
type timeoutSession struct {
	slow    time.Duration
	outcome gomutants.Outcome
	calls   []time.Duration
	mu      sync.Mutex
}

func (s *timeoutSession) Exec(_ context.Context, r gomutants.ExecRequest) (gomutants.MutantResult, error) {
	s.mu.Lock()
	s.calls = append(s.calls, r.Timeout)
	s.mu.Unlock()
	if r.Timeout < s.slow {
		return gomutants.MutantResult{Outcome: gomutants.OutcomeTimedOut, Duration: r.Timeout}, nil
	}
	return gomutants.MutantResult{Outcome: s.outcome, Duration: time.Second}, nil
}

func TestATimedOutExecutionIsRunOnceMoreWithALongerTimeout(t *testing.T) {
	ref := []gomutants.TestRef{{Package: "m/p", Name: "TestX"}}
	newE := func(s *timeoutSession, retime int) *executor {
		return &executor{session: s, accepted: map[string]bool{"a": true}, pkgOf: map[string]string{"a": "m/p"},
			covering: map[string][]gomutants.TestRef{"a": ref}, timeout: 10 * time.Second, jobs: 1, retime: retime}
	}
	// slow on a loaded runner: the second run, with twice the timeout, decides
	s := &timeoutSession{slow: 15 * time.Second, outcome: gomutants.OutcomeKilled}
	v, err := newE(s, 2).measure(context.Background(), "a")
	if err != nil || v.Status != "KILLED" || !v.Retimed || len(s.calls) != 2 || s.calls[1] != 20*time.Second {
		t.Fatalf("slow kill: %+v %v %v", v, err, s.calls)
	}
	s = &timeoutSession{slow: 15 * time.Second, outcome: gomutants.OutcomeSurvived}
	if v, _ = newE(s, 2).measure(context.Background(), "a"); v.Status != "LIVED" || !v.Retimed {
		t.Fatalf("a slow survivor lives: %+v %v", v, s.calls)
	}
	// a hang hangs again: TIMED OUT after the second run, and no third
	s = &timeoutSession{slow: time.Hour, outcome: gomutants.OutcomeKilled}
	if v, _ = newE(s, 2).measure(context.Background(), "a"); v.Status != "TIMED OUT" || !v.Retimed || len(s.calls) != 2 {
		t.Fatalf("a hang: %+v %v", v, s.calls)
	}
	want := []Attempt{{"m/p", 10000, string(gomutants.OutcomeTimedOut), 10000}, {"m/p", 20000, string(gomutants.OutcomeTimedOut), 20000}}
	if !reflect.DeepEqual(v.Attempts, want) {
		t.Fatalf("both raw attempts are kept: %+v", v.Attempts)
	}
	// retime below 2: nothing is run again
	s = &timeoutSession{slow: time.Hour, outcome: gomutants.OutcomeKilled}
	if v, _ = newE(s, 0).measure(context.Background(), "a"); v.Status != "TIMED OUT" || v.Retimed || len(s.calls) != 1 {
		t.Fatalf("no retime: %+v %v", v, s.calls)
	}
}

func TestOwnOnlyMeasuresWithTheOwnPackageAlone(t *testing.T) {
	// a is covered by m/p (its own package) and m/q; m/q would kill it, but in own mode only m/p runs: it lives, and its
	// confirmation is m/p's whole binary only. b is covered only by m/p, not its own package m/own: NOT COVERED.
	f := &fake{answers: map[string]gomutants.Outcome{id('a') + "@m/q": gomutants.OutcomeKilled}}
	e := newExecutor(f)
	e.ownOnly = true
	v, err := e.measure(context.Background(), id('a'))
	if err != nil || v.Status != "LIVED" {
		t.Fatalf("a: %+v %v", v, err)
	}
	v, err = e.measure(context.Background(), id('b'))
	if err != nil || v.Status != "NOT COVERED" {
		t.Fatalf("b: %+v %v", v, err)
	}
	var pkgs []string
	for _, c := range f.calls {
		pkgs = append(pkgs, c.Package)
		if c.Mutant == id('b') {
			t.Fatalf("b was executed: %+v", c)
		}
	}
	if strings.Join(pkgs, ",") != "m/p,m/p" {
		t.Fatalf("calls: %v", pkgs)
	}
}

func TestOwnRefsKeepsOnlyTheOwnPackage(t *testing.T) {
	refs := []gomutants.TestRef{{Package: "m/p", Name: "A"}, {Package: "m/q", Name: "B"}, {Package: "m/p", Name: "C"}}
	if got := ownRefs(refs, "m/p"); len(got) != 2 || got[0].Name != "A" || got[1].Name != "C" {
		t.Fatalf("%+v", got)
	}
	if got := ownRefs(refs, ""); len(got) != 0 {
		t.Fatalf("an unknown own package kept %+v", got)
	}
}

// controlFake answers control runs from a table of durations per package (first, second) and covers from a map.
type controlFake struct {
	durations map[string][2]time.Duration
	fail      string
	covering  map[string][]gomutants.TestRef
	runs      []string
}

func (c *controlFake) Control(_ context.Context, r gomutants.ControlRequest) (gomutants.ControlResult, error) {
	n := 0
	for _, p := range c.runs {
		if p == r.Package {
			n++
		}
	}
	c.runs = append(c.runs, r.Package)
	if r.Package == c.fail {
		return gomutants.ControlResult{ExitCode: 1}, nil
	}
	return gomutants.ControlResult{Duration: c.durations[r.Package][n%2]}, nil
}

func (c *controlFake) CoveringTests(context.Context) (map[string][]gomutants.TestRef, error) {
	return c.covering, nil
}

func TestControlsSplitPerPackageGiveTheSameTimeoutAsOneWorker(t *testing.T) {
	c := &controlFake{durations: map[string][2]time.Duration{
		"m/p": {9 * time.Second, 3 * time.Second}, "m/q": {time.Second, 4 * time.Second},
	}}
	one, err := controlTimeout(context.Background(), c, []string{"m/p", "m/q"})
	if err != nil || one != 20*time.Second {
		t.Fatalf("one worker: %v %v", one, err)
	}
	// split: each package on its own (another worker), the slowest second run over every answer
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, p := range []string{"m/q", "m/p"} {
		c2 := &controlFake{durations: c.durations}
		if done, err := answerSetup(context.Background(), c2, "P", Setup{Control: p}, enc); done || err != nil {
			t.Fatalf("control %s: %v %v", p, done, err)
		}
		if len(c2.runs) != 2 {
			t.Fatalf("two control runs of %s: %v", p, c2.runs)
		}
	}
	slowest := time.Duration(0)
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var cl ControlLine
		if err := json.Unmarshal([]byte(l), &cl); err != nil || cl.Schema != "objmutexec-control/2" || !cl.Passed {
			t.Fatalf("control line %q: %v", l, err)
		}
		slowest = max(slowest, time.Duration(cl.SecondNS))
	}
	if timeoutRule(slowest) != one {
		t.Fatalf("split %v, one worker %v", timeoutRule(slowest), one)
	}
	if timeoutRule(time.Second) != 10*time.Second {
		t.Fatal("at least 10s")
	}
}

func TestAFailingControlIsAnsweredNotEndedAndRefusedByControlTimeout(t *testing.T) {
	c := &controlFake{fail: "m/bad"}
	var buf bytes.Buffer
	if _, err := answerSetup(context.Background(), c, "P", Setup{Control: "m/bad"}, json.NewEncoder(&buf)); err != nil {
		t.Fatalf("a failing control is an answer (the caller decides whether the package covers): %v", err)
	}
	var cl ControlLine
	if err := json.Unmarshal(buf.Bytes(), &cl); err != nil || cl.Passed || cl.ExitCode != 1 || cl.Package != "m/bad" {
		t.Fatalf("control line of a failing package: %v %+v", err, cl)
	}
	if _, err := controlTimeout(context.Background(), c, []string{"m/bad"}); err == nil {
		t.Fatal("one worker's controlTimeout still refuses a covering package that fails unmutated")
	}
}

func TestTheCoveringLineCarriesTheMapWithoutATimeoutAndItsPackages(t *testing.T) {
	c := &controlFake{covering: map[string][]gomutants.TestRef{
		id('a'): {{Package: "m/q", Name: "TestQ"}, {Package: "m/p", Name: "TestA"}},
		id('b'): {{Package: "m/p", Name: "TestA"}},
	}}
	var buf bytes.Buffer
	if done, err := answerSetup(context.Background(), c, "P", Setup{Covering: true}, json.NewEncoder(&buf)); done || err != nil {
		t.Fatalf("covering: %v %v", done, err)
	}
	var cl CoveringLine
	if err := json.Unmarshal(buf.Bytes(), &cl); err != nil || !reflect.DeepEqual(cl.Packages, []string{"m/p", "m/q"}) || cl.Shared.TimeoutMS != 0 {
		t.Fatalf("covering line: %v %+v", err, cl)
	}
	// with the timeout set from the controls it is a shared map like any other
	cl.Shared.TimeoutMS = 20000
	cov, timeout, err := unpackShared(cl.Shared, "P")
	if err != nil || timeout != 20*time.Second || !reflect.DeepEqual(cov, map[string][]gomutants.TestRef{
		id('a'): {{Package: "m/q", Name: "TestQ"}, {Package: "m/p", Name: "TestA"}},
		id('b'): {{Package: "m/p", Name: "TestA"}},
	}) {
		t.Fatalf("unpack: %v %v %v", cov, timeout, err)
	}
	if done, _ := answerSetup(context.Background(), c, "P", Setup{Compute: true}, json.NewEncoder(&buf)); !done {
		t.Fatal("compute ends the setup")
	}
}
