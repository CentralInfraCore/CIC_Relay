// Command objmutexec is the CIR-01 (research fork) mutation executor of one worker: it prepares ONE go-mutants session
// (one instrumented tree holding every mutant, the test binaries compiled once) and then measures any set of mutants
// against those binaries, without rebuilding, for as long as it is fed.
//
// Mutation, instrumentation, compilation and the execution of a mutant are go-mutants' (its engine API,
// github.com/P4suta/go-mutants, pinned in go.mod). This program only chooses what to run for one mutant:
//
//   - not accepted by go-mutants (does not compile) -> NOT VIABLE, not executed;
//   - no passing test covers it (Session.CoveringTests) -> NOT COVERED, not executed;
//   - otherwise each package whose tests cover it, with -test.run naming exactly those tests, until one kills it;
//   - a mutant that survives that is confirmed against the WHOLE test binary of its own package and of every covering
//     package (no -test.run): go-mutants' own run widens a package to its whole binary when it cannot narrow it
//     (GOM7603/GOM7604), and a kill the narrowing missed is a kill;
//   - the timeout is max(10s, 5 x the slowest control run), the rule go-mutants derives its own timeout by,
//     measured here with Session.Control on the covering packages.
//
// --tests own (CIR-01 P3, the gremlins-like mode) keeps only the tests of the mutant's own package, as gremlins measures:
// a mutant no test of its own package covers is NOT COVERED, and a survivor is confirmed against its own package's whole
// binary only. --operator narrows the catalogue to named go-mutants families or rules (PrepareOptions.Operators).
//
// Protocol (JSON lines): `objmutexec serve` prepares the session and writes a prepared line (the catalogue and its
// PreparedDigest). It then reads ONE setup line: {"compute": true} measures the covering tests and the timeout here,
// {"shared": {"prepared_digest", "tests", "covering", "timeout_ms"}} takes them from another worker's identical session
// (refused unless the PreparedDigest is this session's: go-mutants' key for reusing evidence between sessions). It
// writes the ready line (with the covering map when it computed it), then reads one request per line, {"task": "...", "mutants": ["<64-hex id>", ...]}, and answers each with
// {"task": "...", "mutants": [{"id", "status", "outcome", "killed_by", "duration_ms"}]} in the request's order.
// status is the vocabulary of scripts/go_shards.py: KILLED, LIVED, TIMED OUT, NOT COVERED, NOT VIABLE. An outcome
// go-mutants could not decide (inconclusive, errored) fails the request; it is never turned into a verdict.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	gomutants "github.com/P4suta/go-mutants"
)

// stringList is a repeatable string flag.
type stringList []string

// String joins the values with commas.
func (s *stringList) String() string { return strings.Join(*s, ",") }

// Set appends one value.
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// CatalogueEntry is one mutant of the prepared session.
type CatalogueEntry struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Package   string `json:"package"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	StartByte uint32 `json:"start_byte"`
	EndByte   uint32 `json:"end_byte"`
	Rule      string `json:"rule"`
	Accepted  bool   `json:"accepted"`
	Covered   bool   `json:"covered"`
}

// Shared is the covering map and the timeout of one prepared session, in a compact form: tests are listed once and
// a mutant names them by index.
type Shared struct {
	PreparedDigest string              `json:"prepared_digest"`
	Tests          [][2]string         `json:"tests"`
	Covering       map[string][]uint32 `json:"covering"`
	TimeoutMS      int64               `json:"timeout_ms"`
}

// Setup is the line serve reads after the prepared line. Compute and Shared end the setup. Covering and Control
// (CIR-01 P3: the covering map's control runs split over the workers) are answered and the next setup line is read:
// Covering computes the covering map alone (a CoveringLine, its Shared without a timeout), Control runs the two
// control runs of one package (a ControlLine); the timeout rule over every package's ControlLine is controlTimeout's.
type Setup struct {
	Compute  bool    `json:"compute"`
	Shared   *Shared `json:"shared"`
	Covering bool    `json:"covering"`
	Control  string  `json:"control"`
}

// CoveringLine answers Setup.Covering: the covering map without a timeout and the packages whose controls set it.
type CoveringLine struct {
	Schema     string   `json:"schema"`
	Shared     *Shared  `json:"shared"`
	Packages   []string `json:"packages"`
	CoveringMS int64    `json:"covering_ms"`
}

// ControlLine answers Setup.Control: the duration of the second of the two control runs of one package, or that
// the package does not pass unmutated (Passed false: refused by the caller only if the package covers a mutant, as
// controlTimeout refuses it; the controls may run before the covering map says which packages cover).
type ControlLine struct {
	Schema    string `json:"schema"`
	Package   string `json:"package"`
	Passed    bool   `json:"passed"`
	ExitCode  int    `json:"exit_code"`
	TimedOut  bool   `json:"timed_out"`
	SecondNS  int64  `json:"second_ns"`
	ElapsedMS int64  `json:"elapsed_ms"`
}

// Ready is the line serve writes once it can measure; the prepared line has the same shape, without the setup fields.
type Ready struct {
	Schema          string           `json:"schema"`
	CatalogDigest   string           `json:"catalog_digest"`
	WorkspaceDigest string           `json:"workspace_digest"`
	PreparedDigest  string           `json:"prepared_digest"`
	Toolchain       string           `json:"toolchain"`
	TimeoutMS       int64            `json:"timeout_ms"`
	PrepareMS       int64            `json:"prepare_ms"`
	CoveringMS      int64            `json:"covering_ms"`
	ControlMS       int64            `json:"control_ms"`
	Mutants         []CatalogueEntry `json:"mutants,omitempty"`
	Shared          *Shared          `json:"shared,omitempty"`
	SharedFrom      bool             `json:"shared_from_another_session,omitempty"`
	// PrepareRetried: the first instrumented verification failed and the second passed (prepareRetrying).
	PrepareRetried bool `json:"prepare_retried,omitempty"`
}

// Request is one task to measure.
type Request struct {
	Task    string   `json:"task"`
	Mutants []string `json:"mutants"`
}

// Verdict is the measured state of one mutant.
type Verdict struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Outcome  string `json:"outcome,omitempty"`
	KilledBy string `json:"killed_by,omitempty"`
	Widened  bool   `json:"widened,omitempty"`
	// Retimed: an execution timed out and was run once more with retime x the timeout; Status is the second run's.
	Retimed    bool  `json:"retimed,omitempty"`
	DurationMS int64 `json:"duration_ms"`
	// Attempts are the raw runs of a retimed execution, the timed-out one first.
	Attempts []Attempt `json:"attempts,omitempty"`
}

// Attempt is one run of a retimed execution: the package, its timeout, go-mutants' outcome and the time it took.
type Attempt struct {
	Package    string `json:"package"`
	TimeoutMS  int64  `json:"timeout_ms"`
	Outcome    string `json:"outcome"`
	DurationMS int64  `json:"duration_ms"`
}

// Response answers one request.
type Response struct {
	Task    string    `json:"task"`
	Mutants []Verdict `json:"mutants,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// session is what the executor needs of a prepared go-mutants session (an interface, so the policy can be tested).
type session interface {
	Exec(ctx context.Context, request gomutants.ExecRequest) (gomutants.MutantResult, error)
}

// executor holds the prepared session.
type executor struct {
	session  session
	accepted map[string]bool
	pkgOf    map[string]string
	covering map[string][]gomutants.TestRef
	timeout  time.Duration
	jobs     int
	retime   int  // the timeout factor of the second run of a timed-out execution; below 2 nothing is run again
	ownOnly  bool // --tests own: only the tests of the mutant's own package (gremlins' scope)
}

// retimeFactor is the timeout factor of the one repeated run of a timed-out execution (executor.exec).
const retimeFactor = 2

// exec runs one execution of the mutant, and once more with retime x the timeout when it timed out: a timeout on a
// loaded runner is not a verdict (round 5: two survivors timed out on a slow worker and lived in rounds 4 and 6), a
// mutant that hangs again is (rounds 2-7: seven removed loop increments, every round). Status is the second run's.
func (e *executor) exec(ctx context.Context, req gomutants.ExecRequest, v *Verdict) (gomutants.MutantResult, error) {
	res, err := e.session.Exec(ctx, req)
	v.DurationMS += res.Duration.Milliseconds()
	if err != nil || res.Outcome != gomutants.OutcomeTimedOut || e.retime < 2 {
		return res, err
	}
	v.Attempts = append(v.Attempts, Attempt{req.Package, req.Timeout.Milliseconds(), string(res.Outcome), res.Duration.Milliseconds()})
	req.Timeout *= time.Duration(e.retime)
	v.Retimed = true
	res, err = e.session.Exec(ctx, req)
	v.DurationMS += res.Duration.Milliseconds()
	if err == nil {
		v.Attempts = append(v.Attempts, Attempt{req.Package, req.Timeout.Milliseconds(), string(res.Outcome), res.Duration.Milliseconds()})
	}
	return res, err
}

// testPattern is an anchored -test.run alternation of top-level test names.
func testPattern(names []string) string {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	quoted := make([]string, len(sorted))
	for i, n := range sorted {
		quoted[i] = regexp.QuoteMeta(n)
	}
	return "-test.run=^(" + strings.Join(quoted, "|") + ")$"
}

// byPackage groups test references by package, in package order.
func byPackage(refs []gomutants.TestRef) ([]string, map[string][]string) {
	m := map[string][]string{}
	for _, r := range refs {
		m[r.Package] = append(m[r.Package], r.Name)
	}
	pkgs := make([]string, 0, len(m))
	for p := range m {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	return pkgs, m
}

// measure runs one mutant: NOT VIABLE and NOT COVERED without execution, else the covering packages until a kill.
func (e *executor) measure(ctx context.Context, id string) (Verdict, error) {
	accepted, known := e.accepted[id]
	if !known {
		return Verdict{ID: id}, fmt.Errorf("%s: not in the prepared catalogue", id)
	}
	if !accepted {
		return Verdict{ID: id, Status: "NOT VIABLE"}, nil
	}
	refs := e.covering[id]
	if e.ownOnly {
		refs = ownRefs(refs, e.pkgOf[id])
	}
	if len(refs) == 0 {
		return Verdict{ID: id, Status: "NOT COVERED"}, nil
	}
	pkgs, names := byPackage(refs)
	v := Verdict{ID: id, Status: "LIVED"}
	for _, p := range pkgs {
		res, err := e.exec(ctx, gomutants.ExecRequest{
			Mutant: id, Package: p, Args: []string{testPattern(names[p])}, Timeout: e.timeout,
		}, &v)
		if err != nil {
			return v, fmt.Errorf("%s in %s: %w", id[:20], p, err)
		}
		switch res.Outcome {
		case gomutants.OutcomeKilled:
			v.Status, v.Outcome, v.KilledBy = "KILLED", string(res.Outcome), res.KilledBy
			return v, nil
		case gomutants.OutcomeTimedOut:
			v.Status, v.Outcome = "TIMED OUT", string(res.Outcome)
			return v, nil
		case gomutants.OutcomeSurvived:
			v.Outcome = string(res.Outcome)
		default:
			return v, fmt.Errorf("%s in %s: go-mutants could not decide: %s", id[:20], p, res.Outcome)
		}
	}
	// confirmation: the whole binaries of its own and of the covering packages
	whole := append([]string(nil), pkgs...)
	if own := e.pkgOf[id]; own != "" && !slices.Contains(whole, own) && !e.ownOnly {
		whole = append(whole, own)
	}
	sort.Strings(whole)
	for _, p := range whole {
		res, err := e.exec(ctx, gomutants.ExecRequest{Mutant: id, Package: p, Timeout: e.timeout}, &v)
		if err != nil {
			return v, fmt.Errorf("%s in %s (whole binary): %w", id[:20], p, err)
		}
		switch res.Outcome {
		case gomutants.OutcomeKilled:
			v.Status, v.Outcome, v.KilledBy, v.Widened = "KILLED", string(res.Outcome), res.KilledBy, true
			return v, nil
		case gomutants.OutcomeTimedOut:
			v.Status, v.Outcome, v.Widened = "TIMED OUT", string(res.Outcome), true
			return v, nil
		case gomutants.OutcomeSurvived:
		default:
			return v, fmt.Errorf("%s in %s (whole binary): go-mutants could not decide: %s", id[:20], p, res.Outcome)
		}
	}
	return v, nil
}

// ownRefs keeps the references to tests of package own.
func ownRefs(refs []gomutants.TestRef, own string) []gomutants.TestRef {
	var out []gomutants.TestRef
	for _, r := range refs {
		if own != "" && r.Package == own {
			out = append(out, r)
		}
	}
	return out
}

// serveOne measures the mutants of one request with e.jobs concurrent executions.
func (e *executor) serveOne(ctx context.Context, req Request) Response {
	out := make([]Verdict, len(req.Mutants))
	errs := make([]error, len(req.Mutants))
	sem := make(chan struct{}, max(1, e.jobs))
	var wg sync.WaitGroup
	for i, id := range req.Mutants {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out[i], errs[i] = e.measure(ctx, id)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return Response{Task: req.Task, Error: err.Error()}
	}
	return Response{Task: req.Task, Mutants: out}
}

// loop answers requests line by line until the input ends.
func (e *executor) loop(ctx context.Context, in io.Reader, enc *json.Encoder) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	return e.loopScanner(ctx, sc, enc)
}

// loopScanner answers the remaining lines of sc.
func (e *executor) loopScanner(ctx context.Context, sc *bufio.Scanner, enc *json.Encoder) error {
	for sc.Scan() {
		var req Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			return fmt.Errorf("request: %w", err)
		}
		if err := enc.Encode(e.serveOne(ctx, req)); err != nil {
			return err
		}
	}
	return sc.Err()
}

// controller runs a control run of a package; *gomutants.Session is one.
type controller interface {
	Control(ctx context.Context, request gomutants.ControlRequest) (gomutants.ControlResult, error)
}

// controlRuns runs the two control runs of one package: the duration of the second, or the failing run's exit code
// and timeout (ok false; the second run is not made). err only when go-mutants could not run it.
func controlRuns(ctx context.Context, s controller, p string) (second time.Duration, exit int, timedOut, ok bool, err error) {
	for run := 0; run < 2; run++ {
		res, err := s.Control(ctx, gomutants.ControlRequest{Package: p, Timeout: 10 * time.Minute})
		if err != nil {
			return 0, 0, false, false, fmt.Errorf("control of %s: %w", p, err)
		}
		if res.ExitCode != 0 || res.TimedOut {
			return 0, res.ExitCode, res.TimedOut, false, nil
		}
		if run == 1 {
			second = res.Duration
		}
	}
	return second, 0, false, true, nil
}

// controlSecond runs the two control runs of one package and returns the duration of the second; a package that
// does not pass unmutated is an error.
func controlSecond(ctx context.Context, s controller, p string) (time.Duration, error) {
	second, exit, _, ok, err := controlRuns(ctx, s, p)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("control of %s does not pass unmutated (exit %d)", p, exit)
	}
	return second, nil
}

// timeoutRule is max(10s, 5 x the slowest second control run), go-mutants' rule.
func timeoutRule(slowest time.Duration) time.Duration {
	return max(10*time.Second, 5*slowest)
}

// controlTimeout is timeoutRule over the second control run of every covering package.
func controlTimeout(ctx context.Context, s controller, pkgs []string) (time.Duration, error) {
	slowest := time.Duration(0)
	for _, p := range pkgs {
		d, err := controlSecond(ctx, s, p)
		if err != nil {
			return 0, err
		}
		slowest = max(slowest, d)
	}
	return timeoutRule(slowest), nil
}

// packShared turns a covering map into its compact, deterministic form.
func packShared(prepared string, covering map[string][]gomutants.TestRef, timeout time.Duration) *Shared {
	index := map[[2]string]uint32{}
	var tests [][2]string
	ids := make([]string, 0, len(covering))
	for id := range covering {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, r := range covering[id] {
			k := [2]string{r.Package, r.Name}
			if _, ok := index[k]; !ok {
				index[k] = 0
				tests = append(tests, k)
			}
		}
	}
	sort.Slice(tests, func(i, j int) bool {
		return tests[i][0] < tests[j][0] || (tests[i][0] == tests[j][0] && tests[i][1] < tests[j][1])
	})
	for i, k := range tests {
		index[k] = uint32(i)
	}
	out := &Shared{PreparedDigest: prepared, Tests: tests, Covering: map[string][]uint32{}, TimeoutMS: timeout.Milliseconds()}
	for _, id := range ids {
		for _, r := range covering[id] {
			out.Covering[id] = append(out.Covering[id], index[[2]string{r.Package, r.Name}])
		}
	}
	return out
}

// unpackShared is the inverse of packShared, refused for another session.
func unpackShared(sh *Shared, prepared string) (map[string][]gomutants.TestRef, time.Duration, error) {
	if sh.PreparedDigest != prepared {
		return nil, 0, fmt.Errorf("shared covering map of prepared session %q, this session is %q", sh.PreparedDigest, prepared)
	}
	if sh.TimeoutMS <= 0 {
		return nil, 0, errors.New("shared covering map without a timeout")
	}
	out := map[string][]gomutants.TestRef{}
	for id, idx := range sh.Covering {
		for _, i := range idx {
			if int(i) >= len(sh.Tests) {
				return nil, 0, fmt.Errorf("shared covering map: test index %d out of range", i)
			}
			out[id] = append(out[id], gomutants.TestRef{Package: sh.Tests[i][0], Name: sh.Tests[i][1]})
		}
	}
	return out, time.Duration(sh.TimeoutMS) * time.Millisecond, nil
}

// coveringPackages are the packages of every covering test, sorted.
func coveringPackages(covering map[string][]gomutants.TestRef) []string {
	set := map[string]bool{}
	for _, refs := range covering {
		for _, r := range refs {
			set[r.Package] = true
		}
	}
	pkgs := make([]string, 0, len(set))
	for p := range set {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	return pkgs
}

// failingLines keeps the lines of a go test output that say what failed: FAIL, panic, and the test's own messages.
var failingLines = regexp.MustCompile(`(?m)^(?:FAIL|--- FAIL|panic:|\s+\S+_test\.go:\d+:|\s+Error:|# \S+|\S+\.go:\d+:\d+: |(?:compile|link|\S+/link): ).*$`)

// withVerificationOutput adds to a failed instrumented verification what failed. go-mutants' message keeps only the
// first output line, often an `ok` of a package that passed, which does not say which test failed (round 3, w2).
func withVerificationOutput(err error) error {
	var v *gomutants.VerificationError
	if !errors.As(err, &v) || v.TimedOut {
		return err
	}
	lines := failingLines.FindAllString(string(v.Output), 40)
	if len(lines) == 0 {
		return err
	}
	return fmt.Errorf("%w\n%s", err, strings.Join(lines, "\n"))
}

// prepareRetrying runs prepare, and once more when its instrumented verification failed without timing out: the
// verification runs every test of the module, not only those of the measured packages, so one flaky test anywhere
// (round 6, w8: core/nexus/operator TestPollingWatcher_StateDiff_Create, a 200 ms deadline on a loaded runner) would
// end a worker that measures none of it. A test that fails twice still refuses the session; what failed the first
// time is written to log either way. retried says whether the second attempt was the one that prepared.
func prepareRetrying[T any](prepare func() (T, error), log io.Writer) (s T, retried bool, err error) {
	s, err = prepare()
	var v *gomutants.VerificationError
	if err == nil || !errors.As(err, &v) || v.TimedOut {
		return s, false, withVerificationOutput(err)
	}
	fmt.Fprintf(log, "objmutexec: the instrumented verification failed; preparing once more\n%v\n", withVerificationOutput(err))
	s, err = prepare()
	return s, err == nil, withVerificationOutput(err)
}

// serve prepares one go-mutants session for root, writes the prepared line, takes the setup line (a shared covering
// map or compute), writes the ready line, then answers one request per input line until the input ends.
func serve(ctx context.Context, root string, include []string, profile string, jobs int, in io.Reader, out io.Writer) error {
	return serveLogging(ctx, root, include, profile, jobs, in, out, os.Stderr)
}

// options are the gremlins-like narrowing of a session (CIR-01 P3); the zero value is the full research mode.
type options struct {
	operators []string
	ownOnly   bool
}

// serveOptions is serve with options.
func serveOptions(ctx context.Context, root string, include []string, profile string, jobs int, o options, in io.Reader, out io.Writer) error {
	return serveLoggingOptions(ctx, root, include, profile, jobs, o, in, out, os.Stderr)
}

// serveLogging is serve with the log of a retried preparation written to log.
func serveLogging(ctx context.Context, root string, include []string, profile string, jobs int, in io.Reader, out, log io.Writer) error {
	return serveLoggingOptions(ctx, root, include, profile, jobs, options{}, in, out, log)
}

// serveLoggingOptions is serveLogging with options.
func serveLoggingOptions(ctx context.Context, root string, include []string, profile string, jobs int, o options, in io.Reader, out, log io.Writer) error {
	t0 := time.Now()
	// every attempt opens its own workspace: go-mutants prepares a workspace once ("workspace has already been
	// prepared"), so the retry of a flaky verification needs a fresh one; a failed attempt's workspace is closed
	var ws *gomutants.Workspace
	defer func() {
		if ws != nil {
			ws.Close()
		}
	}()
	s, retried, err := prepareRetrying(func() (*gomutants.Session, error) {
		if ws != nil {
			ws.Close()
			ws = nil
		}
		w, err := gomutants.Open(ctx, root)
		if err != nil {
			return nil, err
		}
		ws = w
		return w.Prepare(ctx, gomutants.PrepareOptions{Profile: profile, Operators: o.operators, Include: include, Jobs: jobs})
	}, log)
	if err != nil {
		return err
	}
	cat := s.Catalog()
	e := &executor{session: s, accepted: map[string]bool{}, pkgOf: map[string]string{}, jobs: jobs, retime: retimeFactor, ownOnly: o.ownOnly}
	ready := Ready{
		Schema: "objmutexec-ready/2", CatalogDigest: cat.Digest, WorkspaceDigest: cat.WorkspaceDigest,
		PreparedDigest: cat.PreparedDigest, Toolchain: cat.Toolchain, PrepareMS: time.Since(t0).Milliseconds(),
		PrepareRetried: retried,
	}
	for _, m := range cat.Mutants {
		e.accepted[m.ID] = m.Accepted
		e.pkgOf[m.ID] = m.Package
		ready.Mutants = append(ready.Mutants, CatalogueEntry{
			ID: m.ID, Path: m.Path, Package: m.Package, Line: m.Line, Column: m.Column,
			StartByte: m.StartByte, EndByte: m.EndByte, Rule: m.Rule, Accepted: m.Accepted,
		})
	}
	enc := json.NewEncoder(out)
	prepared := ready
	prepared.Schema = "objmutexec-prepared/1"
	if err := enc.Encode(prepared); err != nil {
		return err
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 256<<20)
	var setup Setup
	for {
		if !sc.Scan() {
			return errors.New("no setup line")
		}
		setup = Setup{}
		if err := json.Unmarshal(sc.Bytes(), &setup); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
		if done, err := answerSetup(ctx, s, cat.PreparedDigest, setup, enc); err != nil || done {
			if err != nil {
				return err
			}
			break
		}
	}
	switch {
	case setup.Shared != nil:
		if e.covering, e.timeout, err = unpackShared(setup.Shared, cat.PreparedDigest); err != nil {
			return err
		}
		ready.SharedFrom = true
	case setup.Compute:
		t1 := time.Now()
		if e.covering, err = s.CoveringTests(ctx); err != nil {
			return err
		}
		ready.CoveringMS = time.Since(t1).Milliseconds()
		t2 := time.Now()
		if e.timeout, err = controlTimeout(ctx, s, coveringPackages(e.covering)); err != nil {
			return err
		}
		ready.ControlMS = time.Since(t2).Milliseconds()
		ready.Shared = packShared(cat.PreparedDigest, e.covering, e.timeout)
	default:
		return errors.New("setup names neither compute nor shared")
	}
	ready.TimeoutMS = e.timeout.Milliseconds()
	for i := range ready.Mutants {
		_, ready.Mutants[i].Covered = e.covering[ready.Mutants[i].ID]
	}
	if err := enc.Encode(ready); err != nil {
		return err
	}
	return e.loopScanner(ctx, sc, enc)
}

// setupSession is what answerSetup needs of a prepared session.
type setupSession interface {
	controller
	CoveringTests(ctx context.Context) (map[string][]gomutants.TestRef, error)
}

// answerSetup answers a Covering or Control setup line (false: read the next one); true for a line that ends the
// setup (Compute, Shared, or neither: serve decides).
func answerSetup(ctx context.Context, s setupSession, prepared string, setup Setup, enc *json.Encoder) (bool, error) {
	switch {
	case setup.Control != "":
		t := time.Now()
		d, exit, timedOut, ok, err := controlRuns(ctx, s, setup.Control)
		if err != nil {
			return false, err
		}
		return false, enc.Encode(ControlLine{
			Schema: "objmutexec-control/2", Package: setup.Control, Passed: ok, ExitCode: exit, TimedOut: timedOut,
			SecondNS: d.Nanoseconds(), ElapsedMS: time.Since(t).Milliseconds(),
		})
	case setup.Covering:
		t := time.Now()
		covering, err := s.CoveringTests(ctx)
		if err != nil {
			return false, err
		}
		return false, enc.Encode(CoveringLine{
			Schema: "objmutexec-covering/1", Shared: packShared(prepared, covering, 0),
			Packages: coveringPackages(covering), CoveringMS: time.Since(t).Milliseconds(),
		})
	}
	return true, nil
}

// main runs `objmutexec serve` with its flags; any error ends the process with status 1.
func main() {
	if len(os.Args) < 2 || os.Args[1] != "serve" {
		fmt.Fprintln(os.Stderr, "usage: objmutexec serve --root DIR [--include GLOB]... [--profile NAME] [--operator NAME]... [--tests covering|own] [--jobs N]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	root := fs.String("root", ".", "module root")
	profile := fs.String("profile", "all", "go-mutants operator profile")
	jobs := fs.Int("jobs", gomutants.DefaultJobs(), "concurrent mutant executions and builds")
	tests := fs.String("tests", "covering", "covering: every covering test of the module; own: only the mutant's own package (gremlins)")
	var include, operators stringList
	fs.Var(&include, "include", "mutation glob, repeatable")
	fs.Var(&operators, "operator", "go-mutants family or rule, repeatable; narrows the catalogue")
	_ = fs.Parse(os.Args[2:])
	if *tests != "covering" && *tests != "own" {
		fmt.Fprintln(os.Stderr, "objmutexec: --tests is covering or own")
		os.Exit(2)
	}
	o := options{operators: operators, ownOnly: *tests == "own"}
	if err := serveOptions(context.Background(), *root, include, *profile, *jobs, o, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "objmutexec:", err)
		os.Exit(1)
	}
}
