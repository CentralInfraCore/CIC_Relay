package evalhost

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/o1verify"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const contract = "cic-eval/engine-process@2"

func d(c string) string { return "sha256:" + strings.Repeat(c, 64) }

var (
	request = []byte(`{"protocol":2}`)
	binary  = d("b")
)

type fakeRunner struct {
	res   *enginecli.Result
	err   error
	calls int
}

func (f *fakeRunner) Evaluate(context.Context, []byte) (*enginecli.Result, error) {
	f.calls++
	return f.res, f.err
}

func accepted() *enginecli.Result {
	return &enginecli.Result{Response: []byte("raw answer"), Verdict: []byte("verdict"), Engine: enginecli.Identity{Name: "e", Version: "1", Source: "s"}}
}

func policy(t *testing.T) *evalpolicy.Policy {
	t.Helper()
	raw := []byte(`{"kind":"CICEvaluatorPolicy","version":1,"binding_modules":[],"contracts":[{"contract_id":"` + contract +
		`","evaluators":[{"binary_sha256":"` + binary + `","label":"l"}]}]}`)
	p, err := evalpolicy.Admit(raw, []string{evalpolicy.Digest(raw)})
	require.NoError(t, err)
	return p
}

func scope(p *evalpolicy.Policy) *Scope {
	return &Scope{ExecutionID: "0b1c2d3e-4f50-4a61-9b72-8c93a4b5c6d7", WorkflowID: "wf", StepIndex: 2, InputDigest: d("1"),
		Operation: "bind", EnvelopeDigest: d("2"), ProfileDigest: d("3"), Policy: p}
}

func binding(req []byte) boundrecord.InputBinding {
	var b boundrecord.InputBinding
	b.Request.Digest = sha(req)
	return b
}

func wire(t *testing.T, contractID string, bind, req []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"contract_id": contractID,
		"input_binding_b64": base64.StdEncoding.EncodeToString(bind), "request_b64": base64.StdEncoding.EncodeToString(req)})
	require.NoError(t, err)
	return b
}

func host(t *testing.T, r Runner, pin string) *Host {
	t.Helper()
	h, err := New(map[string]Evaluator{contract: {BinarySHA256: pin, Runner: r}})
	require.NoError(t, err)
	return h
}

// records parses the sealed records of a log.
func records(t *testing.T, log *hostsign.Log) []evalrecord.Record {
	t.Helper()
	var out []evalrecord.Record
	for _, it := range log.Items() {
		require.Equal(t, evalrecord.Header, it.Header)
		r, err := evalrecord.Parse(it.Sealed)
		require.NoError(t, err)
		out = append(out, r)
	}
	return out
}

// verifierDigest is the list digest as the verifier recomputes it from the archived form.
func verifierDigest(t *testing.T, log *hostsign.Log) (string, error) {
	t.Helper()
	raw, err := json.Marshal(log.Items())
	require.NoError(t, err)
	var maps []map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&maps))
	return o1verify.InteractionsDigest(maps)
}

func TestAnAcceptedEvaluationIsRecordedAndASecondCallFailsTheStep(t *testing.T) {
	p, runner := policy(t), &fakeRunner{res: accepted()}
	h, s, log := host(t, runner, binary), scope(p), hostsign.NewLog()
	assert.Equal(t, CodeMissing, s.Failure(), "granted and not yet asked")
	in := binding(request)

	a := h.Evaluate(context.Background(), s, log, wire(t, contract, in.Bytes(), request))
	require.True(t, a.OK, a.Code)
	assert.Empty(t, s.Failure())
	assert.Equal(t, Answer{OK: true, Response: []byte("raw answer"), Verdict: []byte("verdict"), RequestSHA256: sha(request),
		ResponseSHA256: sha([]byte("raw answer")), VerdictDigest: sha([]byte("verdict")), BinarySHA256: binary,
		EngineName: "e", EngineVersion: "1", EngineSource: "s"}, a)
	got := records(t, log)
	require.Len(t, got, 1)
	want := evalrecord.Record{InteractionID: s.ExecutionID + "/2/0", Seq: 0, Decision: evalrecord.Allowed, Operation: "bind", ContractID: contract,
		ExecutionID: s.ExecutionID, WorkflowID: "wf", StepIndex: 2, InputDigest: d("1"), ModuleEnvelopeDigest: opt(d("2")), ProfileDigest: opt(d("3")),
		EvaluatorBinarySHA256: opt(binary), EvaluatorPolicyDigest: opt(p.Digest()), BindingDigest: opt(in.Digest()),
		RequestSHA256: opt(sha(request)), ResponseSHA256: opt(sha([]byte("raw answer"))), VerdictDigest: opt(sha([]byte("verdict")))}
	assert.Equal(t, want, got[0])

	again := h.Evaluate(context.Background(), s, log, wire(t, contract, in.Bytes(), request))
	assert.Equal(t, Answer{Code: CodeAlreadyAttempted}, again)
	assert.Equal(t, CodeAlreadyAttempted, s.Failure())
	assert.Equal(t, 1, runner.calls)
	got = records(t, log)
	require.Len(t, got, 2)
	assert.Equal(t, evalrecord.Denied, got[1].Decision)
	assert.Equal(t, 1, got[1].Seq)

	producer, err := log.Digest()
	require.NoError(t, err)
	verifier, err := verifierDigest(t, log)
	require.NoError(t, err)
	assert.Equal(t, producer, verifier, "producer and verifier compute the same list digest")
}

// WP4-FAIL-1a: a second call fails the step whatever became of the first.
func TestASecondCallFailsTheStepAfterADeniedAndAFailedOne(t *testing.T) {
	in := binding(request)
	for name, c := range map[string]struct {
		runner *fakeRunner
		first  []byte
		runs   int
	}{
		"after a denied call": {&fakeRunner{res: accepted()}, []byte("{"), 0},
		"after a failed run":  {&fakeRunner{err: &enginecli.Error{Code: enginecli.CodeTimeout}}, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			h, s, log := host(t, c.runner, binary), scope(policy(t)), hostsign.NewLog()
			first := c.first
			if first == nil {
				first = wire(t, contract, in.Bytes(), request)
			}
			require.False(t, h.Evaluate(context.Background(), s, log, first).OK)
			again := h.Evaluate(context.Background(), s, log, wire(t, contract, in.Bytes(), request))
			assert.Equal(t, Answer{Code: CodeAlreadyAttempted}, again)
			assert.NotEmpty(t, s.Failure())
			assert.Equal(t, c.runs, c.runner.calls, "the second call runs nothing")
			assert.Len(t, records(t, log), 2)
		})
	}
}

func TestEveryRefusalIsRecordedAsDeniedAndRunsNothing(t *testing.T) {
	in := binding(request)
	good := func(t *testing.T) []byte { return wire(t, contract, in.Bytes(), request) }
	for name, c := range map[string]struct {
		scope func(t *testing.T) *Scope
		wire  func(t *testing.T) []byte
		pin   string
		code  string
	}{
		"not granted": {func(*testing.T) *Scope { return scope(nil) }, good, binary, CodeUnauthorized},
		"not JSON":    {nil, func(*testing.T) []byte { return []byte("{") }, binary, CodeRequestInvalid},
		"an unknown member": {nil, func(*testing.T) []byte {
			return []byte(`{"contract_id":"` + contract + `","input_binding_b64":"","request_b64":"","path":"/bin/sh"}`)
		}, binary, CodeRequestInvalid},
		"a bad contract id": {nil, func(t *testing.T) []byte { return wire(t, "engine", in.Bytes(), request) }, binary, CodeRequestInvalid},
		"bad base64": {nil, func(*testing.T) []byte {
			return []byte(`{"contract_id":"` + contract + `","input_binding_b64":"!","request_b64":""}`)
		}, binary, CodeRequestInvalid},
		"a binding not canonical":           {nil, func(t *testing.T) []byte { return wire(t, contract, append(in.Bytes(), ' '), request) }, binary, CodeRequestInvalid},
		"a binding not JSON":                {nil, func(t *testing.T) []byte { return wire(t, contract, []byte("x"), request) }, binary, CodeRequestInvalid},
		"another request":                   {nil, func(t *testing.T) []byte { return wire(t, contract, in.Bytes(), []byte(`{"protocol":3}`)) }, binary, CodeBindingMismatch},
		"an unconfigured contract":          {nil, func(t *testing.T) []byte { return wire(t, "cic-eval/other@1", in.Bytes(), request) }, binary, CodeEvaluatorUnauthorized},
		"a binary the policy does not list": {nil, good, d("c"), CodeEvaluatorUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			runner, log := &fakeRunner{res: accepted()}, hostsign.NewLog()
			s := scope(policy(t))
			if c.scope != nil {
				s = c.scope(t)
			}
			a := host(t, runner, c.pin).Evaluate(context.Background(), s, log, c.wire(t))
			assert.Equal(t, Answer{Code: c.code}, a)
			assert.Equal(t, c.code, s.Failure())
			assert.Zero(t, runner.calls)
			got := records(t, log)
			require.Len(t, got, 1)
			assert.Equal(t, evalrecord.Denied, got[0].Decision)
			assert.Equal(t, c.code, *got[0].Code)
		})
	}
}

func TestAFailedRunIsRecordedWithWhatExisted(t *testing.T) {
	in := binding(request)
	for name, c := range map[string]struct {
		err      error
		code     string
		response *string
	}{
		"interrupted":      {&enginecli.Error{Code: enginecli.CodeTimeout}, enginecli.CodeTimeout, nil},
		"a refused answer": {&enginecli.Error{Code: enginecli.CodeDigestMismatch, Response: []byte("bad")}, enginecli.CodeDigestMismatch, opt(sha([]byte("bad")))},
		"another error":    {errors.New("boom"), CodeFailed, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s, log := scope(policy(t)), hostsign.NewLog()
			a := host(t, &fakeRunner{err: c.err}, binary).Evaluate(context.Background(), s, log, wire(t, contract, in.Bytes(), request))
			assert.Equal(t, Answer{Code: c.code}, a)
			assert.Equal(t, c.code, s.Failure())
			got := records(t, log)
			require.Len(t, got, 1)
			assert.Equal(t, evalrecord.Failed, got[0].Decision)
			assert.Equal(t, c.response, got[0].ResponseSHA256)
			assert.Nil(t, got[0].VerdictDigest)
		})
	}
}

func TestAnAnswerWhoseRecordCanNotBeWrittenIsNotGivenOut(t *testing.T) {
	in := binding(request)
	unwritable := scope(policy(t))
	unwritable.WorkflowID = "wf\nforged=1"
	for name, c := range map[string]struct {
		s   *Scope
		log *hostsign.Log
	}{"no list": {scope(policy(t)), nil}, "an unwritable value": {unwritable, hostsign.NewLog()}} {
		a := host(t, &fakeRunner{res: accepted()}, binary).Evaluate(context.Background(), c.s, c.log, wire(t, contract, in.Bytes(), request))
		assert.Equal(t, Answer{Code: CodeNotRecorded}, a, name)
		assert.Equal(t, CodeNotRecorded, c.s.Failure(), name)
		if c.log != nil {
			assert.Empty(t, c.log.Items(), name)
		}
	}
}

func TestTheVerifierRefusesAnAlteredArchivedRecord(t *testing.T) {
	s, log := scope(policy(t)), hostsign.NewLog()
	in := binding(request)
	require.True(t, host(t, &fakeRunner{res: accepted()}, binary).Evaluate(context.Background(), s, log, wire(t, contract, in.Bytes(), request)).OK)
	text := string(log.Items()[0].Sealed)
	for name, rec := range map[string]map[string]any{
		"not text":         {evalrecord.Header: 7},
		"a second member":  {evalrecord.Header: text, "seq": 0},
		"not a record":     {evalrecord.Header: "x"},
		"another position": {evalrecord.Header: strings.Replace(strings.Replace(text, "/2/0\n", "/2/1\n", 1), "seq=0\n", "seq=1\n", 1)},
	} {
		_, err := o1verify.InteractionsDigest([]map[string]any{rec})
		assert.Error(t, err, name)
	}
}

func TestAHostNeedsCompleteEvaluators(t *testing.T) {
	r := &fakeRunner{}
	for name, m := range map[string]map[string]Evaluator{
		"a bad id":  {"engine": {BinarySHA256: binary, Runner: r}},
		"no pin":    {contract: {Runner: r}},
		"no runner": {contract: {BinarySHA256: binary}},
	} {
		_, err := New(m)
		assert.Error(t, err, name)
	}
}
