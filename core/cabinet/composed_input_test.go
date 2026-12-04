package cabinet

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/stepinput"
)

// keepingSource is a trace source that keeps run objects.
type keepingSource struct {
	fakeSource
	chain string
	kept  [][]byte
}

func (s *keepingSource) KeepRunObjects(chain string, objects [][]byte) {
	s.chain, s.kept = chain, objects
}

func (s *keepingSource) digests() map[string]string {
	m := map[string]string{}
	for _, o := range s.kept {
		m[evidencestore.Digest(o)] = string(o)
	}
	return m
}

// composeRun is a service with the native echo module and a WASM module answering `answer` to process.
func composeRun(t *testing.T, src TraceV2Source, fn interface{}, answer string) (*v2Run, *MockCicWasmHost) {
	t.Helper()
	r := newV2Run(t, src, fn)
	mod, err := NewModuleDescriptor(context.Background(), BaseBlock{Name: "reader", Version: "1.0"}, "wasm/test", nil, []string{"x"}, wasmHeader)
	require.NoError(t, err)
	r.svc.modules.Put(mod)
	host := new(MockCicWasmHost)
	host.On("Process", mock.Anything, mock.Anything, mock.Anything).Return(answer, "null").Maybe()
	host.On("Close", mock.Anything).Return(nil).Maybe()
	mgr := new(MockWasmManager)
	mgr.On("NewHostInstance", mock.Anything, mod.ID()).Return(cicWasmHost(host), nil).Maybe()
	r.svc.wasmManager = mgr
	return r, host
}

func (r *v2Run) runWith(t *testing.T, payload map[string]any, steps ...string) (*SetResponse, error) {
	t.Helper()
	wf, err := NewWorkflow(context.Background(), WorkflowIdentity{Version: "1.0"}, WorkflowConfig{Name: "wf.compose", Steps: steps}, WorkflowSigning{})
	require.NoError(t, err)
	r.svc.workflows.Put(wf)
	return r.svc.Setx(context.Background(), &SetPayload{WorkflowID: wf.ID(), SourceDigest: "git:abc", Payload: payload})
}

const (
	readStep    = "reader@1.0.process(input) -> observed"
	bindStep    = "echo@1.0.echo({observation_b64=observed.result#b64, scope_id=input.scope_id}) -> bound"
	verdictStep = "echo@1.0.echo(bound) -> verdict"
	goodAnswer  = `{"status":"ok","result":{"name":"vcn","count":9007199254740991}}`
)

func TestAComposedInputIsBuiltBoundAndKept(t *testing.T) {
	src := &keepingSource{}
	r, _ := composeRun(t, src, okEcho, goodAnswer)
	resp, err := r.runWith(t, map[string]any{"scope_id": "s-1"}, readStep, bindStep, verdictStep)
	require.NoError(t, err)

	member := base64.StdEncoding.EncodeToString([]byte(`{"count":9007199254740991,"name":"vcn"}`))
	composed := `{"observation_b64":"` + member + `","scope_id":"s-1"}`
	assert.Equal(t, map[string]any{"observation_b64": member, "scope_id": "s-1"}, resp.Results["bound"])

	require.Len(t, r.arts, 1)
	a := r.arts[0]
	requireVerified(t, a)
	assert.Equal(t, a.ChainHash, src.chain)
	kept := src.digests()
	assert.Equal(t, composed, kept[a.Steps[1].InputDigest], "the composed input, under the consuming step's input digest")
	assert.Equal(t, `{"result":{"count":9007199254740991,"name":"vcn"},"status":"ok"}`, kept[*a.Steps[0].OutputDigest])
	assert.Equal(t, `{"scope_id":"s-1"}`, kept[a.Steps[0].InputDigest], "the original input, under the reference step's input digest")
	assert.Len(t, kept, 3, "nothing else is kept")
}

func TestLaterReadersSeeTheFixedInputAndOutputs(t *testing.T) {
	src := &keepingSource{}
	meddle := func(_ context.Context, in interface{}) (interface{}, error) {
		m := in.(map[string]interface{})
		out := map[string]interface{}{}
		for k, v := range m {
			out[k] = v
			m[k] = "meddled"
		}
		return out, nil
	}
	r, _ := composeRun(t, src, meddle, goodAnswer)
	resp, err := r.runWith(t, map[string]any{"scope_id": "s-1"},
		"echo@1.0.echo(input) -> first", "echo@1.0.echo(first) -> again", "echo@1.0.echo(first) -> third",
		"echo@1.0.echo({a=first.scope_id, b=input.scope_id}) -> bound")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"a": "s-1", "b": "s-1"}, resp.Results["bound"])
	assert.Equal(t, map[string]any{"scope_id": "s-1"}, resp.Results["third"], "a reader gets its own copy")
	a := r.arts[0]
	assert.Equal(t, a.Steps[0].InputDigest, "sha256:"+mustHash(t, map[string]any{"scope_id": "s-1"}))
	assert.Equal(t, a.Steps[1].InputDigest, a.Steps[2].InputDigest)
}

func mustHash(t *testing.T, v any) string {
	t.Helper()
	h, err := hashValue(v)
	require.NoError(t, err)
	return h
}

func TestACompositionRefusesBeforeTheStepRuns(t *testing.T) {
	for name, c := range map[string]struct {
		payload map[string]any
		answer  string
		steps   []string
		want    string
		reads   int
	}{
		"a number the host would round":      {nil, `{"result":{"n":9007199254740993}}`, []string{readStep, bindStep}, "COMPOSE_NUMERIC_PROFILE", 1},
		"a decimal beside the taken member":  {nil, `{"result":{},"n":0.5}`, []string{readStep, bindStep}, "COMPOSE_NUMERIC_PROFILE", 1},
		"an answer that is not JSON":         {nil, `plain`, []string{readStep, bindStep}, "COMPOSE_TEXT", 1},
		"a failed read in a successful step": {nil, `{"status":"error"}`, []string{readStep, bindStep}, "COMPOSE_SOURCE", 1},
		"a number in the decoded input":      {map[string]any{"scope_id": "s", "n": 1}, goodAnswer, []string{readStep, bindStep}, "COMPOSE_NUMERIC_PROFILE", 0},
		"a missing caller member":            {map[string]any{}, goodAnswer, []string{readStep, bindStep}, "COMPOSE_SOURCE", 1},
		"an unknown source":                  {nil, goodAnswer, []string{bindStep}, "COMPOSE_GRAPH", 0},
		"a bad writing":                      {nil, goodAnswer, []string{"echo@1.0.echo({b=input.scope_id, a=input.scope_id}) -> bound"}, "COMPOSE_SYNTAX", 0},
	} {
		src := &keepingSource{}
		r, host := composeRun(t, src, okEcho, c.answer)
		payload := c.payload
		if payload == nil {
			payload = map[string]any{"scope_id": "s-1"}
		}
		resp, err := r.runWith(t, payload, c.steps...)
		require.Error(t, err, name)
		assert.Nil(t, resp, name)
		assert.True(t, errors.Is(err, ErrInvalid), name)
		assert.ErrorContains(t, err, c.want, name)
		host.AssertNumberOfCalls(t, "Process", c.reads)
		for _, a := range r.arts {
			assert.NotEqual(t, ExecutionSucceeded, a.Outcome.Execution, name)
			require.NoError(t, ValidateArtifactV2(a), name)
		}
	}
}

func TestANativeStepOnThePathMayHoldNoNumber(t *testing.T) {
	number := func(context.Context, interface{}) (interface{}, error) { return map[string]interface{}{"n": 1}, nil }
	r, _ := composeRun(t, &keepingSource{}, number, goodAnswer)
	_, err := r.runWith(t, map[string]any{"scope_id": "s"}, "echo@1.0.echo(input) -> x", "echo@1.0.echo({a=x}) -> y")
	assert.ErrorContains(t, err, "COMPOSE_NUMERIC_PROFILE")
}

func TestAStepOffThePathKeepsItsOldBehaviour(t *testing.T) {
	r, _ := composeRun(t, &keepingSource{}, okEcho, `{"n":0.5}`)
	resp, err := r.runWith(t, map[string]any{"scope_id": "s"},
		"reader@1.0.process(input) -> aside", "echo@1.0.echo({a=input.scope_id}) -> bound")
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"n": 0.5}, resp.Results["aside"])

	// and a workflow without a composition is untouched, numbers and all
	plain, _ := composeRun(t, fakeSource{}, okEcho, `{"n":9007199254740993}`)
	_, err = plain.runWith(t, map[string]any{"n": 1}, "reader@1.0.process(input) -> out")
	require.NoError(t, err)
}

func TestAComposingWorkflowNeedsEvidence(t *testing.T) {
	steps := []string{"echo@1.0.echo({a=input.scope_id}) -> bound"}
	payload := map[string]any{"scope_id": "s"}
	for name, src := range map[string]TraceV2Source{"no trace": nil, "a source that keeps nothing": fakeSource{}} {
		r, _ := composeRun(t, src, okEcho, goodAnswer)
		_, err := r.runWith(t, payload, steps...)
		assert.True(t, errors.Is(err, ErrInvalid), name)
		assert.ErrorContains(t, err, "composes inputs", name)
	}

	r, _ := composeRun(t, &keepingSource{}, okEcho, goodAnswer)
	WithTraceV2(&keepingSource{}, func(context.Context, *ProofArtifactV2) error { return errors.New("disk full") })(r.svc)
	resp, err := r.runWith(t, payload, steps...)
	assert.Nil(t, resp)
	var required *EvidenceRequiredError
	require.True(t, errors.As(err, &required), "a composed run whose evidence was not stored fails, whatever the setting")
	assert.Equal(t, ProofErrEvidenceNotStored, required.ErrorCode)
}

// The verifier reads the variables of a step from its text with its own function: both must split it alike.
func TestStepTextsAreSplitAsTheGraphSplitsThem(t *testing.T) {
	for _, text := range []string{
		"a@1.0.f(input)", "a@1.0.f(input) -> out", "a.f({a=x.y#b64, b=input.c}) -> bound", "a.f(x) ->  spaced ",
		"a.f(x(y)) -> z", "a.f({a=x}) -> b -> c", "a.f(x) -> ", "a.f x", "a.f(x", "a.f)(",
	} {
		g, gerr := parseStep(text)
		s, serr := stepinput.FromText(text)
		if gerr != nil {
			continue // a step the graph refuses never runs, so no artifact records it as run
		}
		require.NoError(t, serr, text)
		assert.Equal(t, stepinput.Step{Input: g.InputKey, Output: g.OutputKey}, s, text)
	}
}

// The producer and the independent verifier agree on a real run: what the run kept is enough to compose again.
func TestTheVerifierComposesAProducedRunAgain(t *testing.T) {
	src := &keepingSource{}
	r, _ := composeRun(t, src, okEcho, goodAnswer)
	_, err := r.runWith(t, map[string]any{"scope_id": "s-1"}, readStep, bindStep, verdictStep)
	require.NoError(t, err)
	a := r.arts[0]
	doc, err := json.Marshal(a)
	require.NoError(t, err)
	kept := keptEvidence{}
	for _, o := range src.kept {
		kept[evidencestore.Digest(o)] = o
	}
	var pins []string
	for _, s := range a.Steps {
		pins = append(pins, evidencestore.Digest([]byte(s.Name)))
	}
	opt := o1verify.Options{LegacyDigestOnlyAuthorization: true, Evidence: kept, AcceptedStepTexts: pins,
		HostInteractions: map[string][]map[string]any{EmptyHostInteractionsDigestV2(): {}}}
	res := o1verify.Verify(doc, opt)
	require.Empty(t, res.Problems)
	found := false
	for _, c := range res.Claims {
		if c.ID == o1verify.ClaimInputComposition {
			found = true
			assert.Equal(t, o1verify.ClaimEstablished, c.Status, c.Reason)
			assert.Equal(t, []int{1}, c.Steps)
			require.Len(t, c.Members, 2)
			assert.Equal(t, []string{o1verify.OriginStep, o1verify.OriginCaller}, []string{c.Members[0].Origin, c.Members[1].Origin})
		}
	}
	assert.True(t, found)
}

type keptEvidence map[string][]byte

func (k keptEvidence) Get(d string) ([]byte, error) {
	if b, ok := k[d]; ok {
		return b, nil
	}
	return nil, &evidencestore.Error{Code: evidencestore.CodeMissing, Digest: d}
}
