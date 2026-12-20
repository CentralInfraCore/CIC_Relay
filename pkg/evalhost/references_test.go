package evalhost

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/hostsign"
)

// fakeSource gives fixed bytes or fails.
type fakeSource struct {
	raw []byte
	err error
}

// Resolution is the fixed answer.
func (f fakeSource) Resolution(context.Context) ([]byte, error) { return f.raw, f.err }

// refsPolicy lists the contract that closes a reference resolution, and only that one.
func refsPolicy(t *testing.T) *evalpolicy.Policy {
	t.Helper()
	raw := []byte(`{"kind":"CICEvaluatorPolicy","version":1,"binding_modules":[],"contracts":[{"contract_id":"` + ReferencesContract +
		`","evaluators":[{"binary_sha256":"` + binary + `","label":"l"}]}]}`)
	p, err := evalpolicy.Admit(raw, []string{evalpolicy.Digest(raw)})
	require.NoError(t, err)
	return p
}

// refsHost is a host of the references contract with a source.
func refsHost(t *testing.T, src ReferenceSource) (*Host, *fakeRunner) {
	t.Helper()
	r := &fakeRunner{res: accepted()}
	h, err := New(map[string]Evaluator{ReferencesContract: {BinarySHA256: binary, Runner: r}})
	require.NoError(t, err)
	h.SetReferences(src)
	return h, r
}

// withRefs is an input binding that closes the given resolution bytes.
func withRefs(req, refs []byte) boundrecord.InputBinding {
	in := binding(req)
	if refs != nil {
		in.References = &boundrecord.Link{Kind: "references", Digest: sha(refs)}
	}
	return in
}

// The evaluation of a reference resolution closes exactly the document the host gave the step, and the document is held with the call's
// evidence; a resolution the guest made up, none, or one under the contract that has no such path is refused and nothing is run.
func TestAnEvaluationClosesOnlyTheResolutionTheHostGave(t *testing.T) {
	doc := []byte(`{"kind":"resolution"}`)
	for name, c := range map[string]struct {
		ask      bool
		closes   []byte
		contract string
		ok       bool
	}{
		"the host's own document":     {true, doc, ReferencesContract, true},
		"a substituted document":      {true, []byte(`{"kind":"other"}`), ReferencesContract, false},
		"no document closed":          {true, nil, ReferencesContract, false},
		"a document never asked for":  {false, doc, ReferencesContract, false},
		"the contract without a path": {true, doc, contract, false},
	} {
		h, runner := refsHost(t, fakeSource{raw: doc})
		p := refsPolicy(t)
		if c.contract == contract {
			// the contract that has no such path: a host and a policy of that contract only
			runner = &fakeRunner{res: accepted()}
			var err error
			h, err = New(map[string]Evaluator{contract: {BinarySHA256: binary, Runner: runner}})
			require.NoError(t, err)
			h.SetReferences(fakeSource{raw: doc})
			p = policy(t)
		}
		s, log := scope(p), hostsign.NewLog()
		if c.ask {
			a := h.References(context.Background(), s)
			require.True(t, a.OK, name)
			assert.Equal(t, sha(doc), a.Digest, name)
		}
		in := withRefs(request, c.closes)
		a := h.Evaluate(context.Background(), s, log, wire(t, c.contract, in.Bytes(), request))
		assert.Equal(t, c.ok, a.OK, "%s: %s", name, a.Code)
		if !c.ok {
			assert.Zero(t, runner.calls, name)
			assert.Equal(t, CodeBindingMismatch, a.Code, name)
		}
	}
}

// A host without a source, a source that fails and a second call give nothing; an ungranted step is refused first.
func TestTheHostGivesAResolutionOnceAndOnlyToAGrantedStep(t *testing.T) {
	h, _ := refsHost(t, nil)
	assert.Equal(t, CodeReferencesUnavailable, h.References(context.Background(), scope(refsPolicy(t))).Code, "no source")
	h, _ = refsHost(t, fakeSource{err: errors.New("no ledger")})
	assert.Equal(t, CodeReferencesUnavailable, h.References(context.Background(), scope(refsPolicy(t))).Code, "a failing source")
	h, _ = refsHost(t, fakeSource{raw: []byte("x")})
	s := scope(refsPolicy(t))
	require.True(t, h.References(context.Background(), s).OK)
	assert.Equal(t, CodeReferencesUnavailable, h.References(context.Background(), s).Code, "the second call")
	assert.NotEmpty(t, s.Failure(), "a refused call fails the step")
	assert.Equal(t, CodeUnauthorized, h.References(context.Background(), scope(nil)).Code, "a step that was not granted an evaluation")
}
