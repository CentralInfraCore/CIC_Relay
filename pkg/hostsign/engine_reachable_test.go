// Reachable behaviour that no other test pinned: found by killing mutants that survived the CIR-01 full rounds
// (docs/research/cir-01/p1a-evidence/objqueue/eqrev2).
package hostsign

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- helpers -------------------------------------------------------------------------------------------------------

func eqF(t *testing.T, r *rig, ctx context.Context, req map[string]any) (Response, string) {
	t.Helper()
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	out := r.e.Handle(ctx, raw)
	var resp Response
	require.NoError(t, json.Unmarshal(out, &resp), string(out))
	return resp, string(out)
}

// limitsFlipProfile answers its limits right at the engine's construction and too wide afterwards.
type limitsFlipProfile struct {
	testProfile
	mu    *sync.Mutex
	calls *int
}

func (p limitsFlipProfile) Limits() Limits {
	p.mu.Lock()
	defer p.mu.Unlock()
	*p.calls++
	if *p.calls == 1 {
		return Limits{}
	}
	return Limits{TimeoutMS: 999999}
}

// badDigestProfile has a digest that cannot be a record line.
type badDigestProfile struct{ testProfile }

func (badDigestProfile) Digest() string { return "sha256:5\nx" }

type closeBody struct {
	io.Reader
	closed *bool
}

func (b closeBody) Close() error { *b.closed = true; return nil }

type errReader struct{ n int }

func (r *errReader) Read(p []byte) (int, error) {
	if r.n == 0 {
		r.n = 1
		return copy(p, "{"), nil
	}
	return 0, errors.New("broken")
}

type funcDoer func(*http.Request) (*http.Response, error)

func (f funcDoer) Do(r *http.Request) (*http.Response, error) { return f(r) }

// --- NewEngine ----------------------------------------------------------------------------------------------------

func TestNewEngineRefusesABadConfiguration(t *testing.T) {
	good := func() Config {
		return Config{Policy: refPolicy(), Profiles: []Profile{testProfile{}}, Doer: &countingDoer{}, ProfileDigest: digOther}
	}
	c := good()
	c.Policy = Policy{}
	_, err := NewEngine(c)
	assert.Error(t, err, "an invalid policy")
	c = good()
	c.Doer = nil
	_, err = NewEngine(c)
	assert.Error(t, err, "no doer")
	c = good()
	c.ProfileDigest = "nope"
	_, err = NewEngine(c)
	assert.Error(t, err, "a malformed profile digest")
}

// --- parse ----------------------------------------------------------------------------------------------------------

func TestTrailingDataIsInvalid(t *testing.T) {
	r := newRig(t, nil)
	raw, _ := json.Marshal(baseReq())
	raw = append(raw, []byte(` {}`)...)
	out := string(r.e.Handle(stepFor(context.Background(), raw), raw))
	assert.Contains(t, out, "trailing data")
	assert.Zero(t, r.dc.calls)
}

// --- the step authority's details -------------------------------------------------------------------------------

func TestStepDenialDetailsReachTheGuest(t *testing.T) {
	step := func(op, eff string) context.Context {
		return WithStepAuthority(context.Background(), StepAuthority{Operation: op, Effect: eff, HostBoundary: BoundarySignSend})
	}
	r := newRig(t, func(c *Config) { c.Policy = companionPolicy() })
	put := baseReq()
	sub(put, "request")["method"] = "PUT"
	sub(put, "intent")["operation"] = "execute"
	over := baseReq()
	sub(over, "request")["headers"] = map[string]any{"x-http-method-override": "DELETE"}
	comp := baseReq()
	sub(comp, "intent")["operation"] = "observe-attachments"
	for name, c := range map[string]struct {
		ctx    context.Context
		req    map[string]any
		code   string
		detail string
	}{
		"no authority":     {context.Background(), baseReq(), CodeStepNotAuthorized, "no authorized step of the sign+send boundary"},
		"other operation":  {step("destroy", EffectExternalWrite), baseReq(), CodeStepOperation, "the intent names another operation than the authorized step"},
		"override":         {step("observe", EffectExternalWrite), over, CodeStepEffect, "header x-http-method-override overrides the method"},
		"read step put":    {step("execute", EffectExternalRead), put, CodeStepEffect, "an external-read step sends only GET or HEAD without a body"},
		"local step":       {step("observe", EffectLocal), baseReq(), CodeStepEffect, "the step's effect allows no external request"},
		"companion other":  {step("poll", EffectExternalRead), comp, CodeStepOperation, "the intent names a companion read of another operation than the authorized step"},
		"companion writer": {step("observe", EffectExternalWrite), comp, CodeStepEffect, "a companion read belongs to an external-read step"},
	} {
		resp, out := eqF(t, r, c.ctx, c.req)
		require.NotNil(t, resp.Denial, name+": "+out)
		assert.Equal(t, c.code, resp.Denial.Code, name)
		assert.Equal(t, c.detail, resp.Denial.Detail, name)
	}
}

// --- limits -------------------------------------------------------------------------------------------------------

func TestAProfileWhoseLimitsTurnTooWideIsASignerError(t *testing.T) {
	n := 0
	r := newRig(t, func(c *Config) { c.Profiles = []Profile{limitsFlipProfile{mu: &sync.Mutex{}, calls: &n}} })
	resp, out := r.do(t, baseReq())
	require.NotNil(t, resp.Failure, out)
	assert.Equal(t, CodeSignerError, resp.Failure.Code)
	assert.Zero(t, r.dc.calls)
}

func TestAnUnknownProfileWithABodyIsUnknownNotTooLarge(t *testing.T) {
	r := newRig(t, nil)
	req := baseReq()
	req["signing_profile"] = "http-signature:test:other@1"
	sub(req, "request")["body"] = map[string]any{"base64": base64.StdEncoding.EncodeToString([]byte("hi"))}
	resp, out := r.do(t, req)
	require.NotNil(t, resp.Denial, out)
	assert.Equal(t, CodeProfileUnknown, resp.Denial.Code)
}

// --- transport --------------------------------------------------------------------------------------------------------

func TestAFailureWithAStatusRecordsIt(t *testing.T) {
	r := newRig(t, nil)
	r.dc.body = strings.Repeat("x", 2000)
	resp, out := r.do(t, baseReq())
	require.NotNil(t, resp.Failure, out)
	assert.Equal(t, CodeResponseTooLarge, resp.Failure.Code)
	recs := r.e.Log().Records()
	require.Len(t, recs, 1)
	require.NotNil(t, recs[0].Status)
	assert.Equal(t, 200, *recs[0].Status)
}

func TestARequestThatCannotBeBuiltIsATransportError(t *testing.T) {
	r := newRig(t, func(c *Config) {
		op := c.Policy.Operations["observe"]
		op.PathTemplate = "/20160918/vcns%zz/{resource_id}"
		c.Policy.Operations["observe"] = op
	})
	req := baseReq()
	sub(req, "request")["path"] = "/20160918/vcns%zz/" + resA
	resp, out := r.do(t, req)
	require.NotNil(t, resp.Failure, out)
	assert.Equal(t, CodeTransportError, resp.Failure.Code)
	assert.Equal(t, "request could not be built", resp.Failure.Detail)
}

func TestTheResponseBodyIsClosed(t *testing.T) {
	closed := false
	r := newRig(t, func(c *Config) {
		c.Doer = funcDoer(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: closeBody{strings.NewReader(cannedBd), &closed}, ContentLength: -1}, nil
		})
	})
	resp, out := r.do(t, baseReq())
	assert.Equal(t, "completed", resp.Outcome, out)
	assert.True(t, closed)
}

func TestADeclaredLengthOverTheLimitFailsBeforeReading(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Doer = funcDoer(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(cannedBd)), ContentLength: 5000}, nil
		})
	})
	resp, out := r.do(t, baseReq())
	require.NotNil(t, resp.Failure, out)
	assert.Equal(t, CodeResponseTooLarge, resp.Failure.Code)
}

func TestABrokenResponseBodyIsATransportError(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Doer = funcDoer(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(&errReader{}), ContentLength: -1}, nil
		})
	})
	resp, out := r.do(t, baseReq())
	require.NotNil(t, resp.Failure, out)
	assert.Equal(t, CodeTransportError, resp.Failure.Code)
	assert.Equal(t, "response could not be read", resp.Failure.Detail)
}

// A body read that ends at the request's deadline is a timeout, not a transport error (engine.go: errors.Is DeadlineExceeded).
func TestABodyReadPastTheDeadlineIsATimeout(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Doer = funcDoer(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(deadlineReader{}), ContentLength: -1}, nil
		})
	})
	resp, out := r.do(t, baseReq())
	require.NotNil(t, resp.Failure, out)
	assert.Equal(t, CodeTimeout, resp.Failure.Code)
	assert.Equal(t, "request timed out", resp.Failure.Detail)
}

// deadlineReader fails every read with the deadline of the request's context, wrapped as a transport would.
type deadlineReader struct{}

func (deadlineReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("read body: %w", context.DeadlineExceeded)
}

// --- the marker and the record ------------------------------------------------------------------------------------

func TestAMarkerThatCannotTakeOrSealStopsTheRead(t *testing.T) {
	take := &Marker{Header: "X1", Take: func(context.Context) (any, error) { return nil, errors.New("no") },
		Seal: func(context.Context, int, any) ([]byte, error) { return []byte("X1\n"), nil }}
	seal := &Marker{Header: "X1", Take: func(context.Context) (any, error) { return 1, nil },
		Seal: func(context.Context, int, any) ([]byte, error) { return nil, errors.New("no") }}
	for name, m := range map[string]*Marker{"take": take, "seal": seal} {
		r := newRig(t, func(c *Config) { c.Marker = m })
		raw, _ := json.Marshal(baseReq())
		out := string(r.e.Handle(stepFor(context.Background(), raw), raw))
		assert.Contains(t, out, CodeRequestInvalid, name)
		assert.Contains(t, out, "the position of the host's ledger could not be", name)
	}
}

func TestARecordThatCannotBeWrittenIsInvalid(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Profiles = []Profile{badDigestProfile{}} })
	raw, _ := json.Marshal(baseReq())
	out := string(r.e.Handle(stepFor(context.Background(), raw), raw))
	assert.Contains(t, out, "interaction could not be recorded")
}

func TestLogAppendRefusesABadRecord(t *testing.T) {
	l := NewLog()
	_, _, err := l.Append(Record{RecordVersion: 7})
	assert.ErrorIs(t, err, ErrBadValue)
	assert.Empty(t, l.Items())
}

// --- select.go ------------------------------------------------------------------------------------------------------

func TestSameJSONNeedsTwoDocuments(t *testing.T) {
	assert.False(t, SameJSON(json.RawMessage(`null`), json.RawMessage(`x`)))
	assert.False(t, SameJSON(json.RawMessage(`x`), json.RawMessage(`null`)))
}

func TestSelectUniqueWithoutAPatternTakesAnyMember(t *testing.T) {
	var l []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(`[{"k":"x","p":7}]`), &l))
	v, ok := SelectUnique(l, map[string]json.RawMessage{"k": json.RawMessage(`"x"`)}, nil, "p", "")
	assert.True(t, ok)
	assert.Equal(t, "7", string(v))
}

func TestSelectUniqueGivesNoValueWithoutAProof(t *testing.T) {
	where := map[string]json.RawMessage{"k": json.RawMessage(`"x"`)}
	for name, c := range map[string]struct{ l, req, pat string }{
		"two matches":          {`[{"k":"x","p":"a"},{"k":"x","p":"b"}]`, ``, ""},
		"no match":             {`[{"k":"y","p":"a"}]`, ``, ""},
		"a failed requirement": {`[{"k":"x","p":"a","n":1}]`, `{"n":0}`, ""},
		"a missing member":     {`[{"k":"x"}]`, ``, ""},
		"the wrong form":       {`[{"k":"x","p":"a"}]`, ``, "^ocid1"},
	} {
		var l []map[string]json.RawMessage
		require.NoError(t, json.Unmarshal([]byte(c.l), &l))
		var req map[string]json.RawMessage
		if c.req != "" {
			require.NoError(t, json.Unmarshal([]byte(c.req), &req))
		}
		v, ok := SelectUnique(l, where, req, "p", c.pat)
		assert.False(t, ok, name)
		assert.True(t, v == nil, name+": the absence of a proof is no value, not even an empty one")
	}
}

func TestUniqueKeysRefusesATruncatedDocument(t *testing.T) {
	for _, doc := range []string{`{"a":1,"a"`, `{"a":`, `[{`, `[{"a":1,"a"`} {
		assert.False(t, UniqueKeys([]byte(doc)), doc)
	}
}

// --- headers.go ------------------------------------------------------------------------------------------------------

func TestAnUnobservedResponseHasNoBodyDigest(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(ResponseHeadersDocument([]string{"etag"}, nil, false, &d), &doc))
	assert.Nil(t, doc["response_body_sha256"])
}

// --- related.go -------------------------------------------------------------------------------------------------------

func eqFVolumeReq(op, path, inst string) map[string]any {
	req := baseReq()
	rq := sub(req, "request")
	rq["method"], rq["path"] = "GET", path
	req["intent"] = map[string]any{"operation": op, "resource_id": inst, "binding_digest": digD}
	return req
}

func TestTwoRelatedReadsOfOneListKeepTheirOwnIdentifiers(t *testing.T) {
	x := newRelatedRun(t)
	p := relatedPolicy()
	p.Operations["observe-detached-volume"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/volumes/{related_id}", ReadsFor: "observe",
		RelatedFrom: "observe-boot-attachments", RelatedPick: "bootVolumeId", RelatedWhere: map[string]string{"instanceId": "$resource_id", "lifecycleState": "DETACHED"},
		RelatedPattern: `^ocid1\.bootvolume\.[a-z0-9.-]+$`}
	x.r = newRig(t, func(c *Config) { c.Policy = p })
	require.Equal(t, "completed", x.list(instA, "["+attachment(instA, bvA, "ATTACHED")+","+attachment(instA, bvB, "DETACHED")+"]", 200, false).Outcome)
	assert.Equal(t, "completed", x.send(eqFVolumeReq("observe-boot-volume", "/20160918/bootVolumes/"+bvA, instA)).Outcome)
	assert.Equal(t, "completed", x.send(eqFVolumeReq("observe-detached-volume", "/20160918/volumes/"+bvB, instA)).Outcome)
}

func TestAnotherListDerivesNothing(t *testing.T) {
	x := newRelatedRun(t)
	req := baseReq()
	rq := sub(req, "request")
	rq["method"], rq["path"] = "GET", "/20160918/vnicAttachments"
	rq["query"] = map[string]any{"compartmentId": compA, "instanceId": instA}
	req["intent"] = map[string]any{"operation": "observe-attachments", "resource_id": instA, "binding_digest": digD}
	x.r.dc.body, x.r.dc.code, x.r.dc.hdr = "["+attachment(instA, bvA, "ATTACHED")+"]", 200, http.Header{}
	require.Equal(t, "completed", x.send(req).Outcome)
	assert.Equal(t, "denied", x.volume(instA, bvA, nil).Outcome)
}

func TestAListThatIsNotAllObjectsDerivesNothing(t *testing.T) {
	x := newRelatedRun(t)
	x.list(instA, "["+attachment(instA, bvA, "ATTACHED")+",5]", 200, false)
	assert.Equal(t, "denied", x.volume(instA, bvA, nil).Outcome)
}

func TestA299ListIsASuccess(t *testing.T) {
	x := newRelatedRun(t)
	x.list(instA, "["+attachment(instA, bvA, "ATTACHED")+"]", 299, false)
	assert.Equal(t, "completed", x.volume(instA, bvA, nil).Outcome)
}

func TestABlankIdentifierIsNoIdentifier(t *testing.T) {
	const nbsp = "\u00a0"
	x := newRelatedRun(t)
	p := relatedPolicy()
	op := p.Operations["observe-boot-volume"]
	op.RelatedPattern = `^.+$`
	p.Operations["observe-boot-volume"] = op
	x.r = newRig(t, func(c *Config) { c.Policy = p })
	x.list(instA, "["+attachment(instA, nbsp, "ATTACHED")+"]", 200, false)
	assert.Equal(t, "denied", x.volume(instA, nbsp, nil).Outcome)
	x.list(instA, "["+attachment(instA, "vol-x", "ATTACHED")+"]", 200, false)
	assert.Equal(t, "completed", x.volume(instA, "vol-x", nil).Outcome, "the pattern admits an identifier the path can carry")
}
