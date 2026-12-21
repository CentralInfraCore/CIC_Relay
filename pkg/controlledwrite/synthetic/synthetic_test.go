package synthetic

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"testing"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/releaseadmission"
)

var okPath = strings.Replace(PathTemplate, controlledwrite.ResourcePlaceholder, ResourceID, 1)

func put(p *Provider, body string, etag string) (controlledwrite.SendResult, error) {
	return p.Send(context.Background(), controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(body), Headers: map[string]string{"if-match": etag}})
}

// A write is applied only for the right method, the right path and the current etag, and each of the three body members has its own
// semantics; a refusal changes nothing.
func TestTheProviderAppliesAWriteOnlyUnderItsHTTPPreconditions(t *testing.T) {
	p := NewProvider()
	res, err := put(p, `{"labels":{"env":"prod"},"options":{"b":2},"size":20}`, p.ETag())
	if err != nil || res.Status != 200 || res.ETag != "etag-2" || res.OpcRequestID != "opc-ok" {
		t.Fatalf("a right write: %+v %v", res, err)
	}
	if p.Applied != 1 || p.ETag() != "etag-2" || p.Size != 20 || len(p.Labels) != 1 || p.Labels["env"] != "prod" {
		t.Fatalf("replace-whole-map and replace-scalar: %+v", p)
	}
	if len(p.Opts) != 4 || p.Opts["b"] != float64(2) || p.Opts["a"] != float64(1) || p.Opts["locked"] != "L" {
		t.Fatalf("merge-keys keeps the other keys: %+v", p.Opts)
	}
	for _, c := range []struct {
		name string
		req  controlledwrite.SendRequest
		want int
	}{
		{"another method", controlledwrite.SendRequest{Method: "POST", Path: okPath, Body: []byte(`{}`), Headers: map[string]string{"if-match": "etag-2"}}, 404},
		{"another path", controlledwrite.SendRequest{Method: "PUT", Path: "/synthetic/things/other", Body: []byte(`{}`), Headers: map[string]string{"if-match": "etag-2"}}, 404},
		{"a stale etag", controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(`{}`), Headers: map[string]string{"if-match": "etag-1"}}, 412},
		{"no etag", controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(`{}`)}, 412},
		{"a body that is not JSON", controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(`x`), Headers: map[string]string{"if-match": "etag-2"}}, 400},
		{"an unknown member", controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(`{"other":1}`), Headers: map[string]string{"if-match": "etag-2"}}, 400},
		{"labels that are not a map", controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(`{"labels":1}`), Headers: map[string]string{"if-match": "etag-2"}}, 400},
		{"options that are not a map", controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(`{"options":"x"}`), Headers: map[string]string{"if-match": "etag-2"}}, 400},
		{"a size that is not a number", controlledwrite.SendRequest{Method: "PUT", Path: okPath, Body: []byte(`{"size":"x"}`), Headers: map[string]string{"if-match": "etag-2"}}, 400},
	} {
		before := p.Applied
		r, err := p.Send(context.Background(), c.req)
		if err != nil || r.Status != c.want {
			t.Errorf("%s: %+v %v, want %d", c.name, r, err, c.want)
		}
		if p.Applied != before || p.ETag() != "etag-2" {
			t.Errorf("%s: a refused write changed the state", c.name)
		}
	}
	if len(p.Calls) != 10 {
		t.Fatalf("every request is logged as received: %d", len(p.Calls))
	}
}

// Every injected fault fires once and then resets; a fault after the apply has changed the state, one before it has not.
func TestTheProviderInjectsEachFaultOnceWithItsEffectOnTheState(t *testing.T) {
	body := `{"size":30}`
	for _, c := range []struct {
		name    string
		fault   Fault
		applied int
		status  int
		err     bool
	}{
		{"transport before the apply", FaultTransportBeforeApply, 0, 0, true},
		{"transport after the apply", FaultTransportAfterApply, 1, 0, true},
		{"a status without the apply", FaultStatus, 0, 503, false},
		{"a status after the apply", FaultStatusAfterApply, 1, 503, false},
	} {
		p := NewProvider()
		p.Fault, p.Status = c.fault, 503
		res, err := put(p, body, p.ETag())
		if (err != nil) != c.err || res.Status != c.status || p.Applied != c.applied {
			t.Errorf("%s: %+v %v applied=%d", c.name, res, err, p.Applied)
		}
		if p.Fault != FaultNone {
			t.Errorf("%s: the fault stays set", c.name)
		}
		if c.status == 503 && res.OpcRequestID != "opc-fault" {
			t.Errorf("%s: the injected answer carries its request id: %q", c.name, res.OpcRequestID)
		}
		again, err := put(p, body, p.ETag())
		if err != nil || again.Status != 200 {
			t.Errorf("%s: the next write is normal: %+v %v", c.name, again, err)
		}
	}
	p := NewProvider()
	p.Fault = FaultPanic
	func() {
		defer func() {
			if recover() == nil {
				t.Error("FaultPanic did not panic")
			}
		}()
		_, _ = put(p, body, p.ETag())
	}()
	if p.Fault != FaultNone || p.Applied != 0 {
		t.Errorf("a panic before the apply: %+v", p)
	}
}

// Touch moves the resource behind everyone's back, and Observe shows the projection in the contract's namespace.
func TestTouchStalesEveryEarlierEtagAndObserveProjectsTheState(t *testing.T) {
	p := NewProvider()
	old := p.ETag()
	p.Touch()
	if p.ETag() == old || p.Labels["stamp"] != "t2" {
		t.Fatalf("touch: %s %v", p.ETag(), p.Labels)
	}
	if r, _ := put(p, `{}`, old); r.Status != 412 {
		t.Fatalf("an etag taken before Touch is stale: %+v", r)
	}
	o := p.Observe()
	for k, want := range map[string]any{"capacity": 10, "other.unrelated": "u", "tags.env": "drift", "tags.stamp": "t2", "opts.locked": "L", "opts.a": float64(1)} {
		if o[k] != want {
			t.Errorf("observe %s = %v, want %v", k, o[k], want)
		}
	}
	if len(o) != 9 {
		t.Errorf("observe: %v", o)
	}
}

// The test key signs messages its own public key verifies and no other key does; its id is the key id of its public key.
func TestAKeySignsWhatItsPublicKeyVerifies(t *testing.T) {
	a, b := NewKey(t), NewKey(t)
	if a.ID == b.ID {
		t.Fatal("two keys share an id")
	}
	pub, err := x509.ParsePKIXPublicKey(a.SPKI)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID != releaseadmission.KeyID(a.SPKI) {
		t.Fatal("the id is not the key id of the public key")
	}
	d := sha256.Sum256([]byte("m"))
	sig := a.Sign(t, []byte("m"))
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], sig) {
		t.Fatal("the key's own signature does not verify")
	}
	other, _ := x509.ParsePKIXPublicKey(b.SPKI)
	if ecdsa.VerifyASN1(other.(*ecdsa.PublicKey), d[:], sig) {
		t.Fatal("another key verifies it")
	}
	d2 := sha256.Sum256([]byte("n"))
	if ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d2[:], sig) {
		t.Fatal("the signature verifies another message")
	}
}

// A bundle goes through the relay's data path; a lower version is refused after a higher one; the optional members are omitted when asked.
func TestAWorldAdmitsBundlesThroughTheDataPathAndRefusesARollback(t *testing.T) {
	w := NewWorld(t)
	raw := w.BundleJSON(5, nil, -1)
	if strings.Contains(raw, "revoked_approvals") || strings.Contains(raw, "min_approval_bundle_version") {
		t.Fatalf("optional members present: %s", raw)
	}
	if got := w.BundleJSON(5, []string{"sha256:x"}, 3); !strings.Contains(got, `"revoked_approvals":["sha256:x"]`) || !strings.Contains(got, `"min_approval_bundle_version":3`) {
		t.Fatalf("optional members missing: %s", got)
	}
	if got := w.BundleJSON(5, []string{}, 0); !strings.Contains(got, `"revoked_approvals":[]`) || !strings.Contains(got, `"min_approval_bundle_version":0`) {
		t.Fatalf("an empty list and a zero minimum are members: %s", got)
	}
	adm := w.MustAdmit(raw)
	if adm.Version != 5 || w.Current != adm || w.State.HighWatermark != 5 {
		t.Fatalf("admitted: %+v state %+v", adm, w.State)
	}
	if err := w.Admit(w.BundleJSON(4, nil, -1)); err == nil {
		t.Fatal("a lower bundle version was admitted")
	}
	if w.Current.Version != 5 {
		t.Fatal("a refused bundle replaced the current one")
	}
	if err := w.Admit(w.BundleJSON(6, nil, -1)); err != nil || w.Current.Version != 6 {
		t.Fatalf("a higher version: %v", err)
	}
	if v, err := w.View(); err != nil {
		t.Fatalf("view: %v %v", v, err)
	}
}

// The standard scenario is complete and valid: its approval names the decision, its request is the derived write, and a resign after a
// change of the etag follows the provider.
func TestTheStandardScenarioIsCompleteAndResignFollowsTheProvider(t *testing.T) {
	w := NewWorld(t)
	w.MustAdmit(w.BundleJSON(1, nil, -1))
	c, raw, pins := PinnedContract(t, ContractDoc())
	if len(raw) == 0 || len(pins) != 1 || c.Digest() == "" {
		t.Fatalf("pinned contract: %d %v", len(raw), pins)
	}
	p := NewProvider()
	s := NewScenario(w, p, c)
	if s.Target.Operation != "update-synthetic" || s.Input.Module.Method != "PUT" || s.Input.Module.Path != okPath {
		t.Fatalf("scenario: %+v %+v", s.Target, s.Input.Module)
	}
	if s.Input.Module.Headers["if-match"] != p.ETag() || len(s.Input.Module.Body) == 0 || len(s.Input.DecisionRaw) == 0 || len(s.Input.ApprovalRaw) == 0 {
		t.Fatalf("scenario input incomplete: %+v", s.Input)
	}
	if !strings.HasPrefix(s.ApprovalDigest(), "sha256:") {
		t.Fatalf("approval digest: %q", s.ApprovalDigest())
	}
	if s.Decision["etag"] != p.ETag() || s.Decision["bundle_version"] != w.Current.Version {
		t.Fatalf("decision: %v", s.Decision)
	}
	first := s.ApprovalDigest()
	p.Touch()
	s.Resign()
	if s.Decision["etag"] != p.ETag() || s.Input.Module.Headers["if-match"] != p.ETag() || s.ApprovalDigest() == first {
		t.Fatalf("resign did not follow the provider")
	}
	s.ApprovalNonce = "nonce-another-0001"
	s.SignDecision()
	if s.ApprovalDigest() == first {
		t.Fatal("another nonce gave the same approval")
	}
}
