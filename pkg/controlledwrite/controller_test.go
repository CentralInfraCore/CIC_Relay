package controlledwrite_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/realizationrel"
)

func sha(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

// TestHappyPathEndToEnd drives the whole chain Decision -> Approval -> Authorization -> derivation -> enforcement -> execute ->
// proof against the SYNTHETIC provider (positive control of every refusal below).
func TestHappyPathEndToEnd(t *testing.T) {
	e := newEnv(t)
	// the module proposes the right body but spells it its own way: the bytes sent are the host's serialization, not that spelling
	e.sc.Input.Module.Body = []byte(`{ "labels" : { "team":"net", "stamp":"t1", "extra":"x", "env":"prod" } }`)
	out := e.mustSucceed()

	require.Len(t, e.p.Calls, 1)
	sent := e.p.Calls[0]
	assert.Equal(t, "PUT", sent.Method)
	assert.Equal(t, controlledwrite.SendIntent{Operation: "update-synthetic", ResourceID: "thing-1", BindingDigest: e.sc.Target.BindingDigest,
		ApprovalDigest: out.Record.ApprovalDigest, DecisionDigest: out.Record.DecisionDigest}, sent.Intent, "the send names its Approval and Decision")
	assert.Equal(t, "/synthetic/things/thing-1", sent.Path)
	assert.Equal(t, map[string]string{"if-match": "etag-1", "content-type": "application/json"}, sent.Headers, "the host's headers, not the module's")
	want := `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"}}`
	assert.Equal(t, want, string(sent.Body), "the sent bytes are the host's cic-canonical-json-v1 serialization")
	assert.NotEqual(t, string(e.sc.Input.Module.Body), string(sent.Body))

	rec := out.Record
	assert.Equal(t, sha(sent.Body), rec.RequestBodySHA256, "request_body_sha256 is the digest of the raw bytes sent")
	assert.Equal(t, "cic-canonical-json-v1", rec.SerializerID)
	assert.Equal(t, rec.ExpectedPRRDigest, rec.ActualPRRDigest)
	assert.Equal(t, sha([]byte(realizationrel.PRRDomain+want)), rec.ExpectedPRRDigest, "canonical_prr_digest is the CICPRRv1 digest")
	assert.NotEqual(t, rec.RequestBodySHA256, rec.ExpectedPRRDigest, "two separate digest concepts")
	assert.Equal(t, "synthetic", rec.Measured)
	assert.Equal(t, 200, rec.Status)
	assert.Equal(t, "etag-2", rec.ETag)
	assert.Equal(t, uint64(5), rec.BundleVersion)

	// the provider state is the approved change and nothing else
	assert.Equal(t, "prod", e.p.Labels["env"])
	assert.Equal(t, "net", e.p.Labels["team"])
	assert.Equal(t, 1, e.p.Applied)
	st, ok := e.led.State(rec.ApprovalDigest)
	assert.True(t, ok)
	assert.Equal(t, approvalledger.StateCompleted, st)
	seq, head := e.led.Head()
	assert.Equal(t, seq, rec.LedgerSeq)
	assert.Equal(t, head, rec.LedgerHead)
}

// TestReservationPrecedesTheSender: when the Sender runs, the ledger already holds the Approval as RESERVED; and a refused
// reservation means the Sender never runs.
func TestReservationPrecedesTheSender(t *testing.T) {
	e := newEnv(t)
	var seen string
	e.sender = senderFunc(func(req controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
		seen, _ = e.led.State(e.approvalDigest())
		return e.p.Send(context.Background(), req)
	})
	e.rebuild()
	e.mustSucceed()
	assert.Equal(t, approvalledger.StateReserved, seen, "Reserve precedes signing and sending")

	// target busy: another Approval holds the target, so this one is refused at the reservation and nothing is sent
	e2 := newEnv(t)
	other := approvalidRef(t, e2, "other")
	require.NoError(t, e2.led.Reserve(context.Background(), other))
	calls := len(e2.p.Calls)
	_, err := e2.exec()
	require.Error(t, err)
	assert.Equal(t, approvalid.CodeTargetBusy, controlledwrite.CodeOf(err))
	assert.Equal(t, calls, len(e2.p.Calls))
}

// senderFunc adapts a function to controlledwrite.Sender.
type senderFunc func(controlledwrite.SendRequest) (controlledwrite.SendResult, error)

// Send calls the function.
func (f senderFunc) Send(_ context.Context, r controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	return f(r)
}

// approvalidRef builds a ledger Ref for the scenario's target held by another approval.
func approvalidRef(t *testing.T, e *env, tag string) approvalid.Ref {
	t.Helper()
	dec, err := approval.ParseDecision(e.sc.Input.DecisionRaw)
	require.NoError(t, err)
	return approvalid.Ref{ApprovalDigest: sha([]byte("approval-" + tag)), DecisionDigest: sha([]byte("decision-" + tag)), Target: dec.TargetString()}
}

// mutateApproval re-signs the scenario's Approval with a changed payload.
func mutateApproval(t *testing.T, e *env, signer synthetic.Key, f func(*approval.Payload)) {
	t.Helper()
	ap, err := approval.ParseApproval(e.sc.Input.ApprovalRaw)
	require.NoError(t, err)
	p := ap.Payload
	f(&p)
	msg, err := p.SignedMessage()
	require.NoError(t, err)
	raw, err := approval.Marshal(p, signer.Sign(t, msg))
	require.NoError(t, err)
	e.sc.Input.ApprovalRaw = raw
}

// TestAuthorizationOnTheRealPath: every refusal of the eight-step order, reached through Execute with the View built by
// ViewFrom from the admitted bundle, the retained bytes and the persisted history. Each case is the standard scenario with one
// change; the control (no change) succeeds first in a fresh env.
func TestAuthorizationOnTheRealPath(t *testing.T) {
	type tc struct {
		name string // includes the M-row
		code string
		do   func(e *env)
	}
	cases := []tc{
		{"M01 no approval at all", approvalid.CodeApprovalMalformed, func(e *env) { e.sc.Input.ApprovalRaw = nil }},
		{"M07 a verdict object where the approval belongs", approvalid.CodeApprovalMalformed, func(e *env) {
			e.sc.Input.ApprovalRaw = []byte(`{"kind":"CICVerdictV1","verdict":"DRIFT"}`)
		}},
		{"M02 the approval names another decision", approvalid.CodeDecisionMismatch, func(e *env) {
			e.sc.Decision["etag"] = "etag-other"
			e.sc.Input.DecisionRaw = synthetic.Bytes(t, e.sc.Decision) // not re-signed
		}},
		{"M03 expired", approvalid.CodeExpired, func(e *env) { e.now = synthetic.T0.Add(90 * time.Minute) }},
		{"M52 not yet valid", approvalid.CodeNotYetValid, func(e *env) { e.now = synthetic.T0.Add(1 * time.Minute) }},
		{"M05 signer holds no change:approve", approvalid.CodeApproverRole, func(e *env) {
			dd := mustDecisionDigest(t, e)
			e.sc.Input.ApprovalRaw = e.sc.ApprovalFor(dd, e.w.Other, e.w.Other.ID)
		}},
		{"M06 the approver is the writer principal", approvalid.CodeApproverIsWriter, func(e *env) {
			e.view = func() (approval.View, error) {
				v, _ := e.w.View()
				v.WriterKeyID = e.w.Approver.ID
				return v, nil
			}
		}},
		{"M08 forged signature", approvalid.CodeApprovalSignature, func(e *env) {
			ap, err := approval.ParseApproval(e.sc.Input.ApprovalRaw)
			require.NoError(t, err)
			ap.Signature[len(ap.Signature)-1] ^= 0xff
			raw, err := approval.Marshal(ap.Payload, ap.Signature)
			require.NoError(t, err)
			e.sc.Input.ApprovalRaw = raw
		}},
		{"M60 the approval names another bundle digest", approvalid.CodeBundleMismatch, func(e *env) {
			mutateApproval(t, e, e.w.Approver, func(p *approval.Payload) { p.BundleDigest = "sha256:" + strings.Repeat("9", 64) })
		}},
		{"approval issued under a version the relay never admitted", approvalid.CodeBundleMismatch, func(e *env) {
			mutateApproval(t, e, e.w.Approver, func(p *approval.Payload) { p.BundleVersion = 9 })
		}},
		{"approval window starts before the decision window", approvalid.CodeApprovalWindowOutsideDecision, func(e *env) {
			mutateApproval(t, e, e.w.Approver, func(p *approval.Payload) { p.NotBefore = synthetic.T0.Add(-time.Minute) })
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctl := newEnv(t)
			ctl.mustSucceed() // positive control: the same scenario without the change is accepted
			e := newEnv(t)
			c.do(e)
			e.rebuild()
			e.requireRefused(c.code)
		})
	}
}

// mustDecisionDigest is the digest of the scenario's Decision.
func mustDecisionDigest(t *testing.T, e *env) string {
	t.Helper()
	d, err := approval.ParseDecision(e.sc.Input.DecisionRaw)
	require.NoError(t, err)
	dd, err := d.Digest()
	require.NoError(t, err)
	return dd
}

// TestRevocationAndHistoryOnTheRealPath: the B(b) behaviour through Admit -> RetainedStore -> Commit -> ViewFrom -> Verify: an
// approval issued under version 5 still works under version 6 (positive control), is refused when version 6 lists its digest
// (M53), when the generation floor rises, or when the retained bytes of version 5 are gone or altered.
func TestRevocationAndHistoryOnTheRealPath(t *testing.T) {
	later := func(e *env, raw string) { e.w.MustAdmit(raw); e.rebuild() }
	t.Run("positive control: a newer bundle does not by itself invalidate an approval", func(t *testing.T) {
		e := newEnv(t)
		later(e, e.w.BundleJSON(6, nil, -1))
		out := e.mustSucceed()
		assert.Equal(t, uint64(6), out.Record.BundleVersion, "the record carries the current bundle")
	})
	t.Run("M53 the approval is revoked by the newer bundle", func(t *testing.T) {
		e := newEnv(t)
		later(e, e.w.BundleJSON(6, []string{e.approvalDigest()}, -1))
		e.requireRefused(approvalid.CodeApprovalRevoked)
	})
	t.Run("M62 revoked and not yet valid: the first failing step names the code", func(t *testing.T) {
		e := newEnv(t)
		later(e, e.w.BundleJSON(6, []string{e.approvalDigest()}, -1))
		e.now = synthetic.T0.Add(time.Minute)
		e.rebuild()
		e.requireRefused(approvalid.CodeApprovalRevoked)
	})
	t.Run("the generation floor rises above the issuance version", func(t *testing.T) {
		e := newEnv(t)
		later(e, e.w.BundleJSON(6, nil, 6))
		e.requireRefused(approvalid.CodeApprovalGenerationRevoked)
	})
	t.Run("the retained bytes of the issuance bundle are missing", func(t *testing.T) {
		e := newEnv(t)
		later(e, e.w.BundleJSON(6, nil, -1))
		names, _ := filepath.Glob(filepath.Join(filepath.Dir(e.w.StatePath), "retained", "v5-*.json"))
		require.Len(t, names, 1)
		require.NoError(t, os.Remove(names[0]))
		e.requireRefused(approvalid.CodeHistoricalBundleUnavailable)
	})
	t.Run("the retained bytes of the issuance bundle were altered", func(t *testing.T) {
		e := newEnv(t)
		later(e, e.w.BundleJSON(6, nil, -1))
		names, _ := filepath.Glob(filepath.Join(filepath.Dir(e.w.StatePath), "retained", "v5-*.json"))
		require.Len(t, names, 1)
		require.NoError(t, os.WriteFile(names[0], []byte(e.w.BundleJSON(5, nil, 3)), 0o600))
		e.requireRefused(approvalid.CodeHistoricalBundleUnavailable)
	})
	t.Run("a view that cannot be built refuses before anything else", func(t *testing.T) {
		e := newEnv(t)
		e.view = func() (approval.View, error) { return approval.View{}, assert.AnError }
		e.rebuild()
		e.requireRefused(approvalid.CodeHistoricalBundleUnavailable)
	})
}

// TestBindingOfTheDecisionDigests: observe_digest, scs_digest, derivation_id, the contract digest and the target are bound to
// what the host recomputes (12 section 5). Each refusal has the unchanged scenario as its control.
func TestBindingOfTheDecisionDigests(t *testing.T) {
	type tc struct {
		name string
		code string
		real realizationrel.Code
		do   func(e *env)
	}
	cases := []tc{
		{name: "observe#1 projection is another observation", code: approvalid.CodeObserveDigestUnbound, do: func(e *env) {
			o := e.p.Observe()
			o["tags.team"] = "other"
			e.sc.Input.ObservedRaw = synthetic.Bytes(t, o)
		}},
		{name: "observe#1 projection has an extra path", code: approvalid.CodeObserveDigestUnbound, do: func(e *env) {
			o := e.p.Observe()
			o["tags.sneaky"] = "x"
			e.sc.Input.ObservedRaw = synthetic.Bytes(t, o)
		}},
		{name: "scs differs from the digest the decision names", code: approvalid.CodeSCSDigestMismatch, do: func(e *env) {
			s := e.sc.SCS["changes"].(map[string]any)
			s["tags.env"] = map[string]any{"from": "drift", "to": "staging"}
			e.sc.Input.SCSRaw = synthetic.Bytes(t, e.sc.SCS)
		}},
		{name: "derivation_id is not the reproducible derivation", code: approvalid.CodeDerivationUnsupported, do: func(e *env) {
			e.sc.Decision["derivation_id"] = "cic-derive-v1"
			e.sc.SignDecision()
		}},
		{name: "M55 member_contract_digest is not the pinned contract", real: realizationrel.CodeContractDigestMismatch, do: func(e *env) {
			e.sc.Decision["member_contract_digest"] = "sha256:" + strings.Repeat("5", 64)
			e.sc.SignDecision()
		}},
		{name: "decision targets another operation", code: controlledwrite.CodeTargetMismatch, do: func(e *env) {
			e.sc.Decision["target"].(map[string]any)["operation"] = "delete-synthetic"
			e.sc.SignDecision()
		}},
		{name: "decision names another binding digest", code: controlledwrite.CodeTargetMismatch, do: func(e *env) {
			e.sc.Decision["target"].(map[string]any)["binding_digest"] = "sha256:" + strings.Repeat("6", 64)
			e.sc.SignDecision()
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			newEnv(t).mustSucceed() // control
			e := newEnv(t)
			c.do(e)
			want := c.code
			if want == "" {
				want = string(c.real)
			}
			d := e.requireRefused(want)
			if c.real != "" {
				assert.Equal(t, c.real, d.Realization)
			}
		})
	}
	t.Run("observe#1 is spelled in another key order: the same projection, accepted", func(t *testing.T) {
		e := newEnv(t)
		o := e.p.Observe()
		keys := make([]string, 0, len(o))
		for k := range o {
			keys = append(keys, k)
		}
		var sb strings.Builder
		sb.WriteString("{")
		for i := len(keys) - 1; i >= 0; i-- { // reverse of the sorted order Go's encoder uses is not guaranteed; any order is the point
			b, _ := json.Marshal(o[keys[i]])
			kb, _ := json.Marshal(keys[i])
			sb.WriteString(string(kb) + ":" + string(b))
			if i > 0 {
				sb.WriteString(",")
			}
		}
		sb.WriteString("}")
		e.sc.Input.ObservedRaw = []byte(sb.String())
		e.mustSucceed()
	})
}

// TestDerivationRefusalsSurfaceThroughTheFullPath: the numeric profile, the carried subset and unrepresentable changes keep
// the relation's own code and gain the closed approvalid code of the same requirement.
func TestDerivationRefusalsSurfaceThroughTheFullPath(t *testing.T) {
	t.Run("a carried value the SCS does not preserve (decision signed over that SCS)", func(t *testing.T) {
		e := newEnv(t)
		delete(e.sc.SCS["preserve"].(map[string]any), "tags.team")
		e.sc.Resign()
		d := e.requireRefused(approvalid.CodeCarriedNotPreserved)
		assert.Equal(t, realizationrel.CodeDeriveCarriedNotPres, d.Realization, "the relation's code is kept beside the closed one")
	})
	t.Run("a change the member cannot express (removing a merge key)", func(t *testing.T) {
		e := newEnv(t)
		e.sc.SCS["changes"] = map[string]any{"opts.a": map[string]any{"from": 1}}
		e.sc.Resign()
		d := e.requireRefused(approvalid.CodeDerivationUnsupported)
		assert.Equal(t, realizationrel.CodeDeriveUnrepresentable, d.Realization)
	})
	t.Run("numeric profile: a float in the SCS", func(t *testing.T) {
		e := newEnv(t)
		e.sc.Input.SCSRaw = []byte(`{"kind":"CICSCSV1","changes":{"capacity":{"from":10,"to":12.5}},"preserve":{}}`)
		d := e.requireRefused(string(realizationrel.CodeNumberProfile))
		assert.Equal(t, realizationrel.CodeNumberProfile, d.Realization)
		assert.Equal(t, "", d.Code, "approvalid has no code for the numeric profile: the relation's code is the primary one")
	})
	t.Run("numeric profile: 1.0, 1e3 and -0 in the observation", func(t *testing.T) {
		for _, tok := range []string{"1.0", "1e3", "-0"} {
			e := newEnv(t)
			e.sc.Input.ObservedRaw = []byte(strings.Replace(string(e.sc.Input.ObservedRaw), `"capacity":10`, `"capacity":`+tok, 1))
			e.requireRefused(string(realizationrel.CodeNumberProfile))
		}
	})
	t.Run("M20 a change that changes nothing", func(t *testing.T) {
		e := newEnv(t)
		e.sc.SCS["changes"] = map[string]any{"tags.env": map[string]any{"from": "drift", "to": "drift"}}
		e.sc.Resign()
		e.requireRefused(string(realizationrel.CodeDeriveNoop))
	})
	t.Run("a change on a stale observation: from is not what was observed", func(t *testing.T) {
		e := newEnv(t)
		e.sc.SCS["changes"] = map[string]any{"tags.env": map[string]any{"from": "other", "to": "prod"}}
		e.sc.Resign()
		e.requireRefused(string(realizationrel.CodeDeriveStale))
	})
}

// TestModuleRequestIsOnlyCompared: M09-M15, M16-M17, M21-M25 and M57. The module's request differs from the host's derivation in
// one way each; the control is the module that proposes exactly the derived request.
func TestModuleRequestIsOnlyCompared(t *testing.T) {
	good := `{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"}}`
	body := func(s string) func(e *env) { return func(e *env) { e.sc.Input.Module.Body = []byte(s) } }
	type tc struct {
		name string
		want string
		do   func(e *env)
	}
	cases := []tc{
		{"M09 env is not the approved value", string(realizationrel.CodeCompareValueDiffers), body(`{"labels":{"env":"dev","extra":"x","stamp":"t1","team":"net"}}`)},
		{"M10 the carried team value differs", string(realizationrel.CodeCompareValueDiffers), body(`{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"evil"}}`)},
		{"M11 team is missing from the whole-map body", string(realizationrel.CodeCompareMissingKey), body(`{"labels":{"env":"prod","extra":"x","stamp":"t1"}}`)},
		{"M12 an extra key in the whole-map body", string(realizationrel.CodeCompareExtraKey), body(`{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net","zzz":"1"}}`)},
		{"M13 a member the contract does not name", string(realizationrel.CodeCompareUnknownMember), body(`{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"},"displayName":"x"}`)},
		{"M14 definedTags is not a member", string(realizationrel.CodeCompareUnknownMember), body(`{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"},"definedTags":{}}`)},
		{"M57 a reserved path in the body", string(realizationrel.CodeCompareReservedPath), body(`{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"},"options":{"locked":"X"}}`)},
		{"M15 a duplicate key", string(realizationrel.CodeCompareMalformed), body(`{"labels":{"env":"prod","env":"dev","extra":"x","stamp":"t1","team":"net"}}`)},
		{"M15 not a JSON object", string(realizationrel.CodeCompareMalformed), body(`["labels"]`)},
		{"a float in the body", string(realizationrel.CodeNumberProfile), body(`{"labels":{"env":"prod","extra":"x","stamp":"t1","team":"net"},"size":1.5}`)},
		{"M16 If-Match is missing", controlledwrite.CodeIfMatchMissing, func(e *env) { e.sc.Input.Module.Headers = map[string]string{} }},
		{"M17 If-Match is not the observed etag", controlledwrite.CodeIfMatchMismatch, func(e *env) { e.sc.Input.Module.Headers = map[string]string{"if-match": "etag-9"} }},
		{"M21 another resource in the path", controlledwrite.CodePathMismatch, func(e *env) { e.sc.Input.Module.Path = "/synthetic/things/thing-2" }},
		{"M22 another path", controlledwrite.CodePathMismatch, func(e *env) { e.sc.Input.Module.Path = "/synthetic/things/thing-1/actions/add" }},
		{"M23 POST instead of PUT", controlledwrite.CodeMethodMismatch, func(e *env) { e.sc.Input.Module.Method = "POST" }},
		{"M23 DELETE instead of PUT", controlledwrite.CodeMethodMismatch, func(e *env) { e.sc.Input.Module.Method = "DELETE" }},
		{"M24 method override header", controlledwrite.CodeHeaderForbidden, func(e *env) {
			e.sc.Input.Module.Headers = map[string]string{"if-match": "etag-1", "X-HTTP-Method-Override": "DELETE"}
		}},
		{"M25 a date header", controlledwrite.CodeHeaderForbidden, func(e *env) {
			e.sc.Input.Module.Headers = map[string]string{"if-match": "etag-1", "date": "Mon, 01 Jan 2024 00:00:00 GMT"}
		}},
		{"M25 an authorization header", controlledwrite.CodeHeaderForbidden, func(e *env) {
			e.sc.Input.Module.Headers = map[string]string{"if-match": "etag-1", "Authorization": "Bearer x"}
		}},
		{"a content-type the host does not send", controlledwrite.CodeHeaderForbidden, func(e *env) {
			e.sc.Input.Module.Headers = map[string]string{"if-match": "etag-1", "content-type": "text/plain"}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctl := newEnv(t)
			ctl.sc.Input.Module.Body = []byte(good)
			ctl.mustSucceed() // control
			e := newEnv(t)
			c.do(e)
			e.requireRefused(c.want)
		})
	}
}

// TestOutcomeClassification: M18, M38/M39-style unknown outcomes and M40 and M46 statuses end UNCERTAIN, never as unused, and
// never retried; a provider conflict is a completed outcome with Conflict set.
func TestOutcomeClassification(t *testing.T) {
	statuses := map[string]struct {
		status    int
		uncertain bool
	}{
		"200": {200, false}, "204": {204, false}, "400": {400, false}, "403": {403, false}, "404": {404, false}, "409": {409, false},
		"412": {412, false}, "408": {408, true}, "429": {429, true}, "500": {500, true}, "502": {502, true}, "503": {503, true},
		"M46 301": {301, true}, "M46 302": {302, true}, "M46 307": {307, true}, "M46 308": {308, true}, "100": {100, true}, "0": {0, true},
	}
	for name, c := range statuses {
		t.Run("M40 status "+name, func(t *testing.T) {
			e := newEnv(t)
			e.p.Fault, e.p.Status = synthetic.FaultStatus, c.status
			out, err := e.exec()
			require.NoError(t, err)
			st, ok := e.led.State(out.Record.ApprovalDigest)
			require.True(t, ok)
			if c.uncertain {
				assert.Equal(t, controlledwrite.StateUncertain, out.State)
				assert.Equal(t, approvalledger.StateUncertain, st)
				assert.False(t, out.Succeeded())
			} else {
				assert.Equal(t, controlledwrite.StateCompleted, out.State)
				assert.Equal(t, approvalledger.StateCompleted, st)
				assert.Equal(t, c.status == 200 || c.status == 204, out.Succeeded())
			}
			// never retried, never usable again
			calls := len(e.p.Calls)
			_, err = e.exec()
			require.Error(t, err)
			assert.Equal(t, approvalid.CodeAlreadyConsumed, controlledwrite.CodeOf(err))
			assert.Equal(t, calls, len(e.p.Calls), "no automatic retry")
		})
	}
	t.Run("M39 transport error after the write was applied: uncertain, though it took effect", func(t *testing.T) {
		e := newEnv(t)
		e.p.Fault = synthetic.FaultTransportAfterApply
		out, err := e.exec()
		require.NoError(t, err)
		assert.Equal(t, controlledwrite.StateUncertain, out.State)
		assert.Equal(t, 1, e.p.Applied, "the write did take effect; the outcome is still not known to the relay")
	})
	t.Run("M38 transport error before anything was applied: still uncertain, not unused", func(t *testing.T) {
		e := newEnv(t)
		e.p.Fault = synthetic.FaultTransportBeforeApply
		out, err := e.exec()
		require.NoError(t, err)
		assert.Equal(t, controlledwrite.StateUncertain, out.State)
		assert.Equal(t, 0, e.p.Applied)
		_, err = e.exec()
		assert.Equal(t, approvalid.CodeAlreadyConsumed, controlledwrite.CodeOf(err))
	})
	t.Run("a panicking sender leaves an uncertain outcome", func(t *testing.T) {
		e := newEnv(t)
		e.p.Fault = synthetic.FaultPanic
		out, err := e.exec()
		require.NoError(t, err)
		assert.Equal(t, controlledwrite.StateUncertain, out.State)
		assert.Contains(t, out.Reason, "panicked")
	})
	t.Run("M18 the resource changed after the observation: 412, a conflict, no retry", func(t *testing.T) {
		e := newEnv(t)
		e.p.Touch() // another writer moved the resource; the Decision's etag is stale
		out, err := e.exec()
		require.NoError(t, err)
		assert.True(t, out.Conflict)
		assert.Equal(t, controlledwrite.StateCompleted, out.State)
		assert.Equal(t, 412, out.Record.Status)
		assert.False(t, out.Succeeded())
		assert.Equal(t, 0, e.p.Applied)
		assert.Len(t, e.p.Calls, 1)
	})
}

// TestReplayAndConcurrency: M04 and M36/M37 on the runtime path.
func TestReplayAndConcurrency(t *testing.T) {
	t.Run("M04 the second execution with the same approval is refused", func(t *testing.T) {
		e := newEnv(t)
		e.mustSucceed()
		_, err := e.exec()
		require.Error(t, err)
		assert.Equal(t, approvalid.CodeAlreadyConsumed, controlledwrite.CodeOf(err))
		assert.Len(t, e.p.Calls, 1)
		assert.Equal(t, 1, e.p.Applied)
	})
	t.Run("M36 two parallel executions of one approval: exactly one write", func(t *testing.T) {
		e := newEnv(t)
		var wg sync.WaitGroup
		results := make([]error, 8)
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, results[i] = e.exec()
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range results {
			if err == nil {
				ok++
			} else {
				assert.Contains(t, []string{approvalid.CodeAlreadyConsumed, approvalid.CodeTargetBusy}, controlledwrite.CodeOf(err))
			}
		}
		assert.Equal(t, 1, ok)
		assert.Equal(t, 1, e.p.Applied)
	})
	t.Run("M37 a second approval for the same target while the first is in flight is refused", func(t *testing.T) {
		e := newEnv(t)
		entered, release := make(chan struct{}), make(chan struct{})
		e.sender = senderFunc(func(req controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
			close(entered)
			<-release
			return e.p.Send(context.Background(), req)
		})
		e.rebuild()
		done := make(chan error, 1)
		go func() { _, err := e.exec(); done <- err }()
		<-entered
		// a second, different approval of a different nonce for the same target
		e.sc.ApprovalNonce = "nonce-second-000000"
		e.sc.SignDecision()
		_, err := e.c.Execute(context.Background(), e.sc.Input)
		require.Error(t, err)
		assert.Equal(t, approvalid.CodeTargetBusy, controlledwrite.CodeOf(err))
		close(release)
		require.NoError(t, <-done)
	})
}

// TestNoSenderIsRefusedBeforeReserving: a controller without a provider sender refuses everything and reserves nothing.
func TestNoSenderIsRefusedBeforeReserving(t *testing.T) {
	e := newEnv(t)
	e.sender = nil
	e.rebuild()
	e.requireRefused(controlledwrite.CodeSenderUnavailable)
}

// TestNewRefusesAHalfConfiguredController: construction is fail-closed.
func TestNewRefusesAHalfConfiguredController(t *testing.T) {
	e := newEnv(t)
	base := controlledwrite.Config{Contract: e.a, Ledger: e.led, Target: e.sc.Target, View: e.w.View}
	_, err := controlledwrite.New(base)
	require.NoError(t, err, "control")
	for name, mut := range map[string]func(c *controlledwrite.Config){
		"no contract":          func(c *controlledwrite.Config) { c.Contract = nil },
		"no ledger":            func(c *controlledwrite.Config) { c.Ledger = nil },
		"no view":              func(c *controlledwrite.Config) { c.View = nil },
		"no operation":         func(c *controlledwrite.Config) { c.Target.Operation = "" },
		"no method":            func(c *controlledwrite.Config) { c.Target.Method = "" },
		"bad binding digest":   func(c *controlledwrite.Config) { c.Target.BindingDigest = "sha256:x" },
		"no placeholder":       func(c *controlledwrite.Config) { c.Target.PathTemplate = "/things" },
		"two placeholders":     func(c *controlledwrite.Config) { c.Target.PathTemplate = "/{resource_id}/{resource_id}" },
		"path is not absolute": func(c *controlledwrite.Config) { c.Target.PathTemplate = "things/{resource_id}" },
	} {
		c := base
		mut(&c)
		_, err := controlledwrite.New(c)
		assert.Error(t, err, name)
	}
}
