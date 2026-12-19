package main

import (
	"bytes"
	"centralrelay/core/cabinet"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/trustbundle"
)

// cwRelay is a relay configured the way an operator configures it: files and environment variables, then the real start-up
// functions loadTrustBundle and loadControlledWrite, then the real route through newMux. The only synthetic parts are the
// provider (installed at the sender seam) and the signing world (throw-away keys).
type cwRelay struct {
	t        *testing.T
	dir      string
	w        *synthetic.World
	p        *synthetic.Provider
	sc       *synthetic.Scenario
	contract *realizationrel.Admitted
	srv      *relayServer
	mux      http.Handler
}

const cwToken = "cw-test-token"

// resetControlledWriteGlobals puts every start-up global of the feature back as it was, so tests do not leak into each other.
func resetControlledWriteGlobals(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		closeControlledWrite()
		admittedApprovalTrust, admittedTrustBundle, controlledWriteSender = nil, nil, nil
		controlledWriteAuthorizer, controlledWriteProposer = nil, nil
	})
	controlledWriteAuthorizer, controlledWriteProposer = cwAuthorizer, cwProposer
}

// cwModule is the one module the test authorizer admits.
const cwModule = "mod-1"

// cwAuthorizer is the cabinet's answer in the route tests: it admits cwModule for any operation and effect and nothing else. The
// rules themselves are the cabinet's, tested there (core/cabinet/operation_authority_test.go).
func cwAuthorizer(moduleID, operation, effect string) (*cabinet.OperationGrant, error) {
	if moduleID != cwModule {
		return nil, errors.New("the module is not admitted")
	}
	return &cabinet.OperationGrant{ModuleID: moduleID, EnvelopeDigest: cwHex([]byte("env")), ProfileID: "cic:test@1", ProfileDigest: cwHex([]byte("profile")),
		Operation: operation, HostBoundary: "sign+send", Effect: effect}, nil
}

// newCWRelay writes the operator's files for a world whose first bundle is version 5 and starts nothing yet.
func newCWRelay(t *testing.T) *cwRelay { return newCWRelayWith(t, synthetic.ContractDoc()) }

// newCWRelayWith is newCWRelay for another member contract. The scenario (the update's Decision and Approval, which the create tests
// use only to sign) stays on the synthetic contract it is built for.
func newCWRelayWith(t *testing.T, contractDoc map[string]any) *cwRelay {
	t.Helper()
	resetControlledWriteGlobals(t)
	r := &cwRelay{t: t, dir: t.TempDir(), w: synthetic.NewWorld(t), p: synthetic.NewProvider()}
	r.w.MustAdmit(r.w.BundleJSON(5, nil, -1))
	var raw []byte
	r.contract, raw, _ = synthetic.PinnedContract(t, contractDoc)
	admitRealization(t, cwHost, "/20160918")
	scContract := r.contract
	if contractDoc["contract_id"] != "synthetic-rr" {
		scContract, _, _ = synthetic.PinnedContract(t, synthetic.ContractDoc())
	}
	r.write("contract.json", raw)
	keys := map[string]string{}
	for _, k := range []synthetic.Key{r.w.Approver, r.w.Writer, r.w.Other} {
		keys[k.ID] = base64.StdEncoding.EncodeToString(k.SPKI)
	}
	r.write("approver-keys.json", synthetic.Bytes(t, keys))
	r.sc = synthetic.NewScenario(r.w, r.p, scContract)
	r.write("target.json", synthetic.Bytes(t, map[string]string{"operation": r.sc.Target.Operation, "method": r.sc.Target.Method,
		"path_template": r.sc.Target.PathTemplate, "binding_digest": r.sc.Target.BindingDigest}))
	t.Setenv(trustBundleEnv, filepath.Join(r.dir, "bundle.json"))
	t.Setenv(trustBundleStateEnv, filepath.Join(r.dir, "tb-state.json"))
	t.Setenv(trustBundleMinVerEnv, "")
	t.Setenv(trustBundleMaxAgeEnv, "")
	t.Setenv(moduleSignAuthoritiesEnv, "")
	t.Setenv(controlledWriteDirEnv, filepath.Join(r.dir, "ledger"))
	t.Setenv(controlledWriteContractEnv, filepath.Join(r.dir, "contract.json"))
	t.Setenv(controlledWritePinsEnv, r.contract.Digest())
	t.Setenv(controlledWriteTargetEnv, filepath.Join(r.dir, "target.json"))
	t.Setenv(controlledWriteEvidenceDirEnv, "")
	t.Setenv(approverKeysEnv, filepath.Join(r.dir, "approver-keys.json"))
	t.Setenv(changeWriterKeyEnv, r.w.Writer.ID)
	return r
}

// write puts a file into the relay's directory.
func (r *cwRelay) write(name string, b []byte) {
	r.t.Helper()
	require.NoError(r.t, os.WriteFile(filepath.Join(r.dir, name), b, 0o600))
}

// start runs the start-up path for a bundle: pin and write it, loadTrustBundle, then (when enabled) loadControlledWrite.
func (r *cwRelay) startTrust(bundle string) error {
	r.t.Helper()
	r.write("bundle.json", []byte(bundle))
	r.t.Setenv(trustBundlePinEnv, trustbundle.Digest([]byte(bundle)))
	return loadTrustBundle(&PKIAssets{}, logrus.New(), r.w.Now)
}

// startAll starts the trust bundle and the controlled write, with the synthetic provider at the sender seam, and builds the mux.
func (r *cwRelay) startAll(bundle string) {
	r.t.Helper()
	require.NoError(r.t, r.startTrust(bundle))
	closeControlledWrite() // a restart releases the ledger lock
	controlledWriteSender = r.p
	require.NoError(r.t, loadControlledWrite(logrus.New(), func() time.Time { return r.w.Now }))
	r.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
	r.mux = newMux(r.srv)
}

// execute posts the scenario's current input to the route and returns the status and the decoded body.
func (r *cwRelay) execute() (int, map[string]any) {
	r.t.Helper()
	in := r.sc.Input
	body := synthetic.Bytes(r.t, map[string]any{
		"module_id": cwModule, "decision": json.RawMessage(in.DecisionRaw), "approval": json.RawMessage(nilToNull(in.ApprovalRaw)), "scs": json.RawMessage(in.SCSRaw), "observed": json.RawMessage(in.ObservedRaw),
		"module_input": map[string]any{"test_request": map[string]any{"method": in.Module.Method, "path": in.Module.Path, "headers": in.Module.Headers, "body_base64": base64.StdEncoding.EncodeToString(in.Module.Body)}},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/controlled-write/execute", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+cwToken)
	rec := httptest.NewRecorder()
	r.mux.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// nilToNull makes an absent document the JSON null, which the route must refuse.
func nilToNull(b []byte) []byte {
	if len(b) == 0 {
		return []byte("null")
	}
	return b
}

// errCode reads the closed code of an error body.
func errCode(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// TestControlledWriteRouteEndToEnd: the chain Decision -> Approval -> Authorization -> derivation -> enforcement -> execute ->
// proof through the real route, the real start-up functions and the SYNTHETIC provider; with the route's own refusals.
func TestControlledWriteRouteEndToEnd(t *testing.T) {
	t.Run("happy path", func(t *testing.T) {
		r := newCWRelay(t)
		r.startAll(r.w.BundleJSON(5, nil, -1))
		code, body := r.execute()
		require.Equal(t, http.StatusOK, code, "%v", body)
		assert.Equal(t, true, body["succeeded"])
		assert.Equal(t, "COMPLETED", body["state"])
		rec := body["record"].(map[string]any)
		assert.Equal(t, "synthetic", rec["measured"])
		assert.Equal(t, 1, r.p.Applied)
		assert.Equal(t, "prod", r.p.Labels["env"])
	})
	t.Run("the route is authenticated", func(t *testing.T) {
		r := newCWRelay(t)
		r.startAll(r.w.BundleJSON(5, nil, -1))
		req := httptest.NewRequest(http.MethodPost, "/v1/controlled-write/execute", strings.NewReader("{}"))
		rec := httptest.NewRecorder()
		r.mux.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
		assert.Empty(t, r.p.Calls)
	})
	t.Run("not configured: nothing runs", func(t *testing.T) {
		r := newCWRelay(t)
		t.Setenv(controlledWriteDirEnv, "")
		require.NoError(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
		require.NoError(t, loadControlledWrite(logrus.New(), time.Now))
		r.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
		r.mux = newMux(r.srv)
		code, _ := r.execute()
		assert.Equal(t, http.StatusServiceUnavailable, code)
		assert.Empty(t, r.p.Calls)
	})
	t.Run("no provider sender in this build: configured, refused before reserving", func(t *testing.T) {
		r := newCWRelay(t)
		require.NoError(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
		controlledWriteSender = nil
		require.NoError(t, loadControlledWrite(logrus.New(), func() time.Time { return r.w.Now }))
		r.srv = &relayServer{config: &config{MaxJSONInputSize: 1 << 20}, logger: logrus.New(), apiToken: cwToken}
		r.mux = newMux(r.srv)
		code, body := r.execute()
		assert.Equal(t, http.StatusServiceUnavailable, code)
		assert.Equal(t, controlledwrite.CodeSenderUnavailable, errCode(body))
		_, reserved := controlledWriteLedger.State(r.sc.ApprovalDigest())
		assert.False(t, reserved)
	})
	t.Run("refusals keep their closed code through the route", func(t *testing.T) {
		cases := map[string]struct {
			status int
			code   string
			do     func(r *cwRelay)
		}{
			"M01 no approval": {http.StatusForbidden, approvalid.CodeApprovalMalformed, func(r *cwRelay) { r.sc.Input.ApprovalRaw = nil }},
			"M02 other decision": {http.StatusForbidden, approvalid.CodeDecisionMismatch, func(r *cwRelay) {
				r.sc.Decision["etag"] = "etag-x"
				r.sc.Input.DecisionRaw = synthetic.Bytes(t, r.sc.Decision)
			}},
			"observe digest unbound": {http.StatusUnprocessableEntity, approvalid.CodeObserveDigestUnbound, func(r *cwRelay) {
				o := r.p.Observe()
				o["capacity"] = 11
				r.sc.Input.ObservedRaw = synthetic.Bytes(t, o)
			}},
			"M09 module changes the value": {http.StatusUnprocessableEntity, string(realizationrel.CodeCompareValueDiffers), func(r *cwRelay) {
				r.sc.Input.Module.Body = []byte(`{"labels":{"env":"dev","extra":"x","stamp":"t1","team":"net"}}`)
			}},
			"M16 no If-Match": {http.StatusUnprocessableEntity, controlledwrite.CodeIfMatchMissing, func(r *cwRelay) { r.sc.Input.Module.Headers = nil }},
		}
		for name, c := range cases {
			t.Run(name, func(t *testing.T) {
				r := newCWRelay(t)
				r.startAll(r.w.BundleJSON(5, nil, -1))
				c.do(r)
				code, body := r.execute()
				assert.Equal(t, c.status, code, "%v", body)
				assert.Equal(t, c.code, errCode(body))
				assert.Empty(t, r.p.Calls, "nothing reaches the provider")
			})
		}
	})
	t.Run("M04 a replay is refused", func(t *testing.T) {
		r := newCWRelay(t)
		r.startAll(r.w.BundleJSON(5, nil, -1))
		code, _ := r.execute()
		require.Equal(t, http.StatusOK, code)
		code, body := r.execute()
		assert.Equal(t, http.StatusUnprocessableEntity, code)
		assert.Equal(t, approvalid.CodeAlreadyConsumed, errCode(body))
		assert.Len(t, r.p.Calls, 1)
	})
	t.Run("M40 an unknown outcome is accepted-but-uncertain and consumes the approval", func(t *testing.T) {
		r := newCWRelay(t)
		r.startAll(r.w.BundleJSON(5, nil, -1))
		r.p.Fault, r.p.Status = synthetic.FaultStatus, 503
		code, body := r.execute()
		assert.Equal(t, http.StatusAccepted, code)
		assert.Equal(t, "UNCERTAIN", body["state"])
		assert.Equal(t, false, body["succeeded"])
		code, body = r.execute()
		assert.Equal(t, approvalid.CodeAlreadyConsumed, errCode(body))
		assert.Equal(t, http.StatusUnprocessableEntity, code)
	})
	t.Run("a malformed body is a 400 and never reaches the controller", func(t *testing.T) {
		r := newCWRelay(t)
		r.startAll(r.w.BundleJSON(5, nil, -1))
		for _, b := range []string{`not json`, `{"decision":1,"decision":2}`, `{"module_input":"x","module_input":"y"}`} {
			req := httptest.NewRequest(http.MethodPost, "/v1/controlled-write/execute", strings.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+cwToken)
			rec := httptest.NewRecorder()
			r.mux.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code, b)
		}
		req := httptest.NewRequest(http.MethodGet, "/v1/controlled-write/execute", nil)
		req.Header.Set("Authorization", "Bearer "+cwToken)
		rec := httptest.NewRecorder()
		r.mux.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		assert.Empty(t, r.p.Calls)
	})
}

// TestHistoricalBundleOnTheStartUpPath: the retained bytes are written by the real admission path and are what the historical
// authenticity check reads; a restart under a newer bundle keeps an older Approval valid only while its bytes are there.
func TestHistoricalBundleOnTheStartUpPath(t *testing.T) {
	t.Run("retained bytes are the exact admitted bytes, per version and digest", func(t *testing.T) {
		r := newCWRelay(t)
		b5 := r.w.BundleJSON(5, nil, -1)
		require.NoError(t, r.startTrust(b5))
		names, err := filepath.Glob(filepath.Join(r.dir, "tb-state.json"+retainedBundlesSuffix, "v5-*.json"))
		require.NoError(t, err)
		require.Len(t, names, 1)
		assert.True(t, strings.HasSuffix(names[0], strings.TrimPrefix(trustbundle.Digest([]byte(b5)), "sha256:")+".json"))
		got, err := os.ReadFile(names[0])
		require.NoError(t, err)
		assert.Equal(t, b5, string(got))
	})
	t.Run("a restart under a newer bundle: the older approval stays valid while its bytes are retained", func(t *testing.T) {
		r := newCWRelay(t)
		require.NoError(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
		r.startAll(r.w.BundleJSON(6, nil, -1)) // the relay restarts under version 6; the Approval was issued under version 5
		code, body := r.execute()
		require.Equal(t, http.StatusOK, code, "%v", body)
		assert.EqualValues(t, 6, body["record"].(map[string]any)["bundle_version"])
	})
	t.Run("the retained bytes of the issuance bundle are gone: HISTORICAL_BUNDLE_UNAVAILABLE", func(t *testing.T) {
		r := newCWRelay(t)
		require.NoError(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
		r.startAll(r.w.BundleJSON(6, nil, -1))
		names, _ := filepath.Glob(filepath.Join(r.dir, "tb-state.json"+retainedBundlesSuffix, "v5-*.json"))
		require.Len(t, names, 1)
		require.NoError(t, os.Remove(names[0]))
		code, body := r.execute()
		assert.Equal(t, http.StatusForbidden, code)
		assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, errCode(body))
		assert.Empty(t, r.p.Calls)
	})
	t.Run("M53 a newer bundle revokes the approval", func(t *testing.T) {
		r := newCWRelay(t)
		require.NoError(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
		r.startAll(r.w.BundleJSON(6, []string{r.sc.ApprovalDigest()}, -1))
		code, body := r.execute()
		assert.Equal(t, http.StatusForbidden, code)
		assert.Equal(t, approvalid.CodeApprovalRevoked, errCode(body))
	})
	t.Run("M61 a bundle that shrinks the revoked list is refused at start-up", func(t *testing.T) {
		r := newCWRelay(t)
		rev := []string{"sha256:" + strings.Repeat("3", 64)}
		require.NoError(t, r.startTrust(r.w.BundleJSON(5, rev, -1)), "control: the list grows or stays")
		require.NoError(t, r.startTrust(r.w.BundleJSON(6, append(rev, "sha256:"+strings.Repeat("4", 64)), -1)))
		err := r.startTrust(r.w.BundleJSON(7, nil, -1))
		require.Error(t, err)
		assert.Equal(t, trustbundle.CodeRevocationsShrink, trustbundle.CodeOf(err))
	})
	t.Run("the retained store cannot be written: the admission fails before the state moves", func(t *testing.T) {
		r := newCWRelay(t)
		bundles := filepath.Join(r.dir, "tb-state.json"+retainedBundlesSuffix)
		require.NoError(t, os.Mkdir(bundles, 0o500))
		t.Cleanup(func() { _ = os.Chmod(bundles, 0o700) })
		require.Error(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
		st, err := trustbundle.LoadState(filepath.Join(r.dir, "tb-state.json"))
		require.NoError(t, err)
		assert.EqualValues(t, 0, st.HighWatermark, "nothing was committed")
		assert.Nil(t, admittedApprovalTrust)
	})
}

// TestLegacyStateGivesNoRetroactiveTrust: a state file written before the admission history existed proves only the bundle
// its own high-water mark names, through the audited backfill; an Approval issued under any earlier version stays unprovable.
func TestLegacyStateGivesNoRetroactiveTrust(t *testing.T) {
	legacy := func(r *cwRelay, bundle string) {
		r.write("tb-state.json", []byte(`{"high_watermark":5,"high_watermark_digest":"`+trustbundle.Digest([]byte(bundle))+`"}`))
	}
	t.Run("the current bundle is backfilled once, with the audit marker, and its approval is valid", func(t *testing.T) {
		r := newCWRelay(t)
		b5 := r.w.BundleJSON(5, nil, -1)
		legacy(r, b5)
		r.startAll(b5)
		code, body := r.execute()
		require.Equal(t, http.StatusOK, code, "%v", body)
		st, err := trustbundle.LoadState(filepath.Join(r.dir, "tb-state.json"))
		require.NoError(t, err)
		require.Len(t, st.Backfilled(), 1)
		assert.EqualValues(t, 5, st.Backfilled()[0].Version)
	})
	t.Run("an approval issued under an earlier version is not provable", func(t *testing.T) {
		r := newCWRelay(t)
		b5 := r.w.BundleJSON(5, nil, -1)
		legacy(r, b5)
		r.startAll(b5)
		ap, err := approval.ParseApproval(r.sc.Input.ApprovalRaw)
		require.NoError(t, err)
		p := ap.Payload
		p.BundleVersion = 4
		msg, err := p.SignedMessage()
		require.NoError(t, err)
		r.sc.Input.ApprovalRaw, err = approval.Marshal(p, r.w.Approver.Sign(t, msg))
		require.NoError(t, err)
		r.sc.Decision["bundle_version"] = 4
		r.sc.Input.DecisionRaw = synthetic.Bytes(t, r.sc.Decision)
		dec, err := approval.ParseDecision(r.sc.Input.DecisionRaw)
		require.NoError(t, err)
		dd, err := dec.Digest()
		require.NoError(t, err)
		p.DecisionDigest = dd
		msg, err = p.SignedMessage()
		require.NoError(t, err)
		r.sc.Input.ApprovalRaw, err = approval.Marshal(p, r.w.Approver.Sign(t, msg))
		require.NoError(t, err)
		code, body := r.execute()
		assert.Equal(t, http.StatusForbidden, code)
		assert.Equal(t, approvalid.CodeHistoricalBundleUnavailable, errCode(body))
		assert.Empty(t, r.p.Calls)
	})
	t.Run("a legacy state does not make a different bundle at the mark trusted", func(t *testing.T) {
		r := newCWRelay(t)
		legacy(r, r.w.BundleJSON(5, nil, -1))
		other := r.w.BundleJSON(5, []string{"sha256:" + strings.Repeat("3", 64)}, -1)
		err := r.startTrust(other)
		require.Error(t, err)
		assert.Equal(t, trustbundle.CodeConflict, trustbundle.CodeOf(err))
	})
}

// TestControlledWriteConfigurationIsFailClosed: a half-configured controlled write stops the start-up, nothing is installed.
func TestControlledWriteConfigurationIsFailClosed(t *testing.T) {
	ok := func(r *cwRelay) {
		require.NoError(t, r.startTrust(r.w.BundleJSON(5, nil, -1)))
		controlledWriteSender = r.p
	}
	r := newCWRelay(t)
	ok(r)
	require.NoError(t, loadControlledWrite(logrus.New(), time.Now), "control")
	closeControlledWrite()
	for name, mut := range map[string]func(t *testing.T, r *cwRelay){
		"no contract":          func(t *testing.T, r *cwRelay) { t.Setenv(controlledWriteContractEnv, "") },
		"no pins":              func(t *testing.T, r *cwRelay) { t.Setenv(controlledWritePinsEnv, "") },
		"contract not pinned":  func(t *testing.T, r *cwRelay) { t.Setenv(controlledWritePinsEnv, "sha256:"+strings.Repeat("1", 64)) },
		"no target":            func(t *testing.T, r *cwRelay) { t.Setenv(controlledWriteTargetEnv, "") },
		"no approver keys":     func(t *testing.T, r *cwRelay) { t.Setenv(approverKeysEnv, "") },
		"no writer key":        func(t *testing.T, r *cwRelay) { t.Setenv(changeWriterKeyEnv, "") },
		"approver keys unread": func(t *testing.T, r *cwRelay) { t.Setenv(approverKeysEnv, filepath.Join(r.dir, "missing.json")) },
		"duplicate key entry": func(t *testing.T, r *cwRelay) {
			r.write("approver-keys.json", []byte(`{"a":"AA==","a":"AA=="}`))
		},
		"bad base64 key": func(t *testing.T, r *cwRelay) { r.write("approver-keys.json", []byte(`{"a":"!!"}`)) },
		"target with an unknown member": func(t *testing.T, r *cwRelay) {
			r.write("target.json", []byte(`{"operation":"o","method":"PUT","path_template":"/x/{resource_id}","binding_digest":"sha256:`+strings.Repeat("7", 64)+`","extra":1}`))
		},
		"target without a placeholder": func(t *testing.T, r *cwRelay) {
			r.write("target.json", []byte(`{"operation":"o","method":"PUT","path_template":"/x","binding_digest":"sha256:`+strings.Repeat("7", 64)+`"}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			rr := newCWRelay(t)
			ok(rr)
			mut(t, rr)
			assert.Error(t, loadControlledWrite(logrus.New(), time.Now))
			assert.Nil(t, controlledWriter, "nothing is installed on a failure")
		})
	}
	t.Run("no admitted trust bundle: an approval has nothing to be verified against", func(t *testing.T) {
		newCWRelay(t)
		assert.Error(t, loadControlledWrite(logrus.New(), time.Now))
		assert.Nil(t, controlledWriter)
	})
	t.Run("a provider-measured contract without its evidence file is refused at start-up", func(t *testing.T) {
		rr := newCWRelay(t)
		ok(rr)
		doc := synthetic.ContractDoc()
		doc["measured"] = realizationrel.MeasuredProviderMeasured
		doc["measurement_evidence_digest"] = "sha256:" + strings.Repeat("a", 64)
		raw := synthetic.Bytes(t, doc)
		d, err := realizationrel.DigestOf(raw)
		require.NoError(t, err)
		rr.write("contract.json", raw)
		t.Setenv(controlledWritePinsEnv, d)
		t.Setenv(controlledWriteEvidenceDirEnv, filepath.Join(rr.dir, "evidence"))
		err = loadControlledWrite(logrus.New(), time.Now)
		require.Error(t, err)
		assert.Contains(t, err.Error(), approvalid.CodeMeasurementEvidenceInvalid)
	})
}

// cwProposer stands for the cabinet's proposal run in the route tests: the module of the test "builds" the request named in the
// module input (test_body_base64 is the body it proposes), under the same authorization answer. The run of the real module through
// the real cabinet is tested in e2e_oracle_proposal_test.go.
func cwProposer(_ context.Context, moduleID, operation string, input []byte) (*cabinet.Proposal, error) {
	g, err := cwAuthorizer(moduleID, operation, cabinet.EffectExternalWrite)
	if err != nil {
		return nil, err
	}
	var in struct {
		Body string `json:"test_body_base64"`
		Host string `json:"test_host"`
		Req  *struct {
			Method  string            `json:"method"`
			Path    string            `json:"path"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body_base64"`
		} `json:"test_request"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, err
	}
	req := map[string]any{"method": "POST", "host": cwHost, "path": "/synthetic/things", "headers": map[string]string{"content-type": "application/json"}, "body": map[string]string{"base64": in.Body}}
	if in.Req != nil {
		req = map[string]any{"method": in.Req.Method, "host": cwHost, "path": in.Req.Path, "headers": in.Req.Headers, "body": map[string]string{"base64": in.Req.Body}}
	}
	if in.Host != "" {
		req["host"] = in.Host
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "request": req, "intent": map[string]string{"operation": "cic.propose"}})
	return &cabinet.Proposal{Request: cabinet.ProposedRequest{Raw: raw}, Response: []byte(`{"status":"ok"}`), Grant: *g}, nil
}
