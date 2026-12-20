package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/realizationrel"
)

// The inputs of the demonstration's driver: it asks a RUNNING relay for the steps of the scenario over its HTTP interface. It is skipped
// unless CIC_DEMO_RELAY_URL is set. It builds the Decisions and Approvals of the step at run time, for the instant it runs, signs the
// Approvals with the keys the release writer made for this run, and prints what the relay answered. It judges nothing: the relay's own
// admission, ledger and verifiers decide, and the measuring script reads the ledger and the provider's call log around each step.
const (
	// demoRelayEnv is the relay's base URL on the isolated network.
	demoRelayEnv = "CIC_DEMO_RELAY_URL"
	// demoStepEnv names the step to run.
	demoStepEnv = "CIC_DEMO_STEP"
	// demoReleaseEnv is the release directory (release.json, runtime/ keys); demoTokenEnv the file holding the relay's API token.
	demoReleaseEnv = "CIC_DEMO_RELEASE"
	demoTokenEnv   = "CIC_DEMO_TOKEN_FILE"
)

// demoClient is the HTTP side of the driver.
type demoClient struct {
	t     *testing.T
	url   string
	token string
}

// post sends a JSON body to a route of the relay and returns the status and the decoded answer.
func (c *demoClient) post(path string, body any) (int, map[string]any) {
	c.t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(c.t, err)
	req, err := http.NewRequest(http.MethodPost, c.url+path, bytes.NewReader(raw))
	require.NoError(c.t, err)
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	require.NoError(c.t, err)
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

// demoKey is a private key of the run, as the release writer left it.
func demoKey(t *testing.T, dir, name string) *ecdsa.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "runtime", name+".key"))
	require.NoError(t, err)
	b, _ := pem.Decode(raw)
	require.NotNil(t, b)
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	require.NoError(t, err)
	return k.(*ecdsa.PrivateKey)
}

// demoSign signs msg the way pkg/approval's ECDSAP256Verifier verifies it.
func demoSign(t *testing.T, k *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	d := sha256.Sum256(msg)
	s, err := ecdsa.SignASN1(rand.Reader, k, d[:])
	require.NoError(t, err)
	return s
}

// TestDemoStep runs one step of the scenario against the running relay.
func TestDemoStep(t *testing.T) {
	url, step := os.Getenv(demoRelayEnv), os.Getenv(demoStepEnv)
	if url == "" {
		t.Skip(demoRelayEnv + " is not set")
	}
	dir := os.Getenv(demoReleaseEnv)
	tok, err := os.ReadFile(os.Getenv(demoTokenEnv))
	require.NoError(t, err)
	var rel map[string]string
	raw, err := os.ReadFile(filepath.Join(dir, "release.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &rel))
	c := &demoClient{t: t, url: url, token: string(bytes.TrimSpace(tok))}
	emit := func(code int, out map[string]any) {
		b, _ := json.Marshal(map[string]any{"step": step, "http": code, "answer": out})
		fmt.Println("RESULT " + string(b))
	}

	now := time.Now().UTC()
	// the window of a Decision and of an Approval is the one of this run's clock
	decWindow := func() (string, string) {
		return now.Add(-2 * time.Minute).Format(time.RFC3339), now.Add(60 * time.Minute).Format(time.RFC3339)
	}
	switch step {
	case "set":
		// the workflow input of the release (or the file CIC_DEMO_REQUEST names), posted as it is: the relay's own binding, observation, evaluation
		// and recording decide
		name := os.Getenv("CIC_DEMO_REQUEST")
		if name == "" {
			name = filepath.Join(dir, "request.json")
		}
		body, err := os.ReadFile(name)
		require.NoError(t, err)
		var doc json.RawMessage = body
		code, out := c.post("/set", doc)
		emit(code, out)
	case "create-vcn", "create-vcn-expired-in-window", "create-vcn-writer-signs", "create-vcn-foreign-marker":
		name := vcnName
		scope := objectOf(rel, "vcn_scope_id", vcnCompartment)
		binding := objectOf(rel, "vcn_binding_digest", cwBind)
		scsRaw, err := json.Marshal(map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": map[string]any{
			"compartment": map[string]any{"to": scope}, "name": map[string]any{"to": name}, "cidr": map[string]any{"to": []any{"10.0.0.0/16"}}}})
		require.NoError(t, err)
		scs, err := realizationrel.ParseSCS(scsRaw)
		require.NoError(t, err)
		scsDigest, err := scs.Digest()
		require.NoError(t, err)
		absence, err := json.Marshal(map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": scope, "logical_target": name})
		require.NoError(t, err)
		contract, err := os.ReadFile(filepath.Join(dir, "config", "contract.json"))
		require.NoError(t, err)
		contractDigest, err := realizationrel.DigestOf(contract)
		require.NoError(t, err)
		sum := sha256.Sum256(absence)
		nb, na := decWindow()
		anb, ana := now.Add(-1*time.Minute), now.Add(30*time.Minute)
		signer, claimed := demoKey(t, dir, "approver"), rel["approver_key_id"]
		switch step {
		case "create-vcn-expired-in-window":
			nb, na = now.Add(-90*time.Minute).Format(time.RFC3339), now.Add(-5*time.Minute).Format(time.RFC3339)
			anb, ana = now.Add(-60*time.Minute), now.Add(-10*time.Minute)
		case "create-vcn-writer-signs":
			signer, claimed = demoKey(t, dir, "writer"), rel["writer_key_id"]
		}
		decRaw, err := json.Marshal(map[string]any{"kind": approval.KindCreateDecision, "scope_id": scope, "logical_target": name, "operation": "create_vcn", "binding_digest": binding,
			"absence_digest": "sha256:" + hex.EncodeToString(sum[:]), "scs_digest": scsDigest, "member_contract_digest": contractDigest, "derivation_id": realizationrel.DeriveCreateID,
			"not_before": nb, "not_after": na, "bundle_version": 1})
		require.NoError(t, err)
		dec, err := approval.ParseCreateDecision(decRaw)
		require.NoError(t, err)
		dd, err := dec.Digest()
		require.NoError(t, err)
		p := approval.Payload{ApproverKeyID: claimed, BundleVersion: 1, BundleDigest: rel["trust_bundle_pin"], DecisionDigest: dd, NotBefore: anb, NotAfter: ana,
			Nonce: "demo-nonce-" + step + "-" + now.Format("150405") + "-0123456789"}
		msg, err := p.SignedMessage()
		require.NoError(t, err)
		ap, err := approval.Marshal(p, demoSign(t, signer, msg))
		require.NoError(t, err)
		pa, err := approval.ParseApproval(ap)
		require.NoError(t, err)
		marker, err := pa.Payload.Digest()
		require.NoError(t, err)
		if step == "create-vcn-foreign-marker" {
			marker = "sha256:" + strings.Repeat("2", 64)
		}
		// the module's own plan, asked of the relay; the marker the host will add is the digest of this Approval
		data := map[string]any{"compartmentId": scope, "displayName": name, "cidrBlocks": []any{"10.0.0.0/16"}, "freeformTags": map[string]any{"cic_approval": marker}}
		desired := map[string]any{"schema_id": "cic:network:vcn-config", "schema_version": "v0.1.0", "schema_hash": "abc123", "encoding": "canonical-json", "data": data}
		observed := map[string]any{"schema_id": "cic:network:vcn-state", "schema_version": "v0.1.0", "schema_hash": "abc123", "encoding": "canonical-json", "data": map[string]any{}}
		target := map[string]any{"host": rel["provider_host"], "base_path": "/20160918", "key_id": rel["vcn_key_id"], "binding_digest": binding}
		code, planned := c.post("/v1/controlled-write/plan", map[string]any{"module_id": "oracle-cloud@0.1.0", "input": map[string]any{"kind": "cic:network:vcn", "desired": desired, "observed": observed, "target": target}})
		require.Equal(t, 200, code, "%v", planned)
		var env struct {
			Status string          `json:"status"`
			Result json.RawMessage `json:"result"`
		}
		planRaw, err := json.Marshal(planned["response"])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(planRaw, &env))
		require.Equal(t, "ok", env.Status, string(planRaw))
		input := map[string]any{"kind": "cic:network:vcn", "plan": env.Result, "desired": desired, "observed": observed, "config": desired,
			"binding": map[string]any{"host": rel["provider_host"], "base_path": "/20160918", "key_id": rel["vcn_key_id"], "binding_digest": binding, "resource_id": "", "revision": ""}}
		code, out := c.post("/v1/controlled-write/create", map[string]any{"module_id": "oracle-cloud@0.1.0", "decision": json.RawMessage(decRaw), "approval": json.RawMessage(ap),
			"scs": json.RawMessage(scsRaw), "absence": json.RawMessage(absence), "module_input": input})
		emit(code, out)
	case "adopt-vcn", "adopt-vcn-expired-approval", "adopt-vcn-expired-in-window", "adopt-vcn-writer-signs", "adopt-vcn-forged-approver":
		code, obs := c.post("/v1/controlled-write/adopt-observe", map[string]any{"kind": "vcn", "module_id": "oracle-cloud@0.1.0", "scope_id": objectOf(rel, "vcn_scope_id", vcnCompartment),
			"logical_target": vcnName, "resource_id": objectOf(rel, "vcn_resource_id", vcnID)})
		if code != 200 {
			emit(code, obs)
			return
		}
		b64 := obs["evidence_base64"].(string)
		ev, err := base64.StdEncoding.DecodeString(b64)
		require.NoError(t, err)
		sum := sha256.Sum256(ev)
		nb, na := decWindow()
		if step == "adopt-vcn-expired-in-window" {
			// a Decision whose window is past and an Approval inside it that has expired as well: only the Approval's own expiry can refuse it
			nb, na = now.Add(-90*time.Minute).Format(time.RFC3339), now.Add(-5*time.Minute).Format(time.RFC3339)
		}
		decRaw, err := json.Marshal(map[string]any{"kind": approval.KindAdoptDecision, "operation": "create_vcn", "binding_digest": objectOf(rel, "vcn_binding_digest", cwBind), "scope_id": objectOf(rel, "vcn_scope_id", vcnCompartment),
			"logical_target": vcnName, "resource_id": objectOf(rel, "vcn_resource_id", vcnID), "evidence_digest": "sha256:" + hex.EncodeToString(sum[:]), "not_before": nb, "not_after": na, "bundle_version": 1})
		require.NoError(t, err)
		dec, err := approval.ParseAdopt(decRaw)
		require.NoError(t, err)
		dd, err := dec.Digest()
		require.NoError(t, err)
		signer, claimed := demoKey(t, dir, "approver"), rel["approver_key_id"]
		anb, ana := now.Add(-1*time.Minute), now.Add(30*time.Minute)
		switch step {
		case "adopt-vcn-expired-approval":
			anb, ana = now.Add(-40*time.Minute), now.Add(-10*time.Minute)
		case "adopt-vcn-expired-in-window":
			anb, ana = now.Add(-60*time.Minute), now.Add(-10*time.Minute)
		case "adopt-vcn-writer-signs":
			signer, claimed = demoKey(t, dir, "writer"), rel["writer_key_id"]
		case "adopt-vcn-forged-approver":
			signer = demoKey(t, dir, "writer") // signed by the writer's key, claiming to be the approver
		}
		p := approval.Payload{ApproverKeyID: claimed, BundleVersion: 1, BundleDigest: rel["trust_bundle_pin"], DecisionDigest: dd, NotBefore: anb, NotAfter: ana,
			Nonce: "demo-nonce-" + step + "-" + now.Format("150405") + "-0123456789"}
		msg, err := p.SignedMessage()
		require.NoError(t, err)
		ap, err := approval.Marshal(p, demoSign(t, signer, msg))
		require.NoError(t, err)
		code, out := c.post("/v1/controlled-write/adopt", map[string]any{"kind": "vcn", "decision": json.RawMessage(decRaw), "approval": json.RawMessage(ap), "evidence_base64": b64})
		emit(code, out)
	default:
		t.Fatalf("unknown step %q", step)
	}
}

// objectOf is one identifier of the object the release names, or the fallback of the tested flow when the release names none.
func objectOf(rel map[string]string, key, fallback string) string {
	if v := rel[key]; v != "" {
		return v
	}
	return fallback
}
