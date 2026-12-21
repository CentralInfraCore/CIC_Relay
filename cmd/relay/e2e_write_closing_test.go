package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// These tests close the three statements about a write that was UNCERTAIN: the provider accepted the request (the resolution), the update
// completed and the state after it is the state asked for (the closing, on the host's own read made after the request). Each has an
// Approval of its own, and each state of the object has a package that verifies offline.

// updateCloseBody builds the closing of an accepted update on the evidence it names.
func (e *engineFlow) updateCloseBody(t *testing.T, ad, dd, target string, ev []byte, evB64 string, mut func(map[string]any)) map[string]any {
	t.Helper()
	m := map[string]any{"kind": approval.KindUpdateClose, "update_approval_digest": ad, "update_decision_digest": dd, "target": target,
		"evidence_digest": "sha256:" + sha(ev), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	cd, err := approval.ParseUpdateClose(raw)
	require.NoError(t, err)
	cdig, err := cd.Digest()
	require.NoError(t, err)
	e.tag++
	e.sc.ApprovalNonce = "nonce-upd-close-" + string(rune('a'+e.tag)) + "-0123456789"
	return map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(e.sc.ApprovalFor(cdig, e.w.Approver, e.w.Approver.ID)),
		"update_approval_digest": ad, "evidence_base64": evB64}
}

// updateState asks the host to read the updated object after the request.
func (e *engineFlow) updateState(ad string) (int, map[string]any) {
	return e.post("/v1/controlled-write/update-state", map[string]any{"module_id": e.o.mod.ID(), "approval_digest": ad, "scope_id": vcnCompartment, "logical_target": vcnName})
}

// listingOf is the provider's listing of the VCN under a display name.
func listingOf(name string) string {
	return `[{"id":"` + vcnID + `","displayName":"` + name + `","lifecycleState":"AVAILABLE"}]`
}

// An update the provider accepted is resolved (HELD, package says so), and only the host's own read after the request, showing the changed
// field, and a closing Approval of its own release the object; then the closed package verifies offline.
func TestAnAcceptedUpdateIsClosedOnTheStateAfterItAndVerifiesOffline(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 200)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	held := out["package"].(map[string]any)
	require.Equal(t, true, held["written"], "%v", held)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(held["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.True(t, facts.Held, "the package of an accepted, unclosed update says HELD")
	assert.Equal(t, "EFFECTED", facts.Outcome)
	assert.Equal(t, ad, facts.Approval)

	// the listing still shows the old name: the state asked for is not shown, and nothing is closed
	e.d.list = listingOf(vcnName)
	code, st := e.updateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, false, st["shown"], "%v", st)
	stEv, err := base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad), "the object stays held")

	// the listing shows the new name
	e.d.list = listingOf(vcnRenamed)
	code, st = e.updateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, true, st["shown"], "%v", st)
	stEv, err = base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)

	// evidence the closing does not name, the update's own Approval reused as the closing: refused, still held
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, []byte("something else"), st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), func(m map[string]any) { m["target"] = "close-update|" + ad }))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))

	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "RELEASED", out["state"])
	assert.Equal(t, string(approvalledger.StateReleased), e.ledgerState(ad))
	closed := out["package"].(map[string]any)
	require.Equal(t, true, closed["written"], "%v", closed)
	res, facts = m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(closed["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, facts.Held)
	assert.NotEmpty(t, facts.StateInteractionDigest)
	assert.NotEmpty(t, facts.ReleaseApproval)

	// the object is free again: the next update of it goes through
	e.d.writeStatus = 200
	u2 := e.updateDocuments(t, renameChange("another-name"))
	code, body := e.update(u2, e.updateInput(t, "another-name"))
	assert.Equal(t, http.StatusOK, code, "%v", body)
}

// A refused update has a package with no closing, and an update that was refused has no state to close.
func TestARefusedUpdateHasAPackageAndNoClosing(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 412)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, facts.Held)
	assert.Equal(t, "NOT_EFFECTED", facts.Outcome)
	e.d.list = listingOf(vcnRenamed)
	code, st := e.updateState(ad)
	assert.NotEqual(t, http.StatusOK, code, "%v", st)
}

// A create the provider refused by a pinned answer has a package of the same kind, and it verifies offline.
func TestARefusedCreateHasAPackageThatVerifiesOffline(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 409)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, "NOT_EFFECTED", facts.Outcome)
	assert.NotEmpty(t, facts.RequestBodySHA256)
	assert.EqualValues(t, 409, facts.Status)
}

// rebuilt reads a verified closed package back into the material of the writer, so that a test can change one thing of it, write the
// package again with every digest and the proof recomputed, and see which check refuses it. The writer is given a verifier that accepts:
// what is under test is the offline verifier, not the writer's own check.
func rebuilt(t *testing.T, dir string) (pkgwriter.WriteResolutionPackage, pkgwriter.Material) {
	t.Helper()
	rd := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, n))
		require.NoError(t, err, n)
		return b
	}
	var obs struct {
		Observed json.RawMessage `json:"observed"`
	}
	require.NoError(t, json.Unmarshal(rd("observe1.json"), &obs))
	var rec map[string]any
	require.NoError(t, json.Unmarshal(rd("record.json"), &rec))
	at := func(k string) time.Time {
		ts, err := time.Parse(time.RFC3339, rec[k].(string))
		require.NoError(t, err)
		return ts
	}
	w := pkgwriter.WriteResolutionPackage{Decision: rd("decision.json"), Approval: rd("approval.json"), SCS: rd("scs.json"), Contract: rd("contract.json"), Sent: rd("sent_body.bin"),
		Observed: obs.Observed, SerializerID: rec["serializer_id"].(string), ExpectedPRRDigest: rec["expected_prr_digest"].(string), ActualPRRDigest: rec["actual_prr_digest"].(string),
		AuthorizedAt: at("authorized_at"), SignedAt: at("signed_at"), RequestRecord: rd("request_record.json"), RequestAuthz: rd("request_authz.json"),
		ResolutionDecision: rd("resolution_decision.json"), ResolutionApproval: rd("resolution_approval.json"), ResolutionEvidence: rd("resolution_evidence.json"), ResolvedAt: at("resolved_at"),
		Close: &pkgwriter.WriteClosing{Decision: rd("close_decision.json"), Approval: rd("close_approval.json"), State: rd("state.bin"), StateAuthz: rd("state_authz.json"), ClosedAt: at("closed_at")}}
	m, err := controlledWriteFiles.material()
	require.NoError(t, err)
	m.AuthorizedAt, m.SignedAt = w.AuthorizedAt, w.SignedAt
	return w, m
}

// Every statement of the closed package is checked on its own, against the retained bytes: each of these packages is complete and its proof
// is recomputed, so the refusal is the check named, not a broken chain.
func TestTheClosedPackageRefusesWhatItDoesNotShow(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 200)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	e.d.list = listingOf(vcnName)
	code, old := e.updateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", old)
	oldEv, err := base64.StdEncoding.DecodeString(old["evidence_base64"].(string))
	require.NoError(t, err)
	e.d.list = listingOf(vcnRenamed)
	code, st := e.updateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	stEv, err := base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	dir := out["package"].(map[string]any)["path"].(string)
	pol := *controlledWriteFiles.policy
	accept := func(fs.FS) m5evidence.Result { return m5evidence.Result{Accepted: true} }
	write := func(name string, w pkgwriter.WriteResolutionPackage, m pkgwriter.Material) m5evidence.Result {
		d := filepath.Join(t.TempDir(), name)
		require.NoError(t, pkgwriter.WriteWriteResolution(d, w, m, accept))
		return m5evidence.VerifyWriteResolutionDir(d, pol)
	}
	w, m := rebuilt(t, dir)
	require.True(t, write("same", w, m).Accepted, "the rebuilt package is the verified one")

	// the closing on the old listing (the name asked for is not shown) is a closing the judge does not take, whatever the Approval says
	oldClose := e.updateCloseBody(t, ad, dd, target, oldEv, old["evidence_base64"].(string), nil)
	w1, m1 := rebuilt(t, dir)
	w1.Close.Decision, w1.Close.Approval, w1.Close.State = []byte(oldClose["decision"].(json.RawMessage)), []byte(oldClose["approval"].(json.RawMessage)), oldEv
	// its state read is another record, whose authority the package must carry
	oldDigest, err := resolutionjudge.ReadInteractionDigest(oldEv)
	require.NoError(t, err)
	oldAuthz, err := os.ReadFile(authzFile(controlledWriteFiles.packageDir, oldDigest))
	require.NoError(t, err)
	w1.Close.StateAuthz, err = json.Marshal(map[string]json.RawMessage{oldDigest: oldAuthz})
	require.NoError(t, err)
	assert.Equal(t, m5evidence.ReasonStateNotShown, write("old", w1, m1).Code)

	// the closing Approval is the update's own
	w2, m2 := rebuilt(t, dir)
	w2.Close.Approval = w2.Approval
	assert.NotEqual(t, "", write("ownapproval", w2, m2).Code)

	// the request: another answer, another method, another body, another object than the one the record digests; the refusal names the check
	for name, tc := range map[string]struct {
		mut    func(*pkgwriter.WriteResolutionPackage)
		code   string
		detail string
	}{
		"status": {func(w *pkgwriter.WriteResolutionPackage) {
			w.RequestRecord = bytes.Replace(w.RequestRecord, []byte(`"status":200`), []byte(`"status":500`), 1)
		}, m5evidence.ReasonRequestMismatch, "not the retained host record"},
		"method": {func(w *pkgwriter.WriteResolutionPackage) {
			w.RequestRecord = bytes.Replace(w.RequestRecord, []byte(`"method":"PUT"`), []byte(`"method":"POST"`), 1)
		}, m5evidence.ReasonRequestMismatch, "not an allowed PUT"},
		"object": {func(w *pkgwriter.WriteResolutionPackage) {
			w.RequestRecord = bytes.Replace(w.RequestRecord, []byte(vcnID), []byte("ocid1.vcn.oc1..other"), 1)
		}, m5evidence.ReasonRequestMismatch, "not of the object the Decision names"},
		"record body": {func(w *pkgwriter.WriteResolutionPackage) {
			var hr hostsign.Record
			require.NoError(t, json.Unmarshal(w.RequestRecord, &hr))
			other := "sha256:" + strings.Repeat("a", 64)
			hr.RequestBodySHA256 = &other
			var err error
			w.RequestRecord, err = json.Marshal(hr)
			require.NoError(t, err)
		}, m5evidence.ReasonBodyBytesMismatch, "another request body"},
		"body": {func(w *pkgwriter.WriteResolutionPackage) {
			w.Sent = bytes.Replace(w.Sent, []byte(vcnRenamed), []byte("some-other-name"), 1)
		}, "PRR_DERIVATION_MISMATCH", "not the body derived"},
		"authority": {func(w *pkgwriter.WriteResolutionPackage) {
			w.RequestAuthz = bytes.Replace(w.RequestAuthz, []byte("external-write"), []byte("external-read"), 1)
		}, "TARGET_MISMATCH", "external-write sign+send grant"},
		"evidence of another record": {func(w *pkgwriter.WriteResolutionPackage) { w.ResolutionEvidence = w.Close.State }, m5evidence.ReasonClosingMismatch, "the resolution names evidence"},
		"state of another read":      {func(w *pkgwriter.WriteResolutionPackage) { w.Close.StateAuthz = []byte(`{}`) }, m5evidence.ReasonEvidenceMalformed, "not a module grant"},
	} {
		wm, mm := rebuilt(t, dir)
		tc.mut(&wm)
		r := write("m", wm, mm)
		assert.False(t, r.Accepted, name)
		if tc.code != "" {
			assert.Equal(t, tc.code, r.Code, name+": "+r.Detail)
		}
		assert.Contains(t, r.Detail, tc.detail, name)
	}

	// a closing that names another update, and one that names other evidence than the one retained, each with an Approval of its own
	other := e.updateCloseBody(t, "sha256:"+sha([]byte("another update")), dd, target, stEv, st["evidence_base64"].(string), nil)
	w4, m4 := rebuilt(t, dir)
	w4.Close.Decision, w4.Close.Approval = []byte(other["decision"].(json.RawMessage)), []byte(other["approval"].(json.RawMessage))
	r4 := write("otherupdate", w4, m4)
	assert.Equal(t, m5evidence.ReasonClosingMismatch, r4.Code, r4.Detail)
	assert.Contains(t, r4.Detail, "does not name this update")
	elsewhere := e.updateCloseBody(t, ad, dd, target, []byte("some other evidence"), st["evidence_base64"].(string), nil)
	w5, m5 := rebuilt(t, dir)
	w5.Close.Decision, w5.Close.Approval = []byte(elsewhere["decision"].(json.RawMessage)), []byte(elsewhere["approval"].(json.RawMessage))
	r5 := write("otherevidence", w5, m5)
	assert.Equal(t, m5evidence.ReasonClosingMismatch, r5.Code, r5.Detail)
	assert.Contains(t, r5.Detail, "names evidence")

	// a closing, but a ledger that never released the object: the object is still held, whatever the package says
	led, err := os.ReadFile(filepath.Join(controlledWriteFiles.ledgerDir, "approvals.ledger"))
	require.NoError(t, err)
	lines := bytes.Split(bytes.TrimSuffix(led, []byte("\n")), []byte("\n"))
	require.Contains(t, string(lines[len(lines)-1]), "RELEASED")
	short := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(short, "approvals.ledger"), append(bytes.Join(lines[:len(lines)-1], []byte("\n")), '\n'), 0o600))
	sum := sha256.Sum256(lines[len(lines)-2])
	hw, err := json.Marshal(map[string]any{"seq": len(lines) - 1, "head_digest": "sha256:" + hex.EncodeToString(sum[:])})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(short, "approvals.highwater"), hw, 0o600))
	w6, m6 := rebuilt(t, dir)
	m6.LedgerDir = short
	r6 := write("notreleased", w6, m6)
	assert.Equal(t, m5evidence.ReasonWriteHeldNotClosed, r6.Code, r6.Detail)
	assert.Contains(t, r6.Detail, "the object is still held")

	// no closing, but a ledger that released the object: the package does not show why
	w3, m3 := rebuilt(t, dir)
	w3.Close = nil
	assert.Equal(t, m5evidence.ReasonWriteHeldNotClosed, write("noclose", w3, m3).Code)
}

// copyTree copies a directory tree of regular files.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(from, func(p string, de os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if de.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o700)
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o600)
	}))
}

// With CIC_E1_FIXTURE_OUT set, the closed update of a real run is written out: its package, the policy it verifies under, and every record
// the host kept, in the order of the host's numbering, as the artifact's host-interaction list would carry them. The o1verify measurement
// (pkg/o1verify, testdata/e1-run) reads exactly this. Without the variable the test only checks that the run produces it.
func TestARealRunProducesThePackageAndTheRecordsTheArtifactCarries(t *testing.T) {
	e := newEngineDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 200)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	e.d.list = listingOf(vcnRenamed)
	code, st := e.updateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	stEv, err := base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/update-close", e.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	dir := out["package"].(map[string]any)["path"].(string)
	matches, err := filepath.Glob(filepath.Join(controlledWriteFiles.packageDir, hostLogDir, "*.record.json"))
	require.NoError(t, err)
	type kept struct {
		seq int
		raw json.RawMessage
	}
	var all []kept
	for _, m := range matches {
		b, rerr := os.ReadFile(m)
		require.NoError(t, rerr)
		var r hostsign.Record
		require.NoError(t, json.Unmarshal(b, &r))
		all = append(all, kept{r.Seq, b})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seq < all[j].seq })
	list := make([]json.RawMessage, 0, len(all))
	for _, k := range all {
		list = append(list, k.raw)
	}
	require.NotEmpty(t, list)
	out2 := os.Getenv("CIC_E1_FIXTURE_OUT")
	if out2 == "" {
		return
	}
	require.NoError(t, os.MkdirAll(out2, 0o700))
	copyTree(t, dir, filepath.Join(out2, "package"))
	recs, err := json.Marshal(list)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(out2, "records.json"), recs, 0o600))
	pol, err := os.ReadFile(os.Getenv(controlledWritePackagePolicyEnv))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(out2, "policy.json"), pol, 0o600))
}
