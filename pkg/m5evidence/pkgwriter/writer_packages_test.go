package pkgwriter_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// packageFiles reads every file of a written package.
func packageFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	require.NoError(t, fs.WalkDir(os.DirFS(dir), ".", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(filepath.Join(dir, p))
		files[p] = b
		return err
	}))
	return files
}

// object reads one JSON file of a package.
func object(t *testing.T, files map[string][]byte, name string) map[string]any {
	t.Helper()
	require.Contains(t, files, name)
	var m map[string]any
	require.NoError(t, json.Unmarshal(files[name], &m))
	return m
}

// requestRecord is the host's interaction record of a write, as the writer is handed it.
func requestRecord(t *testing.T) []byte {
	t.Helper()
	bd, q, hd, status := hexOf([]byte("sent")), hexOf([]byte("")), hexOf([]byte("hdr")), 201
	rec := hostsign.Record{InteractionID: "i-write", Seq: 1, Decision: "allowed", Method: "POST", Host: "h", PathSHA256: hexOf([]byte("/synthetic/things")), Status: &status,
		RequestBodySHA256: &bd, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "create-synthetic", ResourceID: "r", BindingDigest: hexOf([]byte("b"))}}
	return js(t, rec)
}

// A binding package ties the create the Approval authorised to the object the host's own read showed: nothing in it is the caller's word
// about the identity but the resource id the judge named, and the proof chains the files.
func TestABindingPackageHoldsTheCreateAndWhatTheReadShowed(t *testing.T) {
	x := newWorld(t)
	out := x.create(e2eName)
	require.Equal(t, controlledwrite.StateCompleted, out.State)
	ev := observation(`[{"id":"ocid1.thing.a","display-name":"` + e2eName + `"}]`)
	grants := js(t, map[string]any{"g": 1})
	b := pkgwriter.BindingPackage{Decision: x.decRaw, Approval: x.apRaw, Evidence: ev, ReadAuthz: grants, ResourceID: "ocid1.thing.a"}
	dir := filepath.Join(t.TempDir(), "binding-1")
	require.NoError(t, pkgwriter.WriteBinding(dir, b, x.material(), nil))
	files := packageFiles(t, dir)

	rec := object(t, files, "record.json")
	assert.Equal(t, "CICM5BindingRecordV0", rec["kind"])
	assert.Equal(t, out.Record.ApprovalDigest, rec["approval_digest"])
	assert.Equal(t, out.Record.DecisionDigest, rec["decision_digest"])
	assert.Equal(t, "ocid1.thing.a", rec["resource_id"], "the identity is the one the judge found")
	assert.Equal(t, e2eScope, rec["scope_id"])
	assert.Equal(t, e2eName, rec["logical_target"])
	assert.Equal(t, hexOf(ev), rec["evidence_digest"])
	assert.Equal(t, hexOf(grants), rec["read_authz_digest"])
	assert.Equal(t, x.w.Current.Digest, rec["bundle_digest"])
	assert.Equal(t, x.revokesDigest(), rec["revokes_digest"])
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	require.NoError(t, err)
	assert.Equal(t, rd, rec["read_interaction_digest"])
	assert.Equal(t, m5evidence.BindingFormatID, object(t, files, "manifest.json")["format"])
	for n, want := range map[string][]byte{"decision.json": x.decRaw, "approval.json": x.apRaw, "bind_evidence.bin": ev, "read_authz.json": grants} {
		assert.Equal(t, want, files[n], n)
	}
	for _, n := range []string{"ledger.log", "ledger.highwater", "history.json", "keys.json"} {
		assert.Contains(t, files, n, "the trust material and the ledger are in the package")
	}
	assert.Equal(t, proof(t, files, m5evidence.BindingProof()), files["proof.json"])

	// the same material gives the same bytes; the directory is never overwritten; a verifier that refuses stops the publication
	assert.ErrorIs(t, pkgwriter.WriteBinding(dir, b, x.material(), nil), pkgwriter.ErrExists)
	again := filepath.Join(t.TempDir(), "again")
	require.NoError(t, pkgwriter.WriteBinding(again, b, x.material(), nil))
	assert.Equal(t, files["record.json"], packageFiles(t, again)["record.json"])
	refused := filepath.Join(t.TempDir(), "refused")
	assert.ErrorIs(t, pkgwriter.WriteBinding(refused, b, x.material(), func(fs.FS) m5evidence.Result { return m5evidence.Result{Code: "NO"} }), pkgwriter.ErrNotVerified)
	_, statErr := os.Lstat(refused)
	assert.True(t, os.IsNotExist(statErr), "a package that does not verify is not published")

	// what it will not write: no trust bundle, no ledger, a Decision that is not a create's, an Approval that is not one, evidence that
	// is no read of the host
	bare := x.material()
	bare.History = nil
	assert.Error(t, pkgwriter.WriteBinding(filepath.Join(t.TempDir(), "a"), b, bare, nil), "no trust bundle in the history")
	noLedger := x.material()
	noLedger.LedgerDir = t.TempDir()
	assert.Error(t, pkgwriter.WriteBinding(filepath.Join(t.TempDir(), "b"), b, noLedger, nil), "no ledger")
	for name, mut := range map[string]func(*pkgwriter.BindingPackage){
		"a Decision that is not a create's": func(p *pkgwriter.BindingPackage) { p.Decision = []byte(`{"kind":"CICAdoptDecisionV0"}`) },
		"an Approval that is none":          func(p *pkgwriter.BindingPackage) { p.Approval = []byte(`x`) },
		"evidence that is no read":          func(p *pkgwriter.BindingPackage) { p.Evidence = []byte(`{}`) },
	} {
		bad := b
		mut(&bad)
		assert.Error(t, pkgwriter.WriteBinding(filepath.Join(t.TempDir(), "c"), bad, x.material(), nil), name)
	}
}

// A resolution that carries its attempt is of format 1: the original Decision and Approval, the request that was handed over, the module
// grant and the authority of the observation, with the three digests of its record naming them.
func TestAResolutionWithItsAttemptIsOfFormatOne(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	ev := observation(`[{"id":"ocid1.thing.a","display-name":"` + e2eName + `"}]`)
	_, in := x.resolve(out, "EFFECTED", ev)
	grant := js(t, map[string]any{"ModuleID": "mod-1"})
	a := &pkgwriter.Attempt{Decision: x.decRaw, Approval: x.apRaw, SCS: x.scsRaw, Contract: x.raw, Absence: x.absence, Sent: x.body, AuthorizedAt: x.w.Now,
		Reason: "connection reset", Method: "POST", Path: "/synthetic/things", Module: json.RawMessage(`{"ModuleID":"mod-1"}`), ReadAuthz: grant}
	dir := filepath.Join(t.TempDir(), "resolution-1")
	require.NoError(t, pkgwriter.WriteResolution(dir, pkgwriter.Resolution{Input: in, Attempt: a}, x.material(), nil))
	files := packageFiles(t, dir)

	assert.Equal(t, m5evidence.ResolutionFormatIDv1, object(t, files, "manifest.json")["format"])
	att := object(t, files, "attempt.json")
	assert.Equal(t, "CICM5AttemptV1", att["kind"])
	assert.Equal(t, out.Record.ApprovalDigest, att["approval_digest"])
	assert.Equal(t, out.Record.DecisionDigest, att["decision_digest"])
	assert.Equal(t, "connection reset", att["reason"])
	assert.Equal(t, "POST", att["method"])
	assert.Equal(t, "/synthetic/things", att["path"])
	assert.Equal(t, hexOf(x.body), att["request_body_sha256"])
	assert.Equal(t, e2eScope, att["scope_id"])
	assert.Equal(t, e2eName, att["logical_target"])
	assert.Equal(t, map[string]any{"ModuleID": "mod-1"}, att["module"])
	rec := object(t, files, "record.json")
	assert.Equal(t, hexOf(files["attempt.json"]), rec["attempt_digest"])
	assert.Equal(t, hexOf(grant), rec["read_authz_digest"])
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	require.NoError(t, err)
	assert.Equal(t, rd, rec["read_interaction_digest"])
	for n, want := range map[string][]byte{"original_decision.json": x.decRaw, "original_approval.json": x.apRaw, "scs.json": x.scsRaw, "contract.json": x.raw,
		"absence.json": x.absence, "sent_body.bin": x.body, "read_authz.json": grant, "evidence.bin": ev} {
		assert.Equal(t, want, files[n], n)
	}
	assert.Equal(t, proof(t, files, [][2]string{{"attempt", "attempt.json"}, {"original_decision", "original_decision.json"}, {"original_approval", "original_approval.json"},
		{"evidence", "evidence.bin"}, {"read_authz", "read_authz.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}}), files["proof.json"])

	// without the attempt it is the format the digests alone name, with none of those files
	plain := filepath.Join(t.TempDir(), "plain")
	require.NoError(t, pkgwriter.WriteResolution(plain, pkgwriter.Resolution{Input: in}, x.material(), nil))
	pf := packageFiles(t, plain)
	assert.Equal(t, m5evidence.ResolutionFormatID, object(t, pf, "manifest.json")["format"])
	assert.NotContains(t, pf, "attempt.json")

	// an attempt that is not whole is not written
	for name, mut := range map[string]func(*pkgwriter.Attempt){
		"the original Decision is not a create's": func(p *pkgwriter.Attempt) { p.Decision = []byte(`{}`) },
		"the original Approval is none":           func(p *pkgwriter.Attempt) { p.Approval = []byte(`x`) },
		"no module grant":                         func(p *pkgwriter.Attempt) { p.Module = nil },
		"a null module grant":                     func(p *pkgwriter.Attempt) { p.Module = json.RawMessage(`null`) },
	} {
		bad := *a
		mut(&bad)
		assert.Error(t, pkgwriter.WriteResolution(filepath.Join(t.TempDir(), "x"), pkgwriter.Resolution{Input: in, Attempt: &bad}, x.material(), nil), name)
	}
	// the resolution itself must be whole, with or without an attempt
	bareM := x.material()
	bareM.History = nil
	noLedger := x.material()
	noLedger.LedgerDir = t.TempDir()
	assert.Error(t, pkgwriter.WriteResolution(filepath.Join(t.TempDir(), "m"), pkgwriter.Resolution{Input: in}, bareM, nil), "no trust bundle")
	assert.Error(t, pkgwriter.WriteResolution(filepath.Join(t.TempDir(), "l"), pkgwriter.Resolution{Input: in}, noLedger, nil), "no ledger")
	badApproval, badDecision := in, in
	badApproval.ApprovalRaw = []byte(`x`)
	badDecision.DecisionRaw = []byte(`x`)
	assert.Error(t, pkgwriter.WriteResolution(filepath.Join(t.TempDir(), "p"), pkgwriter.Resolution{Input: badApproval}, x.material(), nil), "an Approval that is none")
	assert.Error(t, pkgwriter.WriteResolution(filepath.Join(t.TempDir(), "q"), pkgwriter.Resolution{Input: badDecision}, x.material(), nil), "a Decision that is none")
	noRead := in
	noRead.Evidence = []byte(`{}`)
	assert.Error(t, pkgwriter.WriteResolution(filepath.Join(t.TempDir(), "y"), pkgwriter.Resolution{Input: noRead, Attempt: a}, x.material(), nil), "the observation names no read")
}

// The package of a write whose outcome was resolved names the host's record of the request, the resolution that established the provider's
// answer from it, and the write itself: a create by its target and the request it was handed over as, an update by the etag it was
// conditioned on and the state it was read at.
func TestAWriteResolutionPackageOfACreateAndOfAnUpdate(t *testing.T) {
	x := newWorld(t)
	out := x.uncertain(e2eName)
	ev := observation(`[{"id":"ocid1.thing.a","display-name":"` + e2eName + `"}]`)
	_, in := x.resolve(out, "EFFECTED", ev)
	rr, az := requestRecord(t), js(t, map[string]any{"g": 2})
	var hr hostsign.Record
	require.NoError(t, json.Unmarshal(rr, &hr))
	interaction, err := hostsign.RecordDigest(hr)
	require.NoError(t, err)
	base := pkgwriter.WriteResolutionPackage{Creates: true, Decision: x.decRaw, Approval: x.apRaw, SCS: x.scsRaw, Contract: x.raw, Sent: x.body, Absence: x.absence,
		Method: "POST", Path: "/synthetic/things", SerializerID: "ser-1", ExpectedPRRDigest: hexOf([]byte("e")), ActualPRRDigest: hexOf([]byte("a")),
		AuthorizedAt: x.w.Now, SignedAt: x.w.Now, RequestRecord: rr, RequestAuthz: az, ResolutionDecision: in.DecisionRaw, ResolutionApproval: in.ApprovalRaw,
		ResolutionEvidence: ev, ResolvedAt: x.w.Now}
	m := x.material()
	m.SignedAt = x.w.Now

	dir := filepath.Join(t.TempDir(), "write-resolution-create")
	require.NoError(t, pkgwriter.WriteWriteResolution(dir, base, m, nil))
	files := packageFiles(t, dir)
	rec := object(t, files, "record.json")
	assert.Equal(t, "CICM5WriteResolutionRecordV0", rec["kind"])
	assert.Equal(t, "create", rec["write"])
	assert.Equal(t, interaction, rec["interaction_digest"], "the host's own record of the request")
	assert.Equal(t, hexOf(az), rec["request_authz_digest"])
	assert.Equal(t, hexOf(ev), rec["resolution_evidence_digest"])
	assert.Equal(t, hexOf(x.body), rec["request_body_sha256"])
	assert.Equal(t, out.Record.ApprovalDigest, rec["approval_digest"])
	assert.Equal(t, out.Record.DecisionDigest, rec["decision_digest"])
	assert.Equal(t, e2eScope, rec["scope_id"])
	assert.Equal(t, e2eName, rec["logical_target"])
	assert.Equal(t, "POST", rec["method"])
	assert.Equal(t, "/synthetic/things", rec["path"])
	assert.Equal(t, "ser-1", rec["serializer_id"])
	assert.Equal(t, x.a.Digest(), rec["member_contract_digest"])
	assert.NotContains(t, rec, "if_match", "a create is conditioned on nothing")
	assert.NotContains(t, rec, "close_approval_digest", "no closing")
	assert.Contains(t, files, "absence.json")
	assert.NotContains(t, files, "observe1.json")
	assert.Equal(t, m5evidence.WriteResolutionFormatID, object(t, files, "manifest.json")["format"])
	assert.Equal(t, proof(t, files, m5evidence.WriteResolutionProof(true, false)), files["proof.json"])

	// an update: the Decision names the etag the request was conditioned on and the observed state it rests on
	y := newWorld(t)
	y.sc.SignDecision()
	upd := base
	upd.Creates = false
	upd.Decision, upd.Approval, upd.SCS = y.sc.Input.DecisionRaw, y.sc.Input.ApprovalRaw, y.sc.Input.SCSRaw
	upd.Observed, upd.Absence = y.sc.Input.ObservedRaw, nil
	updDir := filepath.Join(t.TempDir(), "write-resolution-update")
	require.NoError(t, pkgwriter.WriteWriteResolution(updDir, upd, m, nil))
	uf := packageFiles(t, updDir)
	ur := object(t, uf, "record.json")
	assert.Equal(t, "update", ur["write"])
	assert.NotEmpty(t, ur["if_match"])
	assert.NotContains(t, ur, "logical_target")
	assert.NotContains(t, uf, "absence.json")
	assert.Contains(t, uf, "observe1.json")
	assert.Equal(t, ur["if_match"], object(t, uf, "observe1.json")["etag"], "the state was read at the etag the request was conditioned on")
	assert.Equal(t, proof(t, uf, m5evidence.WriteResolutionProof(false, false)), uf["proof.json"])

	// what it will not write
	assert.ErrorIs(t, pkgwriter.WriteWriteResolution(dir, base, m, nil), pkgwriter.ErrExists)
	refused := filepath.Join(t.TempDir(), "refused")
	assert.ErrorIs(t, pkgwriter.WriteWriteResolution(refused, base, m, func(fs.FS) m5evidence.Result { return m5evidence.Result{Code: "NO"} }), pkgwriter.ErrNotVerified)
	bare := m
	bare.History = nil
	assert.Error(t, pkgwriter.WriteWriteResolution(filepath.Join(t.TempDir(), "a"), base, bare, nil), "no trust bundle")
	for name, mut := range map[string]func(*pkgwriter.WriteResolutionPackage){
		"a request record that is no record":        func(p *pkgwriter.WriteResolutionPackage) { p.RequestRecord = []byte(`x`) },
		"an Approval that is none":                  func(p *pkgwriter.WriteResolutionPackage) { p.Approval = []byte(`x`) },
		"a resolution Approval that is none":        func(p *pkgwriter.WriteResolutionPackage) { p.ResolutionApproval = []byte(`x`) },
		"a resolution Decision that is none":        func(p *pkgwriter.WriteResolutionPackage) { p.ResolutionDecision = []byte(`x`) },
		"a create whose Decision is not a create's": func(p *pkgwriter.WriteResolutionPackage) { p.Decision = []byte(`{}`) },
		"an update whose Decision is none":          func(p *pkgwriter.WriteResolutionPackage) { *p = upd; p.Decision = []byte(`{}`) },
		"a closing whose Approval is none": func(p *pkgwriter.WriteResolutionPackage) {
			*p = upd
			p.Close = &pkgwriter.WriteClosing{Approval: []byte(`x`), Decision: []byte(`x`)}
		},
		"a closing whose Decision is none": func(p *pkgwriter.WriteResolutionPackage) {
			*p = upd
			p.Close = &pkgwriter.WriteClosing{Approval: upd.Approval, Decision: []byte(`x`)}
		},
		"a closing with nothing in it": func(p *pkgwriter.WriteResolutionPackage) { *p = upd; p.Close = &pkgwriter.WriteClosing{} },
	} {
		bad := base
		mut(&bad)
		assert.Error(t, pkgwriter.WriteWriteResolution(filepath.Join(t.TempDir(), "z"), bad, m, nil), name)
	}
}
