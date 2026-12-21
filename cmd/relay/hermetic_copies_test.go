package main

import (
	"bytes"
	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// Generated once from the end-to-end tests of the same name: the same steps, run on the flow that has no module behind it
// (newHermeticDeleteFlow), so the coverage job, which has no built module, runs them too.

func TestHermeticAnExistingObjectIsAdoptedByAnAuthorisedBindingAndHeldAcrossARestart(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.d.list = vcnListing("AVAILABLE")
	code, obs := e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code, "%v", obs)
	require.Equal(t, true, obs["shown"], "%v", obs)
	evB64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(evB64)
	require.NoError(t, err)
	// an object the read does not show under the name is not shown
	code, other := e.adoptObserve("ocid1.vcn.oc1..someoneelse")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, false, other["shown"])
	sent := len(e.d.seen)

	// unauthorised: the writer key; a Decision for evidence the read is not
	body, _ := e.adoptBody(t, vcnID, ev, evB64, "writer", nil)
	code, out := e.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	body, _ = e.adoptBody(t, vcnID, []byte("another read"), evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	body, _ = e.adoptBody(t, "ocid1.vcn.oc1..someoneelse", ev, evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, http.StatusOK, code, "the read does not show this object under the name: %v", out)

	body, ad := e.adoptBody(t, vcnID, ev, evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "ADOPTED", out["state"])
	assert.Len(t, e.d.seen, sent, "an adoption sends nothing to the provider")
	pk, _ := out["package"].(map[string]any)
	require.Equal(t, true, pk["written"], "%v", pk)
	ares, afacts := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(pk["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, ares.Accepted, "%s: %s (after %v)", ares.Code, ares.Detail, ares.Checks)
	assert.Equal(t, obs["interaction_digest"], afacts.ReadInteractionDigest, "the package is tied to the host's own read")
	adoptPkgDir := pk["path"].(string)
	assert.Equal(t, string(approvalledger.StateAdopted), e.ledgerState(ad))

	checkHeld := func() {
		// repeated and conflicting: the same Approval, the same binding by a new Approval, a create of the name, an unnamed delete
		code, _ := e.post("/v1/controlled-write/adopt", body)
		assert.NotEqual(t, http.StatusOK, code)
		again, _ := e.adoptBody(t, vcnID, ev, evB64, "", nil)
		code, _ = e.post("/v1/controlled-write/adopt", again)
		assert.NotEqual(t, http.StatusOK, code)
		e.documents()
		code, _ = e.create(t, e.moduleInput(t, e.approval))
		assert.NotEqual(t, http.StatusOK, code)
		dn := e.deleteDocuments(t, "sha256:"+sha([]byte("no adoption")), func(m map[string]any) { m["binding_origin"] = approval.OriginAdopted })
		code, _ = e.deleteVCN(dn, e.deleteInput(t, vcnEtagBefore))
		assert.NotEqual(t, http.StatusOK, code, "an adoption that is not on the ledger proves no binding")
		assert.Len(t, e.d.seen, sent, "nothing reached the provider")
	}
	checkHeld()
	e.restart(t)
	assert.Equal(t, string(approvalledger.StateAdopted), e.ledgerState(ad), "the occupation survives a restart")
	checkHeld()

	// the delete that names the adoption
	e.d.writeStatus = 202
	d := e.deleteDocuments(t, ad, func(m map[string]any) { m["binding_origin"] = approval.OriginAdopted })
	code, dbody := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", dbody)
	assert.Equal(t, "REQUESTED", dbody["state"])
	e.d.list = vcnListing("TERMINATED")
	code, o3 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o3)
	aev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, aev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, 202, facts.Status)
	assert.Equal(t, string(approvalledger.StateReleased), e.ledgerState(d.approvalDigest))

	// the name and the object are free again: a new Approval binds them
	e.d.list = vcnListing("AVAILABLE")
	code, obs = e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code)
	evB64 = obs["evidence_base64"].(string)
	ev, err = base64.StdEncoding.DecodeString(evB64)
	require.NoError(t, err)
	body, _ = e.adoptBody(t, vcnID, ev, evB64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.Equal(t, http.StatusOK, code, "%v", out)
	e.fixtureOut(t, adoptPkgDir, pkg["path"].(string))
}

func TestHermeticTheObjectOfACreateIsBoundFromTheHostsReadAndSurvivesARenameAndARestart(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad := e.created(t)
	writes := func() (n int) {
		for _, r := range e.d.seen {
			if r.Method != http.MethodGet {
				n++
			}
		}
		return n
	}
	sent := writes()

	// no listing carries the marker: nothing is bound, and nothing is invented
	e.d.list = markedListing(vcnName, "sha256:"+strings.Repeat("0", 64))
	b64, _ := e.observeForBinding(t, vcnName)
	code, out := e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, false, out["bound"])
	// a caller's claim of another create is not a binding either
	code, out = e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": "sha256:" + strings.Repeat("1", 64), "evidence_base64": b64})
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	_, held := controlledWriteLedger.BoundObject(ad)
	assert.False(t, held)

	// the object was renamed at the provider; the operator's signing policy pins the names the host may read, and now holds the new one
	pol := vcnDeletePolicy()
	pol.Bindings[vcnRenamed] = cwBind
	e.write("hostsign.json", synthetic.Bytes(t, pol))
	e.restart(t)
	// the read of its current name shows it by the marker
	e.d.list = markedListing(vcnRenamed, ad)
	b64, ev := e.observeForBinding(t, vcnRenamed)
	code, out = e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["bound"])
	assert.Equal(t, controlledwrite.ObjectKey(vcnID), out["object"])
	assert.Equal(t, sent, writes(), "a binding writes nothing to the provider")
	pk, _ := out["package"].(map[string]any)
	require.Equal(t, true, pk["written"], "%v", pk)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(pk["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, ad, facts.Approval)

	checkHeld := func() {
		// bound once: the same create again, the same object adopted by an authorised Approval under the old and the new name
		code, out := e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
		for _, name := range []string{vcnName, vcnRenamed} {
			body, _ := e.adoptBody(t, vcnID, ev, b64, "", func(m map[string]any) { m["logical_target"] = name })
			code, out = e.post("/v1/controlled-write/adopt", body)
			assert.NotEqual(t, http.StatusOK, code, "the bound object is not adopted again as %s: %v", name, out)
		}
		assert.Equal(t, sent, writes())
		assert.Equal(t, controlledwrite.ObjectKey(vcnID), mustBound(t, ad))
	}
	checkHeld()
	e.restart(t)
	assert.Equal(t, string(approvalledger.StateCompleted), e.ledgerState(ad), "the create keeps its own state")
	checkHeld()

	// the ledger of the run, as the delete package shows it, names the same object
	e.d.writeStatus = 202
	d := e.deleteDocuments(t, ad, nil)
	code, dbody := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", dbody)
	e.d.list = vcnListing("TERMINATED")
	code, o3 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o3)
	aev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, aev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	dpk := out["package"].(map[string]any)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(dpk["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, dres.Accepted, "%s: %s (after %v)", dres.Code, dres.Detail, dres.Checks)
	e.bindingFixtureOut(t, ad, pk["path"].(string), dpk["path"].(string))
	// the delete package names the create the object was bound to, and the object is free again: a new Approval adopts it
	e.d.list = vcnListing("AVAILABLE")
	code, obs := e.adoptObserve(vcnID)
	require.Equal(t, http.StatusOK, code, "%v", obs)
	nb64 := obs["evidence_base64"].(string)
	nev, err := base64.StdEncoding.DecodeString(nb64)
	require.NoError(t, err)
	body, _ := e.adoptBody(t, vcnID, nev, nb64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.Equal(t, http.StatusOK, code, "the delete released the bound object: %v", out)
	// and that adoption, made after the binding ended, verifies offline: its ledger holds the bound object, the release of it and the new binding
	apk, _ := out["package"].(map[string]any)
	require.Equal(t, true, apk["written"], "%v", apk)
	ares := m5evidence.VerifyAdoptionDir(apk["path"].(string), *controlledWriteFiles.policy)
	assert.True(t, ares.Accepted, "%s: %s (after %v)", ares.Code, ares.Detail, ares.Checks)
}

func TestHermeticAnUncertainCreateResolvedAsEffectedIsBoundLikeAnyOther(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 201)
	e.d.list = markedListing(vcnName, ad)
	b64, ev := e.observeForBinding(t, vcnName)
	code, out := e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	assert.NotEqual(t, http.StatusOK, code, "an unresolved create is not bound: %v", out)
	_, held := controlledWriteLedger.BoundObject(ad)
	assert.False(t, held)
	code, out = e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	code, out = e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, controlledwrite.ObjectKey(vcnID), out["object"])
	pk, _ := out["package"].(map[string]any)
	require.Equal(t, true, pk["written"], "%v", pk)
	res, _ := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(pk["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	e.restart(t)
	assert.Equal(t, controlledwrite.ObjectKey(vcnID), mustBound(t, ad))
	body, _ := e.adoptBody(t, vcnID, ev, b64, "", nil)
	code, out = e.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
}

func TestHermeticABindingPackageThatTheEvidenceDoesNotSupportIsRefused(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad := e.created(t)
	e.d.list = markedListing(vcnName, ad)
	b64, ev := e.observeForBinding(t, vcnName)
	code, out := e.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, http.StatusOK, code, "%v", out)
	good := out["package"].(map[string]any)["path"].(string)
	pol := *controlledWriteFiles.policy
	res := m5evidence.VerifyBindingDir(good, pol)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)

	// a file of the package changed after it was written
	bad := t.TempDir() + "/p"
	copyTree(t, good, bad)
	raw, err := os.ReadFile(bad + "/record.json")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(bad+"/record.json", []byte(strings.Replace(string(raw), vcnID, "ocid1.vcn.oc1..other", 1)), 0o600))
	assert.False(t, m5evidence.VerifyBindingDir(bad, pol).Accepted, "a changed record is refused")

	// written anew with a claim the evidence does not make, or evidence that does not show one marked object
	m, err := controlledWriteFiles.material()
	require.NoError(t, err)
	dec, apr, at, err := controlledWriteFiles.keptCreateDocuments(ad)
	require.NoError(t, err)
	az, err := os.ReadFile(authzFile(controlledWriteFiles.packageDir, mustReadDigest(t, ev)))
	require.NoError(t, err)
	grants := []byte(`{"` + mustReadDigest(t, ev) + `":` + string(az) + `}`)
	m.AuthorizedAt = at
	write := func(name string, b pkgwriter.BindingPackage) error {
		return pkgwriter.WriteBinding(t.TempDir()+"/"+name, b, m, func(f fs.FS) m5evidence.Result { return m5evidence.VerifyBinding(f, pol) })
	}
	ok := pkgwriter.BindingPackage{Decision: dec, Approval: apr, Evidence: ev, ReadAuthz: grants, ResourceID: vcnID}
	assert.NoError(t, write("ok", ok))
	wrong := ok
	wrong.ResourceID = "ocid1.vcn.oc1..other"
	err = write("wrong", wrong)
	t.Log("wrong:", err)
	assert.Error(t, err, "another object than the evidence shows")
	for name, list := range map[string]string{
		"two":  `[{"id":"a","displayName":"x","freeformTags":{"cic_approval":"` + ad + `"}},{"id":"b","displayName":"y","freeformTags":{"cic_approval":"` + ad + `"}}]`,
		"none": `[{"id":"a","displayName":"x","freeformTags":{"cic_approval":"sha256:` + strings.Repeat("3", 64) + `"}}]`,
	} {
		e.d.list = list
		_, other := e.observeForBinding(t, vcnName)
		odig := mustReadDigest(t, other)
		oaz, err := os.ReadFile(authzFile(controlledWriteFiles.packageDir, odig))
		require.NoError(t, err)
		b := ok
		b.Evidence, b.ReadAuthz = other, []byte(`{"`+odig+`":`+string(oaz)+`}`)
		b.ResourceID = "a"
		err = write(name, b)
		t.Log(name, ":", err)
		assert.Error(t, err, name)
	}
	otherEffect := ok
	otherEffect.ReadAuthz = []byte(strings.Replace(string(grants), `"external-read"`, `"external-write"`, 1))
	err = write("effect", otherEffect)
	t.Log("effect:", err)
	assert.Error(t, err, "a grant of another effect than an external read")
	unauthorised := ok
	unauthorised.ReadAuthz = []byte(`{}`)
	err = write("noauth", unauthorised)
	t.Log("noauth:", err)
	assert.Error(t, err, "a read without its authority")
}

func TestHermeticAnAnswerOnlyTheHostGotIsKeptAndResolvesAfterARestart(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d, _, lost := e.uncertainByLostAnswer(t, 202)
	assert.Equal(t, 1, (*lost).sent)
	sent := len(e.d.seen)
	require.Equal(t, 2, sent, "the create and the delete reached the provider, once each")
	digest, ok := controlledWriteFiles.writeRecordOf(d.approvalDigest)
	require.True(t, ok, "the host kept its record of the delete before the controller saw anything")
	before, ok := controlledWriteFiles.heldHostWrite(digest)
	require.True(t, ok)
	require.NotNil(t, before.Status)
	assert.Equal(t, 202, *before.Status)

	// a restart: the controller, the ledger and the engine are built again; the engine's memory of the interaction is gone
	controlledWriteSenderTap = nil
	e.restart(t)
	assert.Empty(t, engineRecords(t), "the engine remembers nothing")
	assert.Len(t, e.d.seen, sent, "a restart sends nothing")
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)

	// the record is asked for again: its origin, integrity and link are what the host's authenticated retention says
	code, ev := e.requestEvidence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", ev)
	assert.Equal(t, digest, ev["record_digest"])
	rec := ev["record"].(map[string]any)
	assert.Equal(t, "DELETE", rec["method"])
	assert.EqualValues(t, 202, rec["status"])
	assert.Equal(t, d.approvalDigest, rec["intent"].(map[string]any)["approval_digest"], "linked to the Approval that authorised it")
	evBytes, err := base64.StdEncoding.DecodeString(ev["delete_request_evidence_base64"].(string))
	require.NoError(t, err)

	// resolution under an Approval of its own
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteWith(t, d, "EFFECTED", evBytes, "k"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	st, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateResolved, st, "accepted: the object is not yet shown gone, the name is held")
	e.documents()
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)

	// the absence, read by the restarted host after the request, and the closing
	e.d.list = vcnListing("TERMINATED")
	code, o := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o)
	assert.Equal(t, "ABSENT_CONFIRMED", o["class"], "%v", o["class_detail"])
	readDigest := o["interaction_digest"].(string)
	read, ok := controlledWriteFiles.heldRecord(readDigest, "external-read")
	require.True(t, ok)
	assert.Greater(t, read.Seq, before.Seq, "the numbering continues across the restart: the read is after the request")
	evAbs, err := base64.StdEncoding.DecodeString(o["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, evAbs, o["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)

	// the package verifies offline with no key: the policy names none, and no package file carries any
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Equal(t, digest, facts.InteractionDigest, "the package names the interaction the host kept")
	assert.NotEmpty(t, facts.ResolveApproval)
	key := bytes.Repeat([]byte{0x5a}, 32)
	require.NoError(t, filepath.WalkDir(pkg["path"].(string), func(p string, de os.DirEntry, err error) error {
		if err != nil || de.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		require.NoError(t, rerr)
		assert.False(t, bytes.Contains(b, key), "%s carries the log key", p)
		assert.False(t, bytes.Contains(b, []byte(strings.Repeat("Wl", 16))), "%s carries the encoded key", p)
		return nil
	}))
	st, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateReleased, st)
	assert.Len(t, e.d.seen, sent+1, "only the host's own absence read was sent after the restart")
}

func TestHermeticCreateUpdateAndDeleteAreKeptByOneMechanism(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	createApproval := body["record"].(map[string]any)["approval_digest"].(string)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body = e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	updateApproval := body["record"].(map[string]any)["approval_digest"].(string)
	e.d.writeStatus = 202
	marker := createApproval
	dd := e.deleteDocuments(t, marker, nil)
	code, body = e.deleteVCN(dd, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	wf := controlledWriteFiles
	ops := map[string]string{}
	for name, ad := range map[string]string{"create": createApproval, "update": updateApproval, "delete": dd.approvalDigest} {
		dg, ok := wf.writeRecordOf(ad)
		require.True(t, ok, name)
		r, ok := wf.heldHostWrite(dg)
		require.True(t, ok, name)
		ops[name] = r.Intent.Operation
		require.NotNil(t, r.Intent.ApprovalDigest)
		assert.Equal(t, ad, *r.Intent.ApprovalDigest, "%s: linked to its own Approval", name)
		_, err := os.Stat(recordFile(wf.packageDir, dg))
		assert.NoError(t, err, name)
		_, err = os.Stat(authzFile(wf.packageDir, dg))
		assert.NoError(t, err, name)
	}
	assert.Len(t, ops, 3)
	assert.NotEqual(t, ops["create"], ops["update"])
	assert.NotEqual(t, ops["update"], ops["delete"])
	// one entry each in the one log
	for _, ad := range []string{createApproval, updateApproval, dd.approvalDigest} {
		dg, _ := wf.writeRecordOf(ad)
		_, member, err := wf.hostlog.Member(dg)
		require.NoError(t, err)
		assert.True(t, member)
	}
	// the numbering is the host's: strictly increasing across the three writes
	var seqs []int
	for _, ad := range []string{createApproval, updateApproval, dd.approvalDigest} {
		dg, _ := wf.writeRecordOf(ad)
		r, _ := wf.heldHostWrite(dg)
		seqs = append(seqs, r.Seq)
	}
	assert.Less(t, seqs[0], seqs[1])
	assert.Less(t, seqs[1], seqs[2])
}

func TestHermeticAKeptRecordThatIsNotIntactIsNoEvidence(t *testing.T) {
	cases := map[string]func(t *testing.T, wf *writeFiles, digest, ad string){
		"a record file changed after it was kept": func(t *testing.T, wf *writeFiles, digest, ad string) {
			p := recordFile(wf.packageDir, digest)
			b, err := os.ReadFile(p)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(p, bytes.Replace(b, []byte(`"status":202`), []byte(`"status":204`), 1), 0o600))
		},
		"a record file that is gone": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.Remove(recordFile(wf.packageDir, digest)))
		},
		"an authorization that is gone": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.Remove(authzFile(wf.packageDir, digest)))
		},
		"an authorization that is not the one the entry authenticates": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.WriteFile(authzFile(wf.packageDir, digest), []byte(`{"ModuleID":"m","Operation":"delete_vcn","Effect":"external-write"}`), 0o600))
		},
		"an index that is gone": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.Remove(writeIndexFile(wf.packageDir, ad)))
		},
		"an index that names another record": func(t *testing.T, wf *writeFiles, digest, ad string) {
			require.NoError(t, os.WriteFile(writeIndexFile(wf.packageDir, ad), []byte("sha256:"+strings.Repeat("0", 64)), 0o600))
		},
	}
	for name, mut := range cases {
		e := newHermeticDeleteFlow(t)
		d, _, _ := e.uncertainByLostAnswer(t, 202)
		digest, ok := controlledWriteFiles.writeRecordOf(d.approvalDigest)
		require.True(t, ok, name)
		controlledWriteSenderTap = nil
		e.restart(t)
		mut(t, controlledWriteFiles, digest, d.approvalDigest)
		code, ev := e.requestEvidence(d.approvalDigest)
		assert.Equal(t, http.StatusNotFound, code, "%s: %v", name, ev)
		// what is not held is not known, however the judge is asked
		if !strings.Contains(name, "index") { // an index only says which record belongs to which Approval; the record itself is still held
			assert.False(t, knownHostWrite(digest), name)
		}
		st, _ := controlledWriteLedger.State(d.approvalDigest)
		assert.Equal(t, approvalledger.StateUncertain, st, name)
	}
}

func TestHermeticAHostLogThatDoesNotVerifyStopsTheRestart(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	_, _, _ = e.uncertainByLostAnswer(t, 202)
	chain := filepath.Join(controlledWriteFiles.packageDir, hostLogDir, "chain.log")
	b, err := os.ReadFile(chain)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(chain, bytes.Replace(b, []byte(`"digest":"sha256:`), []byte(`"digest":"sha256:0`), 1), 0o600))
	closeControlledWrite()
	controlledWriteSender, controlledWriteSenderTap = nil, nil
	assert.Error(t, loadControlledWrite(logrus.New(), func() time.Time { return e.w.Now }), "a chain that does not verify is not repaired")
}

func TestHermeticTheRecordOfAnotherRequestResolvesNothing(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d, _, _ := e.uncertainByLostAnswer(t, 202)
	// another delete, made under another Approval, whose record is kept too
	controlledWriteSenderTap = nil
	e.restart(t)
	digest, ok := controlledWriteFiles.writeRecordOf(d.approvalDigest)
	require.True(t, ok)
	rec, ok := controlledWriteFiles.heldHostWrite(digest)
	require.True(t, ok)
	moved := rec
	x := "sha256:" + strings.Repeat("1", 64)
	moved.Intent.ApprovalDigest = &x
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "EFFECTED", moved, "m"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
}

func TestHermeticARequestThatGotNoAnswerIsKeptAsSuchAndDecidesNothing(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.created(t)
	d := e.deleteDocuments(t, marker, nil)
	e.d.err = io.ErrUnexpectedEOF
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	sent := len(e.d.seen)
	e.d.err = nil
	e.restart(t)
	code, ev := e.requestEvidence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", ev)
	assert.Nil(t, ev["record"].(map[string]any)["status"], "no answer is claimed")
	evBytes, err := base64.StdEncoding.DecodeString(ev["delete_request_evidence_base64"].(string))
	require.NoError(t, err)
	for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteWith(t, d, outcome, evBytes, string(rune('a'+i))))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
	}
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent, "nothing was sent again")
}

func TestHermeticAnAnswerThatCannotBeKeptLeavesTheWriteUncertain(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.created(t)
	e.d.writeStatus = 202
	// the retention directory becomes unusable: a file stands where the directory of the host's records was
	hl := filepath.Join(controlledWriteFiles.packageDir, hostLogDir)
	moved := hl + ".moved"
	require.NoError(t, os.Rename(hl, moved))
	require.NoError(t, os.WriteFile(hl, []byte("x"), 0o600))
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"], "the answer was received but is not kept: it is not claimed")
	sent := len(e.d.seen)
	assert.Equal(t, 2, sent, "the delete reached the provider once")
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent, "no automatic resend, and no second Approval is accepted for the blocked object")
}

func TestHermeticAnAnswerTheOperationDoesNotPinDecidesNothing(t *testing.T) {
	for _, status := range []int{200, 404, 400} {
		e := newHermeticDeleteFlow(t)
		marker := e.created(t)
		e.d.writeStatus = status
		d := e.deleteDocuments(t, marker, nil)
		code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
		require.Equal(t, http.StatusAccepted, code, "%d: %v", status, body)
		assert.Equal(t, "UNCERTAIN", body["state"], "%d", status)
		code, ev := e.requestEvidence(d.approvalDigest)
		require.Equal(t, http.StatusOK, code, "%v", ev)
		evBytes, err := base64.StdEncoding.DecodeString(ev["delete_request_evidence_base64"].(string))
		require.NoError(t, err)
		for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
			code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteWith(t, d, outcome, evBytes, string(rune('a'+i))))
			assert.NotEqual(t, http.StatusOK, code, "%d %s: %v", status, outcome, out)
		}
		st, _ := controlledWriteLedger.State(d.approvalDigest)
		assert.Equal(t, approvalledger.StateUncertain, st, "%d", status)
	}
}

func TestHermeticAPinnedRefusalIsACompletedDeleteNotAnUncertainOne(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.created(t)
	e.d.writeStatus = 412
	d := e.deleteDocuments(t, marker, nil)
	code, body := e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	assert.Equal(t, true, body["conflict"])
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateCompleted, st)
}

func TestHermeticTheHostKeepsOnlyWhatItCanVouchFor(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.created(t)
	wf := controlledWriteFiles
	createDigest, ok := wf.writeRecordOf(marker)
	require.True(t, ok)
	rec, ok := wf.heldHostWrite(createDigest)
	require.True(t, ok)
	fresh := rec
	fresh.Seq = 500
	freshDigest, err := hostsign.RecordDigest(fresh)
	require.NoError(t, err)
	assert.Error(t, wf.keepRecord(fresh, freshDigest, nil), "no authorization, no record")
	_, member, err := wf.hostlog.Member(freshDigest)
	require.NoError(t, err)
	assert.False(t, member, "and no entry")
	other := fresh
	other.Method = "PUT"
	assert.Error(t, wf.keepRecord(other, freshDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: rec.Intent.Operation, Effect: cabinet.EffectExternalWrite}), "not the record the digest names")
	_, member, err = wf.hostlog.Member(freshDigest)
	require.NoError(t, err)
	assert.False(t, member, "and no entry")
	linkless := rec
	linkless.Intent.ApprovalDigest, linkless.Intent.DecisionDigest = nil, nil
	assert.Error(t, keepWrite(withWriteGrant(context.Background(), &cabinet.OperationGrant{ModuleID: "m", Operation: rec.Intent.Operation, Effect: cabinet.EffectExternalWrite}), linkless),
		"a write without its link is not kept")
	assert.Error(t, keepWrite(context.Background(), rec), "a write is kept only under the authorization of the route")
	bad := rec
	bad.Intent.ApprovalDigest = ptr("not-a-digest")
	assert.Error(t, keepWrite(withWriteGrant(context.Background(), &cabinet.OperationGrant{ModuleID: "m", Operation: rec.Intent.Operation, Effect: cabinet.EffectExternalWrite}), bad))
	// a record kept as a read is not a write, and a write's record under another operation's grant is neither
	rd := hostsign.Record{InteractionID: "i-x", Seq: 99, Decision: "allowed", Method: "GET", Host: "h", PathSHA256: createDigest, PolicyDigest: createDigest, ProfileDigest: createDigest,
		SigningProfileDigest: createDigest, Intent: hostsign.RecordIntent{Operation: "list_vcns", ResourceID: "r", BindingDigest: createDigest}}
	rdDigest, err := hostsign.RecordDigest(rd)
	require.NoError(t, err)
	require.NoError(t, wf.keepRecord(rd, rdDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: "list_vcns", Effect: cabinet.EffectExternalRead}))
	_, isWrite := wf.heldHostWrite(rdDigest)
	assert.False(t, isWrite, "a read is not a write")
	_, isRead := wf.heldRecord(rdDigest, cabinet.EffectExternalRead)
	assert.True(t, isRead)
	wr := rd
	wr.Seq, wr.Method = 100, "DELETE"
	wrDigest, err := hostsign.RecordDigest(wr)
	require.NoError(t, err)
	require.NoError(t, wf.keepRecord(wr, wrDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: "another_operation", Effect: cabinet.EffectExternalWrite}))
	_, held := wf.heldHostWrite(wrDigest)
	assert.False(t, held, "the grant is for another operation than the record names")
	// keeping the same record again is no second entry
	require.NoError(t, wf.keepRecord(rd, rdDigest, &cabinet.OperationGrant{ModuleID: "m", Operation: "list_vcns", Effect: cabinet.EffectExternalRead}))
}

func TestHermeticACreateTheProviderRefusedIsResolvedNotEffectedFromTheKeptRecord(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 409)
	sent := len(e.d.seen)
	require.Equal(t, 1, sent)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "NOT_EFFECTED", out["outcome"])
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))
	assert.Len(t, e.d.seen, sent, "the resolution sends nothing")
	// the refused create left nothing: the same name can be created again
	e.d.writeStatus = 0
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
}

func TestHermeticACreateTheProviderAcceptedOrAnsweredUnpinnedStaysUncertain(t *testing.T) {
	for _, status := range []int{201, 422, 404} {
		e := newHermeticDeleteFlow(t)
		ad, dd, target := e.uncertainCreate(t, status)
		ev := e.keptEvidence(t, ad)
		for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
			code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, outcome, ev, string(rune('a'+i))))
			assert.NotEqual(t, http.StatusOK, code, "%d %s: %v", status, outcome, out)
		}
		assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad), "%d", status)
	}
}

func TestHermeticAnAcceptedUpdateIsResolvedButItsObjectStaysHeld(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 200)
	sent := len(e.d.seen)
	require.Equal(t, 2, sent, "the create and the update reached the provider once each")
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["held"])
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))
	for round := 0; round < 2; round++ {
		u2 := e.updateDocuments(t, renameChange("another-name"))
		code, body := e.update(u2, e.updateInput(t, "another-name"))
		assert.NotEqual(t, http.StatusOK, code, "round %d: %v", round, body)
		assert.Equal(t, "TARGET_OCCUPIED", errCode(body), "%v", body)
		marker := e.approval
		dd2 := e.deleteDocuments(t, marker, nil)
		code, body = e.deleteVCN(dd2, e.deleteInput(t, vcnEtagBefore))
		assert.NotEqual(t, http.StatusOK, code, "round %d: %v", round, body)
		assert.Len(t, e.d.seen, sent, "round %d: nothing more reached the provider", round)
		e.restart(t) // the hold is the ledger's, not the process's
	}
}

func TestHermeticARefusedUpdateIsResolvedAndTheObjectIsFreed(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target, _ := e.uncertainUpdate(t, 412)
	ev := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Nil(t, out["held"])
	e.d.writeStatus = 200
	u2 := e.updateDocuments(t, renameChange("another-name"))
	code, body := e.update(u2, e.updateInput(t, "another-name"))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
}

func TestHermeticAnUpdateResolutionFollowsThePinnedAnswerOnly(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		outcomes []string
	}{
		{"accepted is not refused", 200, []string{"NOT_EFFECTED"}},
		{"refused is not accepted", 412, []string{"EFFECTED"}},
		{"an unpinned answer decides nothing", 404, []string{"EFFECTED", "NOT_EFFECTED"}},
		{"a 2xx the operation does not pin decides nothing", 202, []string{"EFFECTED", "NOT_EFFECTED"}},
	}
	for _, c := range cases {
		e := newHermeticDeleteFlow(t)
		ad, dd, target, _ := e.uncertainUpdate(t, c.status)
		ev := e.keptEvidence(t, ad)
		for i, outcome := range c.outcomes {
			code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, outcome, ev, string(rune('a'+i))))
			assert.NotEqual(t, http.StatusOK, code, "%s %s: %v", c.name, outcome, out)
			assert.Equal(t, "RESOLUTION_EVIDENCE_REJECTED", errCode(out), "%s: %v", c.name, out)
		}
		assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad), c.name)
	}
}

func TestHermeticTheRecordOfAnotherWriteIsNoEvidenceOfThisUpdate(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.created(t)
	e.d.writeStatus = 200
	losingTheAnswers(t)
	e.restart(t)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	e.restart(t)
	other := e.keptEvidence(t, marker) // the create's record
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, pd.TargetString(), "EFFECTED", other, "a"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad))
}

func TestHermeticAnUpdateThatGotNoAnswerStaysUncertainAndIsNotSentAgain(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.created(t)
	e.d.err = io.ErrUnexpectedEOF
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	sent := len(e.d.seen)
	e.d.err = nil
	e.restart(t)
	ev := e.keptEvidence(t, ad)
	for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, pd.TargetString(), outcome, ev, string(rune('a'+i))))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
	}
	assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad))
	assert.Len(t, e.d.seen, sent)
}

func TestHermeticAnEffectedCreateIsStillShownByTheMarkerNotTheAnswer(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, dd, target := e.uncertainCreate(t, 201)
	// the record of the accepted request is not the marker: refused as evidence of an effected create
	rec := e.keptEvidence(t, ad)
	code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", rec, "a"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	// a listing without the marker is not enough, and one that carries it is
	e.d.list = `[{"id":"` + vcnID + `","displayName":"` + vcnName + `","freeformTags":{"cic_approval":"sha256:` + strings.Repeat("0", 64) + `"}}]`
	code, obs := e.post("/v1/controlled-write/observe", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": vcnName})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	ev, err := base64.StdEncoding.DecodeString(obs["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "b"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	e.d.list = `[{"id":"` + vcnID + `","displayName":"` + vcnName + `","freeformTags":{"cic_approval":"` + ad + `"}}]`
	code, obs = e.post("/v1/controlled-write/observe", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": vcnName})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	ev, err = base64.StdEncoding.DecodeString(obs["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "c"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), e.ledgerState(ad))
}

func TestHermeticTheRequestPinsAreCheckedAtStart(t *testing.T) {
	ok := map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{412}}
	bad := map[string][]byte{}
	mk := func(name string, v any) { bad[name] = synthetic.Bytes(t, v) }
	mk("create empty", map[string]any{"create": map[string]any{"accepted_statuses": []int{}, "refused_statuses": []int{409}}, "update": ok})
	mk("update overlap", map[string]any{"create": ok, "update": map[string]any{"accepted_statuses": []int{200, 412}, "refused_statuses": []int{412}}})
	mk("update unsorted", map[string]any{"create": ok, "update": map[string]any{"accepted_statuses": []int{204, 200}, "refused_statuses": []int{412}}})
	mk("update out of range", map[string]any{"create": ok, "update": map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{99}}})
	mk("unknown member", map[string]any{"create": ok, "update": ok, "delete": ok})
	mk("update missing", map[string]any{"create": ok})
	e := newHermeticDeleteFlow(t)
	for name, raw := range bad {
		e.write("bad-pins.json", raw)
		t.Setenv(controlledWriteRequestPinsEnv, filepath.Join(e.dir, "bad-pins.json"))
		closeControlledWrite()
		controlledWriteSender = nil
		assert.Error(t, loadControlledWrite(logrus.New(), func() time.Time { return e.w.Now }), name)
	}
}

func TestHermeticWithoutThePinsAnUncertainUpdateCannotBeResolved(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	t.Setenv(controlledWriteRequestPinsEnv, "")
	e.created(t)
	e.d.writeStatus = 200
	losingTheAnswers(t)
	e.restart(t)
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	pd, err := approval.ParseDecision(u.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	e.restart(t)
	ev := e.keptEvidence(t, ad)
	for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		code, out := e.post("/v1/controlled-write/resolve", e.resolveWriteBody(t, ad, dd, pd.TargetString(), outcome, ev, string(rune('a'+i))))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
	}
	assert.Equal(t, string(approvalledger.StateUncertain), e.ledgerState(ad))
}

func TestHermeticARefusedCreateHasAPackageThatVerifiesOffline(t *testing.T) {
	e := newHermeticDeleteFlow(t)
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

func TestHermeticTheClosedPackageRefusesWhatItDoesNotShow(t *testing.T) {
	e := newHermeticDeleteFlow(t)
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

func TestHermeticARealRunProducesThePackageAndTheRecordsTheArtifactCarries(t *testing.T) {
	e := newHermeticDeleteFlow(t)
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

func TestHermeticAnUncertainUpdateBlocksADeleteOnTheEngine(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.created(t)
	e.d.err = io.ErrUnexpectedEOF
	u := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(u, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	e.d.err = nil
	e.restart(t)
	sent := len(e.d.seen)
	d := e.deleteDocuments(t, marker, nil)
	code, body = e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Len(t, e.d.seen, sent)
}

func TestHermeticADeleteIsNotTakenOnTheCallersRequestOrWithoutATarget(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	marker := e.created(t)
	d := e.deleteDocuments(t, marker, nil)
	sent := len(e.d.seen)
	code, body := e.post("/v1/controlled-write/delete", map[string]any{"module_id": e.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "request": map[string]any{"method": "DELETE"}, "module_input": e.deleteInput(t, vcnEtagBefore)})
	assert.Equal(t, http.StatusBadRequest, code, "%v", body)
	assert.Equal(t, "REQUEST_NOT_ACCEPTED", errCode(body))
	// without module input there is no proposal
	code, _ = e.post("/v1/controlled-write/delete", map[string]any{"module_id": e.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval), "observed": json.RawMessage(d.observed)})
	assert.NotEqual(t, http.StatusOK, code)
	// another resource than the Decision's
	other := e.deleteDocuments(t, marker, func(m map[string]any) { m["resource_id"] = "ocid1.vcn.oc1..other" })
	code, body = e.deleteVCN(other, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Len(t, e.d.seen, sent)
	// with no delete target document the route says so
	t.Setenv(controlledWriteDeleteTargetEnv, "")
	e.restart(t)
	code, body = e.deleteVCN(d, e.deleteInput(t, vcnEtagBefore))
	assert.Equal(t, http.StatusUnprocessableEntity, code, "%v", body)
	assert.Equal(t, "DELETE_NOT_CONFIGURED", errCode(body))
}

func TestHermeticAnUncertainDeleteTheRecordDoesNotDecideStaysBlocked(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d, rec, marker := e.uncertainDeleteOf(t, 503)
	require.NotNil(t, rec.Status)
	require.Equal(t, 503, *rec.Status)
	for i, outcome := range []string{"EFFECTED", "NOT_EFFECTED"} {
		code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, outcome, rec, string(rune('a'+i))))
		assert.NotEqual(t, http.StatusOK, code, "%v", out)
		assert.Equal(t, "RESOLUTION_EVIDENCE_REJECTED", errCode(out), "%v", out)
	}
	// a listing that shows the object gone is not what the Decision rests on: the judge reads no listing at all
	e.d.list = vcnListing("TERMINATED")
	code, out := e.absence(d.approvalDigest)
	assert.Equal(t, http.StatusConflict, code, "%v", out)
	assert.Equal(t, "DELETE_NOT_REQUESTED", errCode(out))
	st, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st)
	sent := len(e.d.seen)
	d2 := e.deleteDocuments(t, marker, nil)
	code, _ = e.deleteVCN(d2, e.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, sent, "nothing more was sent")
}

func TestHermeticAnUncertainDeleteAfterARestartHasNoRecordToRestOn(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d, rec, _ := e.uncertainDeleteOf(t, 503)
	e.restart(t)
	// the same record, presented as evidence, is not the host's own after the restart
	rec2 := rec
	st := 202
	rec2.Status = &st
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "EFFECTED", rec2, "r"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	st2, _ := controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateUncertain, st2)
}

func TestHermeticAnUncertainDeleteResolvedAsAcceptedIsClosedAndVerified(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d, rec, _ := e.uncertainDeleteOf(t, 503)
	acc := rec
	st := 202
	acc.Status = &st
	accDigest, err := hostsign.RecordDigest(acc)
	require.NoError(t, err)
	prevHostWriteRecord := hostWriteRecord
	hostWriteRecord = func(digest string) (hostsign.Record, bool) {
		if digest == accDigest {
			return acc, true
		}
		return hostsign.Record{}, false
	}
	t.Cleanup(func() { hostWriteRecord = prevHostWriteRecord })
	// the evidence of another request, and the record of this one with another outcome stated, resolve nothing
	other := acc
	other.Intent.ResourceID = "ocid1.vcn.other"
	code, out := e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "EFFECTED", other, "o"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	code, out = e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "NOT_EFFECTED", acc, "n"))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	stl, _ := controlledWriteLedger.State(d.approvalDigest)
	require.Equal(t, approvalledger.StateUncertain, stl)
	// before the resolution there is no absence to observe
	code, out = e.absence(d.approvalDigest)
	assert.Equal(t, http.StatusConflict, code, "%v", out)

	code, out = e.post("/v1/controlled-write/resolve", e.resolveDeleteBody(t, d, "EFFECTED", acc, "e"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, true, out["resolved"])
	assert.Nil(t, out["resolution_record_error"])
	stl, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateResolved, stl)
	// accepted is not gone: the name is held, and the object still blocks every operation
	e.documents()
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)
	// a closing on a listing that still shows it, and then on the host's own read of its absence
	e.d.list = vcnListing("AVAILABLE")
	code, o1 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o1)
	assert.Equal(t, "PRESENT", o1["class"])
	ev1, err := base64.StdEncoding.DecodeString(o1["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, ev1, o1["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	e.d.list = vcnListing("TERMINATED")
	code, o3 := e.absence(d.approvalDigest)
	require.Equal(t, http.StatusOK, code, "%v", o3)
	assert.Equal(t, "ABSENT_CONFIRMED", o3["class"])
	ev, err := base64.StdEncoding.DecodeString(o3["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = e.post("/v1/controlled-write/close", e.closing(t, d, ev, o3["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.Contains(t, res.Checks, "resolution")
	assert.NotEmpty(t, facts.ResolveApproval)
	assert.NotEqual(t, facts.ResolveApproval, facts.ReleaseApproval)
	stl, _ = controlledWriteLedger.State(d.approvalDigest)
	assert.Equal(t, approvalledger.StateReleased, stl)
}

func TestHermeticAVCNCreateIsSignedAndSentAsTheHostDerivedIt(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.documents()
	code, body := e.create(t, e.moduleInput(t, e.approval))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	require.Len(t, e.d.seen, 1, "one request reached the transport")
	got := e.d.seen[0]
	pkg := body["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	derived, err := os.ReadFile(pkg["path"].(string) + "/sent_body.bin")
	require.NoError(t, err)

	assert.Equal(t, "POST", got.Method)
	assert.Equal(t, "/20160918/vcns", got.URL.Path)
	assert.Equal(t, cwHost, got.URL.Host)
	assert.Equal(t, string(derived), e.d.bodies[0], "the bytes sent are the bytes the host derived")
	assert.Contains(t, e.d.bodies[0], `"cic_approval":"`+e.approval+`"`)
	assert.Empty(t, got.Header.Get("If-Match"), "a create is conditional on nothing")
	// what the key was asked to sign names the same request
	require.Len(t, e.sg.signed, 1)
	s := e.sg.signed[0]
	assert.Contains(t, s, "(request-target): post /20160918/vcns")
	assert.Contains(t, s, "host: "+cwHost)
	sum := sha256.Sum256(derived)
	assert.Contains(t, s, "x-content-sha256: "+base64.StdEncoding.EncodeToString(sum[:]), "the signature covers the derived body")
	assert.Contains(t, got.Header.Get("Authorization"), `headers="(request-target) host date x-content-sha256 content-type content-length"`)

	// the package names the host's own record of exactly this send
	recs := engineRecords(t)
	require.Len(t, recs, 1)
	dg, err := hostsign.RecordDigest(recs[0])
	require.NoError(t, err)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, dg, facts.InteractionDigest)
	assert.Equal(t, "POST", recs[0].Method)
	assert.Equal(t, cwHost, recs[0].Host)
	assert.Equal(t, sha([]byte("/20160918/vcns")), strings.TrimPrefix(recs[0].PathSHA256, "sha256:"))
	require.NotNil(t, recs[0].RequestBodySHA256)
	assert.Equal(t, sha(derived), strings.TrimPrefix(*recs[0].RequestBodySHA256, "sha256:"))
	assert.Equal(t, 201, facts.Status)

	// the consumed Approval is not executed again
	code, _ = e.create(t, e.moduleInput(t, e.approval))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, 1)
	assert.Len(t, engineRecords(t), 1)
}

func TestHermeticAVCNUpdateIsSignedAndSentAsTheHostDerivedIt(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	require.Len(t, e.d.seen, 1)
	got := e.d.seen[0]
	assert.Equal(t, "PUT", got.Method)
	assert.Equal(t, "/20160918/vcns/"+vcnID, got.URL.Path)
	assert.Equal(t, vcnEtagBefore, got.Header.Get("If-Match"), "the etag the Decision names, nothing else")
	assert.JSONEq(t, `{"displayName":"renamed-vcn"}`, e.d.bodies[0])
	require.Len(t, e.sg.signed, 1)
	s := e.sg.signed[0]
	assert.Contains(t, s, "(request-target): put /20160918/vcns/"+vcnID)
	sum := sha256.Sum256([]byte(e.d.bodies[0]))
	assert.Contains(t, s, "x-content-sha256: "+base64.StdEncoding.EncodeToString(sum[:]))
	// measured, and an acceptance point: the signing profile does not cover If-Match, so the condition is the host's to keep, not the signature's
	assert.NotContains(t, strings.ToLower(s), "if-match")
	assert.NotContains(t, got.Header.Get("Authorization"), "if-match")

	rec := body["record"].(map[string]any)
	recs := engineRecords(t)
	require.Len(t, recs, 1)
	dg, err := hostsign.RecordDigest(recs[0])
	require.NoError(t, err)
	assert.Equal(t, dg, rec["interaction_digest"], "the controller's proof record names the engine's record")

	// the state after is the host's own read of the object after the write
	after, afterEtag := e.hostReadAfter(t, afterProviderBody(vcnRenamed), "etag-after-1")
	code, ev := e.evidence(rec["approval_digest"].(string), after, afterEtag)
	require.Equal(t, http.StatusOK, code, "%v", ev)
	pkg := ev["package"].(map[string]any)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindUpdate, os.DirFS(pkg["path"].(string)), *controlledWriteFiles.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	assert.Equal(t, dg, facts.InteractionDigest, "the package is tied to the host's record of this send")

	// a second execution of the same Approval reaches nothing: the write and the host's read after it are all the provider saw
	code, _ = e.update(d, e.updateInput(t, vcnRenamed))
	assert.NotEqual(t, http.StatusOK, code)
	assert.Len(t, e.d.seen, 2)
	assert.Len(t, engineRecords(t), 2)
}

func TestHermeticAnUpdateAgainstAnotherStateReachesNeitherTheKeyNorTheTransport(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	// the module's If-Match is another etag than the Decision's
	code, body := e.update(d, e.updateInputRev(t, vcnRenamed, "etag-moved-on"))
	assert.NotEqual(t, http.StatusOK, code, "%v", body)
	assert.Empty(t, e.d.seen)
	assert.Empty(t, e.sg.signed)
	// positive control: with the Decision's etag the same documents go through
	code, body = e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	assert.Len(t, e.d.seen, 1)
	assert.Len(t, e.sg.signed, 1, "only the positive control used the key")
}

func TestHermeticALostAnswerBlocksTheObjectAcrossARestart(t *testing.T) {
	t.Run("update", func(t *testing.T) {
		e := newHermeticDeleteFlow(t)
		e.d.err = io.ErrUnexpectedEOF
		d := e.updateDocuments(t, renameChange(vcnRenamed))
		code, body := e.update(d, e.updateInput(t, vcnRenamed))
		assert.Equal(t, http.StatusAccepted, code, "%v", body)
		assert.Equal(t, "UNCERTAIN", body["state"])
		require.Len(t, e.d.seen, 1)
		ad := body["record"].(map[string]any)["approval_digest"].(string)
		att := body["attempt"].(map[string]any)
		require.Equal(t, true, att["written"], "%v", att)
		e.d.err = nil
		e.restart(t)
		st, _ := controlledWriteLedger.State(ad)
		assert.Equal(t, approvalledger.StateUncertain, st, "the ledger remembers across the restart")
		// the same Approval
		code, _ = e.update(d, e.updateInput(t, vcnRenamed))
		assert.NotEqual(t, http.StatusOK, code)
		// another Approval for the same object
		d2 := e.updateDocuments(t, renameChange("another-rename"))
		code, body = e.update(d2, e.updateInput(t, "another-rename"))
		assert.NotEqual(t, http.StatusOK, code, "%v", body)
		assert.Len(t, e.d.seen, 1, "nothing more was sent")
		assert.Len(t, e.sg.signed, 1, "and the key was not used again")
		// an uncertain update has no package
		code, ev := e.evidence(ad, e.afterTheUpdate(t), "etag-after")
		assert.Equal(t, http.StatusConflict, code, "%v", ev)
	})
	t.Run("create", func(t *testing.T) {
		e := newHermeticDeleteFlow(t)
		e.d.err = io.ErrUnexpectedEOF
		e.documents()
		input := e.moduleInput(t, e.approval)
		code, body := e.create(t, input)
		assert.Equal(t, http.StatusAccepted, code, "%v", body)
		assert.Equal(t, "UNCERTAIN", body["state"])
		e.d.err = nil
		e.restart(t)
		code, _ = e.create(t, input)
		assert.NotEqual(t, http.StatusOK, code)
		assert.Len(t, e.d.seen, 1)
		assert.Len(t, e.sg.signed, 1)
	})
}

func TestHermeticTheEngineRefusesWhatTheOperatorsPolicyDoesNotName(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	pol := vcnEnginePolicy()
	delete(pol.Operations, "update_vcn")
	require.NoError(t, e.useTheEnginePolicy(e.d, e.sg, "oci/controlled-write", true, pol, "/20160918", vcnCompartment))
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	assert.Equal(t, "REFUSED", body["state"], "the engine's refusal before the transport is a refusal, not an uncertain write")
	assert.Equal(t, "POLICY_TARGET", body["reason"])
	assert.Empty(t, e.d.seen, "an operation the policy does not name reaches no transport")
	assert.Empty(t, e.sg.signed)
}

func TestHermeticAnAttemptRecordThatNamesAnotherApprovalIsNotUsed(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	require.Equal(t, http.StatusOK, code, "%v", body)
	ad := body["record"].(map[string]any)["approval_digest"].(string)
	p := body["attempt"].(map[string]any)["path"].(string) + "/attempt.json"
	raw, err := os.ReadFile(p)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	doc["record"].(map[string]any)["approval_digest"] = "sha256:" + strings.Repeat("0", 64)
	forged, _ := json.Marshal(doc)
	require.NoError(t, os.WriteFile(p, forged, 0o600))
	after := vcnBefore()
	after["name"] = vcnRenamed
	code, ev := e.evidence(ad, after, "etag-after-1")
	assert.Equal(t, http.StatusConflict, code, "%v", ev)
	assert.Equal(t, "ATTEMPT_EVIDENCE_MISSING", errCode(ev))
}

func TestHermeticADenialAfterTheTransportWasReachedIsStillUncertain(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	e.d.err = hostsign.ErrEgressBlockedAddr
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	code, body := e.update(d, e.updateInput(t, vcnRenamed))
	assert.Equal(t, http.StatusAccepted, code, "%v", body)
	assert.Equal(t, "UNCERTAIN", body["state"])
	require.Len(t, e.d.seen, 1)
	e.d.err = nil
	d2 := e.updateDocuments(t, renameChange("another-rename"))
	code, _ = e.update(d2, e.updateInput(t, "another-rename"))
	assert.NotEqual(t, http.StatusOK, code, "the object stays blocked")
	assert.Len(t, e.d.seen, 1)
}

// The host reads the object itself and answers its projection with its origin: the identifier, the binding, the revision from the
// recorded headers of the same read, the digest of the projection by the contract; the record is kept, a read of another object, one
// without a revision and one outside the scope are refused, and an update is refused when no read of the host produced its projection.
func TestHermeticTheHostObservedProjectionHasOneVerifiableOrigin(t *testing.T) {
	e := observedFlowOn(t, newHermeticVCNUpdateFlow(t))
	e.d.list, e.d.getETag = vcnObject(vcnID, "dev"), "etag-1"
	ask := func(resource, scope string) (int, map[string]any) {
		return e.post("/v1/controlled-write/observed", map[string]any{"module_id": e.o.mod.ID(), "resource_id": resource, "scope_id": scope})
	}
	code, out := ask(vcnID, vcnCompartment)
	require.Equal(t, http.StatusOK, code, "%v", out)
	rec := out["record"].(map[string]any)
	want, err := realizationrel.ObservedDigest(map[string]any{"compartment": vcnCompartment, "name": vcnName, "cidr": []any{"10.0.0.0/16"}, "tags.env": "dev", "tags.team": "net"})
	require.NoError(t, err)
	assert.Equal(t, want, rec["observed_digest"], "the digest is the contract's projection of the provider's answer")
	assert.Equal(t, "etag-1", rec["revision"], "the revision is the entity tag the record of the read binds")
	assert.Equal(t, vcnID, rec["resource_id"])
	assert.Equal(t, cwBind, rec["binding_digest"])
	assert.NotEmpty(t, rec["interaction_digest"])
	kept, err := controlledWriteFiles.hostObservedFor(want)
	require.NoError(t, err)
	assert.Len(t, kept, 1, "the projection's record is kept")
	assert.Len(t, engineRecords(t), 1, "one read reached the provider")

	e.d.list = vcnObject("ocid1.vcn.oc1..someoneelse", "dev")
	code, out = ask(vcnID, vcnCompartment)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "an answer for another object is not this object's state: %v", out)
	e.d.list, e.d.getETag = vcnObject(vcnID, "dev"), ""
	code, out = ask(vcnID, vcnCompartment)
	assert.Equal(t, http.StatusBadGateway, code, "a read without a revision is not a basis for a conditional update: %v", out)
	code, out = ask(vcnID, "ocid1.compartment.oc1..other")
	assert.Equal(t, http.StatusForbidden, code, "%v", out)

	// the gate: a projection no read of the host produced is refused, one it produced for another revision or binding as well
	decision := func(observeDigest, etag, binding string) []byte {
		return synthetic.Bytes(t, map[string]any{"kind": approval.KindDecision, "scs_digest": cwBind, "observe_digest": observeDigest, "etag": etag,
			"target":                 map[string]any{"operation": "update_vcn", "resource_id": vcnID, "binding_digest": binding},
			"member_contract_digest": e.contract.Digest(), "derivation_id": realizationrel.DerivationID,
			"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": e.w.Current.Version})
	}
	code2, _ := controlledWriteFiles.requireHostObserved(decision(want, "etag-1", cwBind))
	assert.Equal(t, "", code2, "the projection, the object, the binding, the revision and the contract are the host's")
	for name, d := range map[string][]byte{
		"another revision": decision(want, "etag-2", cwBind), "another binding": decision(want, "etag-1", "sha256:"+"7777777777777777777777777777777777777777777777777777777777777777"),
		"a projection nobody read": decision("sha256:6666666666666666666666666666666666666666666666666666666666666666", "etag-1", cwBind)} {
		c, _ := controlledWriteFiles.requireHostObserved(d)
		assert.NotEqual(t, "", c, name)
	}
	t.Setenv(controlledWriteHostObservedEnv, "required")
	d := e.updateDocuments(t, renameChange(vcnRenamed))
	before := len(engineRecords(t))
	code, out = e.update(d, e.updateInput(t, vcnRenamed))
	assert.Equal(t, http.StatusUnprocessableEntity, code, "an update on a hand-built observed state is refused: %v", out)
	assert.Equal(t, before, len(engineRecords(t)), "nothing was sent")
	_, err = os.Stat(filepath.Join(controlledWriteFiles.packageDir, observedDirName))
	assert.NoError(t, err)
}
