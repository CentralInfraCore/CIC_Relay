package main

import (
	"encoding/base64"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// observeForBinding reads the listing of the scope under a name and returns the evidence of that read.
func (e *engineFlow) observeForBinding(t *testing.T, name string) (string, []byte) {
	t.Helper()
	code, obs := e.post("/v1/controlled-write/observe", map[string]any{"module_id": e.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": name})
	require.Equal(t, http.StatusOK, code, "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	return b64, ev
}

// markedListing is a provider listing of one object that carries the marker of a create, under a name.
func markedListing(name, marker string) string {
	return `[{"id":"` + vcnID + `","displayName":"` + name + `","lifecycleState":"AVAILABLE","freeformTags":{"cic_approval":"` + marker + `"}}]`
}

// The object a create made is identified from the host's own read, not from the caller: the binding is of the object that carries the
// create's marker, under whatever name it has now (a rename does not change it), the same object cannot then be adopted under another name,
// a read that does not show it binds nothing, the binding is held across a restart and shown offline, and the delete that ends it frees it.
func TestTheObjectOfACreateIsBoundFromTheHostsReadAndSurvivesARenameAndARestart(t *testing.T) {
	e := newEngineDeleteFlow(t)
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

// mustBound returns the object the ledger holds for a create.
func mustBound(t *testing.T, ad string) string {
	t.Helper()
	o, ok := controlledWriteLedger.BoundObject(ad)
	require.True(t, ok)
	return o
}

// A create that was UNCERTAIN and is resolved as effected has the same object binding as one that was not: the binding is refused while it is
// unresolved, and once resolved the same read binds the same object, the same package verifies, and the name stays held across a restart.
func TestAnUncertainCreateResolvedAsEffectedIsBoundLikeAnyOther(t *testing.T) {
	e := newEngineDeleteFlow(t)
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

// The offline verifier does not take the host's word for the identity: a package that claims another object than the evidence shows, evidence in
// which two objects carry the marker or none does, or a read the host was not authorised to make, is refused.
func TestABindingPackageThatTheEvidenceDoesNotSupportIsRefused(t *testing.T) {
	e := newEngineDeleteFlow(t)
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

// mustReadDigest is the interaction digest of the read an evidence document carries.
func mustReadDigest(t *testing.T, ev []byte) string {
	t.Helper()
	d, err := resolutionjudge.ReadInteractionDigest(ev)
	require.NoError(t, err)
	return d
}

// bindingFixtureOut writes the create package, the binding package, the package of the delete that ended it, the host's interaction records of the
// run and the operator's policy to CIC_E3_FIXTURE_OUT, for the o1verify measurement. Nothing is written without it.
func (e *engineFlow) bindingFixtureOut(t *testing.T, createApproval, bindDir, deleteDir string) {
	t.Helper()
	out := os.Getenv("CIC_E3_FIXTURE_OUT")
	if out == "" {
		return
	}
	e.fixtureOut(t, bindDir, deleteDir)
	// fixtureOut wrote the first package under adoption; this fixture names it for what it is
	require.NoError(t, os.Rename(filepath.Join(out, "adoption"), filepath.Join(out, "binding")))
	copyTree(t, filepath.Join(controlledWriteFiles.packageDir, dirName(m5evidence.KindCreate, createApproval)), filepath.Join(out, "create"))
}
