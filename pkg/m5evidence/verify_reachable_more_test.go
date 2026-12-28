// Reachable behaviour that no other test pinned: found by killing mutants that survived the CIR-01 full rounds
// (docs/research/cir-01/p1a-evidence/objqueue/eqrev2).
package m5evidence_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/releaseadmission"
	"centralrelay/pkg/resolutionjudge"
)

// TestAdoptionRolesSorted: the roles of an adoption's facts are in member order, every time, whatever the map order of the
// signed expected_relations.
func TestAdoptionRolesSorted(t *testing.T) {
	d := newDeleteWorld(t)
	rel := map[string]any{}
	var want []m5evidence.Role
	for _, m := range []string{"aId", "bId", "cId", "dId", "eId", "fId", "gId"} {
		tok := "cic-ref:" + e2eScope + ":" + m
		rel[m] = tok
		want = append(want, m5evidence.Role{Member: m, Token: tok})
	}
	sort.Slice(want, func(i, j int) bool { return want[i].Member < want[j].Member })
	files := d.adoptionFiles(adoptedItem, func(m map[string]any) { m["expected_relations"] = rel })
	for i := 0; i < 30; i++ {
		res, f := m5evidence.VerifyFacts(m5evidence.KindAdoption, mapFS(files), d.policy())
		require.True(t, res.Accepted, res.Detail)
		require.Equal(t, want, f.Roles)
	}
}

// eqDeleteLedger is the adopted delete good of d with its ledger rewritten: prefix replaces the adoption entry (the first), and the
// delete's own reservation names creator.
func eqDeleteLedger(t *testing.T, good map[string][]byte, prefix func(adopt map[string]any) []map[string]any, creator string) map[string][]byte {
	files := copyFiles(good)
	relinkLedger(t, files, func(lines []map[string]any) []map[string]any {
		out := prefix(lines[0])
		for _, m := range lines[1:] {
			if m["state"] == "RESERVED" && creator != "" {
				m["creator"] = creator
			}
			out = append(out, m)
		}
		return out
	})
	return files
}

// eqReleasedDelete is a delete (approval ap) of obj under logical by creator, accepted and released.
func eqReleasedDelete(ap, obj, logical, creator string) []map[string]any {
	tgt := "delete-synthetic|delete@" + e2eScope + "/old/" + ap[7:15]
	dec := hexOf([]byte("dec-" + ap))
	return []map[string]any{
		{"state": "RESERVED", "approval_digest": ap, "decision_digest": dec, "target": tgt, "object": obj, "deletes": true, "logical": logical, "creator": creator},
		{"state": "REQUESTED", "approval_digest": ap, "decision_digest": dec, "target": tgt, "status": 202},
		{"state": "RELEASED", "approval_digest": ap, "decision_digest": dec, "target": tgt, "evidence_digest": hexOf([]byte("ev-" + ap)),
			"resolution_digest": hexOf([]byte("res-" + ap)), "resolver_approval_digest": hexOf([]byte("rsv-" + ap))},
	}
}

func eqAdopted(ap string, like map[string]any) map[string]any {
	m := map[string]any{}
	for k, v := range like {
		m[k] = v
	}
	m["approval_digest"], m["decision_digest"], m["evidence_digest"] = ap, hexOf([]byte("dec-"+ap)), hexOf([]byte("ev-"+ap))
	return m
}

// TestDeleteUnderAnotherAdoptionOfTheObject: the object was adopted (A1, the one the Decision names), deleted, and adopted again (A2);
// the delete is reserved under A2. The ledger is consistent, but the delete is not of the adoption its Decision names.
func TestDeleteUnderAnotherAdoptionOfTheObject(t *testing.T) {
	d := newDeleteWorld(t)
	d.adoptRun = true
	good, _ := d.good()
	require.True(t, m5evidence.VerifyDelete(mapFS(good), d.policy()).Accepted)
	a2 := hexOf([]byte("adoption-2"))
	files := eqDeleteLedger(t, good, func(a1 map[string]any) []map[string]any {
		out := []map[string]any{a1}
		out = append(out, eqReleasedDelete(hexOf([]byte("delete-0")), a1["object"].(string), a1["logical"].(string), a1["approval_digest"].(string))...)
		return append(out, eqAdopted(a2, a1))
	}, a2)
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonBindingNotProven, "ledger")
}

// TestAdoptedDeleteWhoseBindingIsACreate: the Decision says the binding is the adoption A1, but the ledger holds A1 as a create of the
// logical target bound to the object (after an earlier adoption A0 of the same object was deleted): no ADOPTED entry of A1 precedes the delete.
func TestAdoptedDeleteWhoseBindingIsACreate(t *testing.T) {
	d := newDeleteWorld(t)
	d.adoptRun = true
	good, _ := d.good()
	files := eqDeleteLedger(t, good, func(a1 map[string]any) []map[string]any {
		ap, dec, obj, logical := a1["approval_digest"].(string), a1["decision_digest"].(string), a1["object"].(string), a1["logical"].(string)
		a0 := hexOf([]byte("adoption-0"))
		out := []map[string]any{eqAdopted(a0, a1)}
		out = append(out, eqReleasedDelete(hexOf([]byte("delete-0")), obj, logical, a0)...)
		return append(out,
			map[string]any{"state": "RESERVED", "approval_digest": ap, "decision_digest": dec, "target": logical, "creates": true},
			map[string]any{"state": "COMPLETED", "approval_digest": ap, "decision_digest": dec, "target": logical, "status": 201},
			map[string]any{"state": "BOUND", "approval_digest": ap, "decision_digest": dec, "target": logical, "object": obj, "evidence_digest": hexOf([]byte("ev-bound"))})
	}, "")
	refusedAt(t, m5evidence.VerifyDelete(mapFS(files), d.policy()), m5evidence.ReasonBindingNotProven, "ledger")
	// control: the same history without the lie, the adoption A1 itself before the delete, verifies
	ok := eqDeleteLedger(t, good, func(a1 map[string]any) []map[string]any {
		a0 := hexOf([]byte("adoption-0"))
		out := []map[string]any{eqAdopted(a0, a1)}
		out = append(out, eqReleasedDelete(hexOf([]byte("delete-0")), a1["object"].(string), a1["logical"].(string), a0)...)
		return append(out, a1)
	}, "")
	r := m5evidence.VerifyDelete(mapFS(ok), d.policy())
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
}

// TestClosedUpdateIsNotHeld: an accepted update whose closing the package carries is not held.
func TestClosedUpdateIsNotHeld(t *testing.T) {
	files, pol := wrmClosedUpdate(t)
	res, f := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, fstest.MapFS(toMapFS(files)), pol)
	require.True(t, res.Accepted, res.Detail)
	require.Equal(t, "EFFECTED", f.Outcome)
	require.False(t, f.Held)
	require.False(t, f.WriteResolutionHeld())
}

// TestCreateAbsenceNotAnObject: absence evidence that is canonical JSON but not an object is refused as not an object.
func TestCreateAbsenceNotAnObject(t *testing.T) {
	x, good := goodCreate(t)
	r := verifyCreateProven(t, x.forgeAbsence(good, []byte(`["CICAbsenceEvidenceV0"]`)), x.policy())
	refusedBy(t, r, createChecks, m5evidence.ReasonEvidenceMalformed, "create-gates")
	require.Contains(t, r.Detail, "not a JSON object")
}

// TestCreateParentRecreatedLater: the parent the create refers to is the one bound before the create was reserved, not the object a
// later create of the same logical name was bound to (after the child and the parent were deleted).
func TestCreateParentRecreatedLater(t *testing.T) {
	x, good := goodCreate(t)
	pol := withCreate(x.policy(), func(c *m5evidence.CreatePins) { c.References = map[string]string{"opts.vcn": "create-vcn"} })
	files := x.refCreate(good, map[string]any{"opts.vcn": refTo("parent-1")}, map[string]string{"opts.vcn": "parent-1"}, boundParent("parent-1", "create-vcn"), "obj|parent-1")
	r := m5evidence.VerifyCreate(mapFS(files), pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
	entries := ledgerEntries(t, files["ledger.log"])
	var child map[string]any
	for _, e := range entries {
		if e["state"] == "RESERVED" && e["refs"] == "obj|parent-1" {
			child = e
		}
	}
	require.NotNil(t, child)
	parentTarget := "create-vcn|create@" + e2eScope + "/parent-1"
	entries = append(entries, eqReleasedDelete(hexOf([]byte("delete-child")), "obj|child-x", child["target"].(string), child["approval_digest"].(string))...)
	entries = append(entries, eqReleasedDelete(hexOf([]byte("delete-parent")), "obj|parent-1", parentTarget, hexOf([]byte("ap-parent-1")))...)
	again := boundParent("parent-9", "create-vcn")
	for _, e := range again {
		e["target"] = parentTarget
	}
	entries = append(entries, again...)
	files = chainLedger(t, files, entries)
	files["proof.json"] = proof(t, files, createProofSteps)
	r = m5evidence.VerifyCreate(mapFS(files), pol)
	require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
}

// TestAdoptionParentRecreatedLaterOfItsKind: the parent was held before the adoption only by a create of another kind; that a later
// create of the parent's kind (after the adopted object and the parent were deleted) binds the same object does not hold it for the adoption.
func TestAdoptionParentRecreatedLaterOfItsKind(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(parentItem, nil)
	pol := parentsPolicy(d, map[string]string{"subnetId": "create-subnet"}, map[string]string{"subnetId": "subnetId"})
	files := withParents(t, good, boundParent("parent-1", "create-other"), "obj|parent-1")
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(files), pol), adoptionChecks, m5evidence.ReasonReferenceUnbound, "ledger")
	entries := ledgerEntries(t, files["ledger.log"])
	var ad map[string]any
	for _, e := range entries {
		if e["state"] == "ADOPTED" {
			ad = e
		}
	}
	require.NotNil(t, ad)
	entries = append(entries, eqReleasedDelete(hexOf([]byte("delete-child")), ad["object"].(string), ad["logical"].(string), ad["approval_digest"].(string))...)
	entries = append(entries, eqReleasedDelete(hexOf([]byte("delete-parent")), "obj|parent-1", "create-other|create@"+e2eScope+"/parent-1", hexOf([]byte("ap-parent-1")))...)
	again := boundParent("parent-1", "create-subnet")
	for _, e := range again {
		e["approval_digest"], e["decision_digest"] = hexOf([]byte("ap-parent-1-again")), hexOf([]byte("dec-parent-1-again"))
	}
	entries = append(entries, again...)
	files = chainLedger(t, files, entries)
	refusedBy(t, verifyAdoptionProven(t, files, pol), adoptionChecks, m5evidence.ReasonReferenceUnbound, "ledger")
	// control: held by a create of the parent's kind before the adoption, it is accepted
	ok := withParents(t, good, boundParent("parent-1", "create-subnet"), "obj|parent-1")
	r := verifyAdoptionProven(t, ok, pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
}

// eqRelationRead is the host's read of the vnic attachments of delRes that shows the subnet subnet, under the grant list_attachments.
func eqRelationRead(t *testing.T, subnet string) []byte {
	body := []byte(`[{"instanceId":"` + delRes + `","lifecycleState":"ATTACHED","nicIndex":0,"subnetId":"` + subnet + `"}]`)
	bd := hexOf(body)
	hdoc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, true, &bd)
	q, hd, status := hexOf([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": e2eScope, "instanceId": delRes}))), hexOf(hdoc), 200
	rec := hostsign.Record{InteractionID: "i-rel", Seq: delSeqReq - 3, Decision: "allowed", Method: "GET", Host: "h", PathSHA256: hexOf([]byte("/20160918/vnicAttachments")), Status: &status,
		ResponseBodySHA256: &bd, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: "list_attachments", ResourceID: delRes, BindingDigest: hexOf([]byte("b"))}}
	b, err := resolutionjudge.Assemble(e2eScope, delRes, rec, hdoc, body)
	require.NoError(t, err)
	return b
}

// TestAdoptionRelationReadOfAnUnreferencedMember: a relation read the policy pins for a member that is not a reference shows no parent
// of the adoption: the parents are those of the pinned references only.
func TestAdoptionRelationReadOfAnUnreferencedMember(t *testing.T) {
	d := newDeleteWorld(t)
	list := d.read(parentItem, delSeqReq-1)
	lrd, err := resolutionjudge.ReadInteractionDigest(list)
	require.NoError(t, err)
	rel := eqRelationRead(t, "ocid1.subnet.x")
	rrd, err := resolutionjudge.ReadInteractionDigest(rel)
	require.NoError(t, err)
	ev, err := resolutionjudge.AssembleAdoption(list, map[string][]byte{"subnetId": rel})
	require.NoError(t, err)
	files := d.adoptionPackageOn(ev, js(t, map[string]any{lrd: readGrant(delRead), rrd: readGrant("list_attachments")}), lrd)
	pol := withCreate(d.policy(), func(c *m5evidence.CreatePins) {
		c.References, c.ParentFields = map[string]string{"otherId": "create-other"}, map[string]string{"otherId": "otherId"}
		c.ParentRelations = map[string]resolutionjudge.RelationPin{"subnetId": relationPin("list_attachments")}
	})
	r := verifyAdoptionProven(t, withParents(t, files, boundParent("parent-2", "create-other"), "obj|parent-2"), pol)
	require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
}

// eqWr is the recorded closed update re-anchored on a trust bundle 6 that adds an approver key this test holds: bundle 5 and every
// signature of the run stay as they were, so the package verifies, and the test can sign statements the run did not make.
type eqWr struct {
	files map[string][]byte
	pol   m5evidence.Policy
	key   *ecdsa.PrivateKey
	keyID string
	b6    string
}

func newEqWr(t *testing.T) *eqWr {
	t.Helper()
	files, pol := wrmClosedUpdate(t)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	id := releaseadmission.KeyID(der)
	var b map[string]any
	require.NoError(t, json.Unmarshal(files["bundles/5.json"], &b))
	b["bundle_version"], b["issued_at"] = 6, "2026-12-12T09:30:00Z"
	b["authorities"] = append(b["authorities"].([]any), map[string]any{"key_id": id, "roles": []any{"change:approve"}})
	b6 := js(t, b)
	d6 := hexOf(b6)
	files = copyFiles(files)
	files["bundles/6.json"] = b6
	files["keys.json"] = wrmJSON(t, files["keys.json"], func(m map[string]any) { m[id] = base64.StdEncoding.EncodeToString(der) })
	files["history.json"] = wrmJSON(t, files["history.json"], func(m map[string]any) {
		m["admission_history"] = append(m["admission_history"].([]any), map[string]any{"version": 6, "digest": d6})
	})
	pol.PinnedCurrentBundleDigest = d6
	files = wrmRecord(t, files, false, true, func(m map[string]any) { m["bundle_version"], m["bundle_digest"] = 6, d6 })
	w := &eqWr{files: files, pol: pol, key: k, keyID: id, b6: d6}
	r := wrmVerify(files, pol)
	require.True(t, r.Accepted, "the re-anchored package verifies: %s %s (after %v)", r.Code, r.Detail, r.Checks)
	return w
}

// approve signs an Approval of the decision digest dd with the test's key under bundle 6.
func (w *eqWr) approve(t *testing.T, dd, nonce string) ([]byte, string) {
	pl := approval.Payload{DecisionDigest: dd, ApproverKeyID: w.keyID, BundleVersion: 6, BundleDigest: w.b6,
		NotBefore: mustUTC(t, "2026-12-12T10:05:00Z"), NotAfter: mustUTC(t, "2026-12-12T11:00:00Z"), Nonce: nonce}
	msg, err := pl.SignedMessage()
	require.NoError(t, err)
	h := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, w.key, h[:])
	require.NoError(t, err)
	raw, err := approval.Marshal(pl, sig)
	require.NoError(t, err)
	apd, err := pl.Digest()
	require.NoError(t, err)
	return raw, apd
}

// reclose replaces the closing by one changed by mut (and the state evidence by state, when not nil), signed with the test's key; the
// record and the ledger's release name it, and the proof chain is rebuilt. recMut changes the record further.
func (w *eqWr) reclose(t *testing.T, mut func(m map[string]any), state []byte, recMut func(m map[string]any)) map[string][]byte {
	t.Helper()
	files := copyFiles(w.files)
	if state != nil {
		files["state.bin"] = state
	}
	var cm map[string]any
	require.NoError(t, json.Unmarshal(files["close_decision.json"], &cm))
	cm["bundle_version"], cm["evidence_digest"] = 6, hexOf(files["state.bin"])
	if mut != nil {
		mut(cm)
	}
	raw := js(t, cm)
	cd, err := approval.ParseUpdateClose(raw)
	require.NoError(t, err)
	cdd, err := cd.Digest()
	require.NoError(t, err)
	ap, apd := w.approve(t, cdd, "nonce-eqrev2-close-0123456789")
	files["close_decision.json"], files["close_approval.json"] = raw, ap
	files = rechain(t, files, func(lines []string) {
		for i, l := range lines {
			if strings.Contains(l, `"state":"RELEASED"`) {
				var m map[string]any
				require.NoError(t, json.Unmarshal([]byte(l), &m))
				l = strings.Replace(l, m["resolution_digest"].(string), cdd, 1)
				l = strings.Replace(l, m["resolver_approval_digest"].(string), apd, 1)
				l = strings.Replace(l, m["evidence_digest"].(string), cm["evidence_digest"].(string), 1)
				lines[i] = l
			}
		}
	})
	return wrmRecord(t, files, false, true, func(m map[string]any) {
		m["close_approval_digest"], m["close_decision_digest"], m["close_evidence_digest"] = apd, cdd, cm["evidence_digest"]
		if recMut != nil {
			recMut(m)
		}
	})
}

func mustUTC(t *testing.T, s string) time.Time {
	tm, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err)
	return tm
}

// TestWriteClosingReSignedVerifies: the control, a closing honestly signed again over the same content, verifies.
func TestWriteClosingReSignedVerifies(t *testing.T) {
	w := newEqWr(t)
	r := wrmVerify(w.reclose(t, nil, nil, nil), w.pol)
	require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
}

// TestWriteClosingOfAnotherDecision: a closing, honestly signed, that names this update's Approval and target but another Decision,
// or this Approval and Decision but another target, is not a closing of this update.
func TestWriteClosingOfAnotherDecision(t *testing.T) {
	w := newEqWr(t)
	for name, mut := range map[string]func(m map[string]any){
		"another Decision": func(m map[string]any) { m["update_decision_digest"] = wrmOther },
		"another target":   func(m map[string]any) { m["target"] = "update_vcn|ocid1.vcn.oc1.eu-frankfurt-1.bbbb" },
	} {
		t.Run(name, func(t *testing.T) {
			wrmRefusedAt(t, wrmVerify(w.reclose(t, mut, nil, nil), w.pol), m5evidence.ReasonClosingMismatch, "closing")
		})
	}
}

// TestWriteClosingOnEvidenceThatIsNoRead: a closing on state evidence that carries no interaction record shows no state.
func TestWriteClosingOnEvidenceThatIsNoRead(t *testing.T) {
	w := newEqWr(t)
	wrmRefusedAt(t, wrmVerify(w.reclose(t, nil, []byte(`{}`), nil), w.pol), m5evidence.ReasonStateNotShown, "closing")
}

// TestWriteClosingOnABundle: a closing on state evidence that is an adoption bundle of the state read: its interaction digest is the
// read's, but it is no read document.
func TestWriteClosingOnABundle(t *testing.T) {
	w := newEqWr(t)
	ev, err := resolutionjudge.AssembleAdoption(w.files["state.bin"], map[string][]byte{"x": w.files["state.bin"]})
	require.NoError(t, err)
	r := wrmVerify(w.reclose(t, nil, ev, nil), w.pol)
	wrmRefusedAt(t, r, m5evidence.ReasonStateNotShown, "closing")
	require.NotContains(t, r.Detail, "not shown to come after", r.Detail)
}

// TestWriteClosingOfARefusedUpdate: an update the provider refused (412), resolved NOT_EFFECTED, has no state to close.
func TestWriteClosingOfARefusedUpdate(t *testing.T) {
	w := newEqWr(t)
	wrmRefusedAt(t, wrmVerify(w.refusedUpdate(t), w.pol), m5evidence.ReasonWriteHeldNotClosed, "closing")
}

// A refused update resolved NOT_EFFECTED and not closed verifies, and holds nothing: Held needs an update that took effect and is not closed
// (facts.go: !creates && EFFECTED && !closed; the and-to-or mutant of its first && holds it).
func TestARefusedUnclosedUpdateIsNotHeld(t *testing.T) {
	w := newEqWr(t)
	files := w.refusedUpdate(t)
	for _, name := range []string{"close_decision.json", "close_approval.json", "state.bin", "state_authz.json"} {
		delete(files, name)
	}
	var kept []string // the ledger without the release of the update; rechain links what is left
	released := 0
	for _, l := range strings.Split(strings.TrimSuffix(string(files["ledger.log"]), "\n"), "\n") {
		if strings.Contains(l, `"state":"RELEASED"`) && strings.Contains(l, "update_vcn") {
			released++
			continue
		}
		kept = append(kept, l)
	}
	require.Equal(t, 1, released)
	files["ledger.log"] = []byte(strings.Join(kept, "\n") + "\n")
	files = rechain(t, files, func([]string) {})
	files = wrmRecord(t, files, false, false, func(m map[string]any) {
		for _, k := range []string{"close_approval_digest", "close_decision_digest", "close_evidence_digest", "closed_at", "state_interaction_digest", "state_authz_digest"} { // writeResCloseKeys
			delete(m, k)
		}
	})
	res, f := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, fstest.MapFS(toMapFS(files)), w.pol)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	require.Equal(t, "NOT_EFFECTED", f.Outcome)
	require.False(t, f.Held)
	require.False(t, f.WriteResolutionHeld())
}

// refusedUpdate is the package of w with its update refused by the provider (412) and resolved NOT_EFFECTED, re-signed under bundle 6.
func (w *eqWr) refusedUpdate(t *testing.T) map[string][]byte {
	t.Helper()
	files := copyFiles(w.files)
	var rec hostsign.Record
	require.NoError(t, json.Unmarshal(files["request_record.json"], &rec))
	st := 412
	rec.Status = &st
	files["request_record.json"] = js(t, rec)
	dg, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	ev, err := resolutionjudge.AssembleWriteRequest(rec)
	require.NoError(t, err)
	files["resolution_evidence.json"] = ev
	var rm map[string]any
	require.NoError(t, json.Unmarshal(files["resolution_decision.json"], &rm))
	rm["outcome"], rm["evidence_digest"], rm["bundle_version"] = "NOT_EFFECTED", hexOf(ev), 6
	raw := js(t, rm)
	rd, err := approval.ParseResolutionDecision(raw)
	require.NoError(t, err)
	rdd, err := rd.Digest()
	require.NoError(t, err)
	ap, apd := w.approve(t, rdd, "nonce-eqrev2-resolve-0123456789")
	files["resolution_decision.json"], files["resolution_approval.json"] = raw, ap
	files = rechain(t, files, func(lines []string) {
		for i, l := range lines {
			if strings.Contains(l, `"state":"RESOLVED"`) && strings.Contains(l, `"outcome":"EFFECTED"`) && strings.Contains(l, "update_vcn") {
				var m map[string]any
				require.NoError(t, json.Unmarshal([]byte(l), &m))
				l = strings.Replace(l, `"outcome":"EFFECTED"`, `"outcome":"NOT_EFFECTED"`, 1)
				l = strings.Replace(l, m["resolution_digest"].(string), rdd, 1)
				l = strings.Replace(l, m["resolver_approval_digest"].(string), apd, 1)
				l = strings.Replace(l, m["evidence_digest"].(string), hexOf(ev), 1)
				lines[i] = l
			}
		}
	})
	return wrmRecord(t, files, false, true, func(m map[string]any) {
		m["interaction_digest"], m["resolution_approval_digest"], m["resolution_decision_digest"], m["resolution_evidence_digest"] = dg, apd, rdd, hexOf(ev)
	})
}

// eqReissueDelete re-issues the delete of good with its Decision changed by mut, signed by the world's approver, and everything that names
// the delete (the host's record of the request, the closing, the record and the ledger) made to name the new one.
func (d *deleteWorld) eqReissueDelete(good map[string][]byte, mut func(map[string]any)) map[string][]byte {
	t := d.t
	files := copyFiles(good)
	oldAp, oldDec := approvalOf(t, files), ""
	var dm map[string]any
	require.NoError(t, json.Unmarshal(files["decision.json"], &dm))
	if mut != nil {
		mut(dm)
	}
	raw, ap, dd, apd := d.signed(dm, "nonce-eqrev2-delete-0123456789", func(b []byte) (string, error) {
		p, err := approval.ParseDeleteDecision(b)
		if err != nil {
			return "", err
		}
		return p.Digest()
	})
	var rm map[string]any
	require.NoError(t, json.Unmarshal(files["record.json"], &rm))
	oldDec = rm["decision_digest"].(string)
	files["decision.json"], files["approval.json"] = raw, ap
	var rec hostsign.Record
	require.NoError(t, json.Unmarshal(files["request_record.json"], &rec))
	rec.Intent.ApprovalDigest, rec.Intent.DecisionDigest = &apd, &dd
	files["request_record.json"] = js(t, rec)
	reqDg, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	d.known[reqDg] = true
	var cm map[string]any
	require.NoError(t, json.Unmarshal(files["close_decision.json"], &cm))
	cm["delete_approval_digest"], cm["delete_decision_digest"] = apd, dd
	craw, cap, cdd, capd := d.signed(cm, "nonce-eqrev2-close-0123456789", func(b []byte) (string, error) {
		p, err := approval.ParseAbsenceClose(b)
		if err != nil {
			return "", err
		}
		return p.Digest()
	})
	files["close_decision.json"], files["close_approval.json"] = craw, cap
	setMembers(t, files, "record.json", map[string]any{"approval_digest": apd, "decision_digest": dd, "interaction_digest": reqDg,
		"close_approval_digest": capd, "close_decision_digest": cdd})
	rechainEntries(t, files, func(state string, m map[string]any) {
		if m["approval_digest"] == oldAp {
			m["approval_digest"], m["decision_digest"] = apd, dd
			if state == "RELEASED" {
				m["resolution_digest"], m["resolver_approval_digest"] = cdd, capd
			}
		}
		_ = oldDec
	})
	reprove(t, files)
	return files
}

// TestDeleteOfAnotherDerivation: a delete whose Decision, honestly signed, names a derivation this verifier does not reproduce is
// refused by the delete gates; the same delete re-issued unchanged verifies.
func TestDeleteOfAnotherDerivation(t *testing.T) {
	d := newDeleteWorld(t)
	good, _ := d.good()
	r := m5evidence.VerifyDelete(mapFS(d.eqReissueDelete(good, nil)), d.policy())
	require.True(t, r.Accepted, "control: %s: %s (after %v)", r.Code, r.Detail, r.Checks)
	r = m5evidence.VerifyDelete(mapFS(d.eqReissueDelete(good, func(m map[string]any) { m["derivation_id"] = "cic-derive-delete-other-v9" })), d.policy())
	refusedAt(t, r, "DERIVATION_UNSUPPORTED", "delete-gates")
}

// eqResolvedDeleteOf re-issues the resolved delete of good as a delete of the object res: the Decision, the host's record of the request,
// the resolution on it, the absence read and the closing are made again and signed by the world's approver, and the record, the ledger and
// the proof chain name them.
func (d *deleteWorld) eqResolvedDeleteOf(good map[string][]byte, res string) map[string][]byte {
	t := d.t
	files := copyFiles(good)
	oldAp := approvalOf(t, files)
	var dm map[string]any
	require.NoError(t, json.Unmarshal(files["decision.json"], &dm))
	dm["resource_id"] = res
	raw, ap, dd, apd := d.signed(dm, "nonce-eqrev2-delete-0123456789", func(b []byte) (string, error) {
		p, err := approval.ParseDeleteDecision(b)
		if err != nil {
			return "", err
		}
		return p.Digest()
	})
	pd, err := approval.ParseDeleteDecision(raw)
	require.NoError(t, err)
	files["decision.json"], files["approval.json"] = raw, ap
	path := "/synthetic/things/" + res
	var rec hostsign.Record
	require.NoError(t, json.Unmarshal(files["request_record.json"], &rec))
	rec.PathSHA256, rec.Intent.ResourceID, rec.Intent.ApprovalDigest, rec.Intent.DecisionDigest = hexOf([]byte(path)), res, &apd, &dd
	files["request_record.json"] = js(t, rec)
	reqDg, err := hostsign.RecordDigest(rec)
	require.NoError(t, err)
	ev, err := resolutionjudge.AssembleDeleteRequest(rec)
	require.NoError(t, err)
	files["resolution_evidence.json"] = ev
	var rm map[string]any
	require.NoError(t, json.Unmarshal(files["resolution_decision.json"], &rm))
	rm["uncertain_approval_digest"], rm["uncertain_decision_digest"], rm["target"], rm["evidence_digest"] = apd, dd, pd.TargetString(), hexOf(ev)
	rraw, rap, rdd, rapd := d.signed(rm, "nonce-eqrev2-resolve-0123456789", func(b []byte) (string, error) {
		p, err := approval.ParseResolutionDecision(b)
		if err != nil {
			return "", err
		}
		return p.Digest()
	})
	files["resolution_decision.json"], files["resolution_approval.json"] = rraw, rap
	read := d.read(`[{"id":"`+res+`","display-name":"`+e2eName+`","state":"TERMINATED"}]`, delSeqReq+1)
	rd, err := resolutionjudge.ReadInteractionDigest(read)
	require.NoError(t, err)
	absence, err := resolutionjudge.AssembleAbsence(read)
	require.NoError(t, err)
	files["absence.bin"] = absence
	files["read_authz.json"] = js(t, map[string]any{rd: map[string]string{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0",
		"ProfileDigest": hexOf([]byte("p")), "Operation": delRead, "HostBoundary": "sign+send", "Effect": "external-read"}})
	var cm map[string]any
	require.NoError(t, json.Unmarshal(files["close_decision.json"], &cm))
	cm["delete_approval_digest"], cm["delete_decision_digest"], cm["target"], cm["evidence_digest"] = apd, dd, pd.TargetString(), hexOf(absence)
	craw, cap, cdd, capd := d.signed(cm, "nonce-eqrev2-close-0123456789", func(b []byte) (string, error) {
		p, err := approval.ParseAbsenceClose(b)
		if err != nil {
			return "", err
		}
		return p.Digest()
	})
	files["close_decision.json"], files["close_approval.json"] = craw, cap
	setMembers(t, files, "record.json", map[string]any{"approval_digest": apd, "decision_digest": dd, "interaction_digest": reqDg, "resource_id": res, "path": path,
		"close_approval_digest": capd, "close_decision_digest": cdd, "evidence_digest": hexOf(absence),
		"resolution_approval_digest": rapd, "resolution_decision_digest": rdd, "resolution_evidence_digest": hexOf(ev)})
	rechainEntries(t, files, func(state string, m map[string]any) {
		if m["approval_digest"] != oldAp {
			return
		}
		m["approval_digest"], m["decision_digest"], m["target"] = apd, dd, pd.TargetString()
		if _, has := m["object"]; has {
			m["object"] = "obj|" + res
		}
		switch state {
		case "RESOLVED":
			m["evidence_digest"], m["resolution_digest"], m["resolver_approval_digest"] = hexOf(ev), rdd, rapd
		case "RELEASED":
			m["evidence_digest"], m["resolution_digest"], m["resolver_approval_digest"] = hexOf(absence), cdd, capd
		}
	})
	reproveResolved(t, files)
	return files
}
