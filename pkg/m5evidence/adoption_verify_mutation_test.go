package m5evidence_test

// adoption_verify_mutation_test.go holds the adoption package to each of its checks one at a time: every case is a real adoption of the
// synthetic world that departs from a good one in exactly one respect, with the proof chain kept honest over the changed files, and names the
// code and the check that refuses it, or shows that it is accepted.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
)

// adoptionChecks are the checks of an adoption package, in the order they run.
var adoptionChecks = []string{"manifest", "retention", "secrets", "record", "approval-chain", "revocation-monotone", "digests", "adoption", "ledger", "proof-chain"}

// verifyAdoptionProven verifies files under pol with the proof chain rebuilt over them.
func verifyAdoptionProven(t *testing.T, files map[string][]byte, pol m5evidence.Policy) m5evidence.Result {
	files = copyFiles(files)
	files["proof.json"] = proof(t, files, m5evidence.AdoptionProof())
	return m5evidence.VerifyAdoption(mapFS(files), pol)
}

// readGrant is the authority of a read granted under the operation op.
func readGrant(op string) map[string]string {
	return map[string]string{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": op, "HostBoundary": "sign+send", "Effect": "external-read"}
}

// adoptionPackageOn adopts delRes under e2eName on the evidence ev and packages it as the package writer does: the record names the read rd
// and the authority grants.
func (d *deleteWorld) adoptionPackageOn(ev, grants []byte, rd string) map[string][]byte {
	t := d.t
	apd := d.adoptOn(e2eName, delRes, ev, nil)
	var dm map[string]any
	require.NoError(t, json.Unmarshal(d.adopted.decision, &dm))
	ad, err := approval.ParseAdopt(d.adopted.decision)
	require.NoError(t, err)
	pd, err := ad.Digest()
	require.NoError(t, err)
	files := map[string][]byte{"decision.json": d.adopted.decision, "approval.json": d.adopted.approval, "adopt_evidence.bin": ev, "read_authz.json": grants,
		"manifest.json": js(t, map[string]any{"format": m5evidence.AdoptionFormatID}),
		"record.json": js(t, map[string]any{"kind": "CICM5AdoptionRecordV0", "approval_digest": apd, "decision_digest": pd,
			"authorized_at": d.w.Now.UTC().Format(time.RFC3339), "bundle_version": d.w.Current.Version, "bundle_digest": d.w.Current.Digest, "revokes_digest": d.revokesDigest(),
			"operation": dm["operation"], "binding_digest": dm["binding_digest"], "scope_id": dm["scope_id"], "logical_target": dm["logical_target"], "resource_id": dm["resource_id"],
			"evidence_digest": hexOf(ev), "read_interaction_digest": rd, "read_authz_digest": hexOf(grants)}),
	}
	d.common(files)
	files["proof.json"] = proof(t, files, m5evidence.AdoptionProof())
	return files
}

// readAs is d.read with the interaction id given, so that the record carries text of the test's choosing.
func (d *deleteWorld) readAs(id, items string, seq int) []byte {
	body := []byte(items)
	bd := hexOf(body)
	hdoc := hostsign.ResponseHeadersDocument([]string{"opc-next-page"}, nil, true, &bd)
	q, hd, status := hexOf([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": e2eScope, "displayName": e2eName}))), hexOf(hdoc), 200
	rec := hostsign.Record{InteractionID: id, Seq: seq, Decision: "allowed", Method: "GET", Host: "h", PathSHA256: hexOf([]byte("/synthetic/things")), Status: &status,
		ResponseBodySHA256: &bd, PolicyDigest: hexOf([]byte("p")), ProfileDigest: hexOf([]byte("q")), SigningProfileDigest: hexOf([]byte("s")),
		RecordVersion: hostsign.RecordFormHeaders, QuerySHA256: &q, ResponseHeadersSHA256: &hd,
		Intent: hostsign.RecordIntent{Operation: delRead, ResourceID: "r", BindingDigest: hexOf([]byte("b"))}}
	b, err := resolutionjudge.Assemble(e2eScope, e2eName, rec, hdoc, body)
	require.NoError(d.t, err)
	return b
}

// listPackage is the adoption package on a list read of items, with the read's own grant.
func (d *deleteWorld) listPackage(items string) map[string][]byte {
	ev := d.read(items, delSeqReq-1)
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	require.NoError(d.t, err)
	return d.adoptionPackageOn(ev, js(d.t, map[string]any{rd: readGrant(delRead)}), rd)
}

func TestTheAdoptionPackageHelperMakesTheWritersPackage(t *testing.T) {
	d := newDeleteWorld(t)
	files := d.listPackage(adoptedItem)
	r := m5evidence.VerifyAdoption(mapFS(files), d.policy())
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
	require.Equal(t, adoptionChecks, r.Checks)
	require.True(t, verifyAdoptionProven(t, editRecord(t, files, func(map[string]any) {}, nil), d.policy()).Accepted, "the record re-encoded is the same record")
}

// The adoption record is read strictly, by the record check itself.
func TestTheAdoptionRecordIsReadStrictly(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(adoptedItem, nil)
	for name, f := range map[string]func(map[string]any){
		"an unknown member":         func(m map[string]any) { m["unknown"] = "member" },
		"another kind":              func(m map[string]any) { m["kind"] = "CICM5BindingRecordV0" },
		"no revokes digest":         func(m map[string]any) { delete(m, "revokes_digest") },
		"an empty revokes digest":   func(m map[string]any) { m["revokes_digest"] = "" },
		"no bundle version":         func(m map[string]any) { delete(m, "bundle_version") },
		"a bundle version string":   func(m map[string]any) { m["bundle_version"] = "5" },
		"a read authz digest upper": func(m map[string]any) { m["read_authz_digest"] = strings.ToUpper(m["read_authz_digest"].(string)) },
		"an evidence digest unprefix": func(m map[string]any) {
			m["evidence_digest"] = strings.TrimPrefix(m["evidence_digest"].(string), "sha256:")
		},
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, verifyAdoptionProven(t, editRecord(t, good, f, nil), d.policy()), adoptionChecks, m5evidence.ReasonEvidenceMalformed, "record")
		})
	}
	files := copyFiles(good)
	files["record.json"] = []byte(strings.Replace(string(files["record.json"]), `"bundle_version":`, `"bundle_version":1.0,"x":`, 1))
	require.NotEqual(t, string(good["record.json"]), string(files["record.json"]))
	refusedBy(t, verifyAdoptionProven(t, files, d.policy()), adoptionChecks, m5evidence.ReasonNumberNotSupported, "record")
}

// Each claim of the record is held to the verified Decision, the retained read and its authority, by the adoption check.
func TestTheAdoptionRecordIsHeldToTheDecisionAndTheRead(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(adoptedItem, nil)
	for _, c := range []struct {
		member string
		value  any
		code   string
	}{
		{"operation", "create-other", m5evidence.ReasonChainGap},
		{"binding_digest", otherDigest("1"), m5evidence.ReasonChainGap},
		{"scope_id", "scope-z", m5evidence.ReasonChainGap},
		{"logical_target", "vcn-other", m5evidence.ReasonChainGap},
		{"resource_id", "thing-9", m5evidence.ReasonChainGap},
		{"evidence_digest", otherDigest("2"), m5evidence.ReasonChainGap},
		{"read_interaction_digest", otherDigest("3"), m5evidence.ReasonEvidenceMismatch},
		{"read_authz_digest", otherDigest("4"), m5evidence.ReasonChainGap},
	} {
		t.Run(c.member, func(t *testing.T) {
			refusedBy(t, verifyAdoptionProven(t, editRecord(t, good, func(m map[string]any) { m[c.member] = c.value }, nil), d.policy()), adoptionChecks, c.code, "adoption")
		})
	}
	// an authority file with a number outside the profile is named as such
	raw := []byte(`{"n":1.5}`)
	files := editRecord(t, good, func(m map[string]any) { m["read_authz_digest"] = hexOf(raw) }, map[string][]byte{"read_authz.json": raw})
	refusedBy(t, verifyAdoptionProven(t, files, d.policy()), adoptionChecks, m5evidence.ReasonNumberNotSupported, "adoption")
}

// Evidence that is no read, even when the Decision names it, is malformed; so is a read that only looks like a bundle of reads, and a bundle
// whose relation read is no read.
func TestAdoptionEvidenceThatIsNoReadIsMalformed(t *testing.T) {
	d := newDeleteWorld(t)
	notRead := []byte(`{"kind":"CICResolutionReadV1"}`)
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(d.adoptionPackageOn(notRead, js(t, map[string]any{otherDigest("5"): readGrant(delRead)}), otherDigest("5"))), d.policy()),
		adoptionChecks, m5evidence.ReasonEvidenceMalformed, "adoption")

	d2 := newDeleteWorld(t)
	odd := d2.readAs("i-"+resolutionjudge.AdoptionBundleKind, adoptedItem, delSeqReq-1)
	rd, err := resolutionjudge.ReadInteractionDigest(odd)
	require.NoError(t, err)
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(d2.adoptionPackageOn(odd, js(t, map[string]any{rd: readGrant(delRead)}), rd)), d2.policy()),
		adoptionChecks, m5evidence.ReasonEvidenceMalformed, "adoption")

	d3 := newDeleteWorld(t)
	list := d3.read(adoptedItem, delSeqReq-1)
	lrd, err := resolutionjudge.ReadInteractionDigest(list)
	require.NoError(t, err)
	bundle, err := resolutionjudge.AssembleAdoption(list, map[string][]byte{"subnetId": []byte(`{"kind":"CICResolutionReadV1"}`)})
	require.NoError(t, err)
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(d3.adoptionPackageOn(bundle, js(t, map[string]any{lrd: readGrant(delRead)}), lrd)), d3.policy()),
		adoptionChecks, m5evidence.ReasonEvidenceMalformed, "adoption")
}

// relProfile is an effective-configuration profile with the select-unique derivation of subnetId.
const relProfile = `{"kind":"CICEffectiveConfigProfileV1","resource_kind":"synthetic:instance","operations":["observe"],"projection":["displayName"],"derivations":[` +
	`{"field":"subnetId","rule":"select-unique","read":"observe-attachments","where":{"instanceId":"$resource_id","lifecycleState":"ATTACHED"},"require":{"nicIndex":0},` +
	`"pick":"subnetId","pattern":"^ocid1\\.subnet\\.","single_page_header":"opc-next-page"}]}`

func relationPin(grantOp string) resolutionjudge.RelationPin {
	return resolutionjudge.RelationPin{Profile: json.RawMessage(relProfile), Field: "subnetId", ReadPath: "/20160918/vnicAttachments", ScopeQueryKey: "compartmentId",
		NameQueryKey: "instanceId", GrantOperation: grantOp}
}

// withCreate is pol with the create pin changed by f.
func withCreate(pol m5evidence.Policy, f func(*m5evidence.CreatePins)) m5evidence.Policy {
	c := *pol.Create
	f(&c)
	pol.Create = &c
	return pol
}

// The relation reads an adoption rests on are each pinned and each held by a grant of their own pinned read, in the order of their members; a
// relation pin that is not one is an incomplete policy.
func TestTheRelationReadsOfAnAdoptionAreHeldToTheirPins(t *testing.T) {
	// a pin that is not one is refused, a pin that is one is no reason to refuse an adoption that rests on the list read alone
	d := newDeleteWorld(t)
	good := d.listPackage(adoptedItem)
	bad := relationPin("list_attachments")
	bad.Field = "vcnId"
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(good), withCreate(d.policy(), func(c *m5evidence.CreatePins) {
		c.ParentRelations = map[string]resolutionjudge.RelationPin{"subnetId": bad}
	})), adoptionChecks, m5evidence.ReasonPolicyIncomplete, "adoption")
	r := m5evidence.VerifyAdoption(mapFS(good), withCreate(d.policy(), func(c *m5evidence.CreatePins) {
		c.ParentRelations = map[string]resolutionjudge.RelationPin{"subnetId": relationPin("list_attachments")}
	}))
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// a bundle of the list read and relation reads of two pinned members, each granted under its own pinned read
	bundled := func(d *deleteWorld, ops map[string]string) map[string][]byte {
		list := d.read(adoptedItem, delSeqReq-1)
		grants := map[string]any{}
		related := map[string][]byte{}
		seq := delSeqReq - 2
		for m, op := range ops {
			ev := d.read(`[{"m":"`+m+`"}]`, seq)
			seq--
			related[m] = ev
			rd, err := resolutionjudge.ReadInteractionDigest(ev)
			require.NoError(t, err)
			grants[rd] = readGrant(op)
		}
		lrd, err := resolutionjudge.ReadInteractionDigest(list)
		require.NoError(t, err)
		grants[lrd] = readGrant(delRead)
		ev, err := resolutionjudge.AssembleAdoption(list, related)
		require.NoError(t, err)
		return d.adoptionPackageOn(ev, js(t, grants), lrd)
	}
	pinned := func(d *deleteWorld) m5evidence.Policy {
		return withCreate(d.policy(), func(c *m5evidence.CreatePins) {
			c.ParentRelations = map[string]resolutionjudge.RelationPin{"subnetId": relationPin("list_attachments"), "vnicId": relationPin("list_vnics")}
		})
	}
	d2 := newDeleteWorld(t)
	two := bundled(d2, map[string]string{"subnetId": "list_attachments", "vnicId": "list_vnics"})
	for i := 0; i < 16; i++ { // the members are read in their order, whatever order a map gives them in
		r := m5evidence.VerifyAdoption(mapFS(two), pinned(d2))
		require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
	}
	// each read is granted under its own pinned read, not under another's
	d3 := newDeleteWorld(t)
	swapped := bundled(d3, map[string]string{"subnetId": "list_vnics", "vnicId": "list_attachments"})
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(swapped), pinned(d3)), adoptionChecks, m5evidence.ReasonCreateTargetMismatch, "adoption")
	// a relation read of a member the policy does not pin is not taken, however its authority is kept
	d4 := newDeleteWorld(t)
	unpinned := bundled(d4, map[string]string{"subnetId": ""})
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(unpinned), d4.policy()), adoptionChecks, m5evidence.ReasonCreateTargetMismatch, "adoption")
}

// parentsPolicy is the policy of d with references pinned (member -> the create operation of the parent's kind) shown by the listed element
// at fields (member -> member of the element).
func parentsPolicy(d *deleteWorld, refs, fields map[string]string) m5evidence.Policy {
	return withCreate(d.policy(), func(c *m5evidence.CreatePins) { c.References, c.ParentFields = refs, fields })
}

const parentRealization = "sha256:1212121212121212121212121212121212121212121212121212121212121212"

// adoptedParent is the ledger entry of an adoption of obj whose target is of the kind targetOp and whose logical target of the kind logicalOp.
func adoptedParent(obj, targetOp, logicalOp string) []map[string]any {
	return []map[string]any{{"state": "ADOPTED", "approval_digest": hexOf([]byte("ap-" + obj)), "decision_digest": hexOf([]byte("dec-" + obj)),
		"target": targetOp + "|adopt@" + e2eScope + "/" + obj + "/" + obj, "object": "obj|" + obj, "logical": logicalOp + "|create@" + e2eScope + "/" + obj,
		"evidence_digest": hexOf([]byte("ev-" + obj)), "realization": parentRealization}}
}

// boundParent is the ledger entries of a create of obj of the kind op that took effect and was bound to it.
func boundParent(obj, op string) []map[string]any {
	ap, dec, tgt := hexOf([]byte("ap-"+obj)), hexOf([]byte("dec-"+obj)), op+"|create@"+e2eScope+"/"+obj
	return []map[string]any{
		{"state": "RESERVED", "approval_digest": ap, "decision_digest": dec, "target": tgt, "creates": true},
		{"state": "COMPLETED", "approval_digest": ap, "decision_digest": dec, "target": tgt, "status": 201},
		{"state": "BOUND", "approval_digest": ap, "decision_digest": dec, "target": tgt, "object": "obj|" + obj, "evidence_digest": hexOf([]byte("ev-" + obj)),
			"realization": parentRealization},
	}
}

// withParents is files with a ledger that holds the entries before ahead of the adoption's, and the adoption's ADOPTED entry recording the
// parent objects refs under the realization of the parents; the chain and the high-water mark are rebuilt.
func withParents(t *testing.T, files map[string][]byte, before []map[string]any, refs string) map[string][]byte {
	t.Helper()
	files = copyFiles(files)
	entries := append([]map[string]any{}, before...)
	for _, line := range splitLines(files["ledger.log"]) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(line, &m))
		if m["state"] == "ADOPTED" && refs != "" {
			m["refs"], m["realization"] = refs, parentRealization
		}
		entries = append(entries, m)
	}
	prev := "sha256:" + strings.Repeat("0", 64)
	var buf []byte
	for i, m := range entries {
		m["seq"], m["prev_digest"] = i+1, prev
		b := js(t, m)
		buf = append(append(buf, b...), '\n')
		prev = hexOf(b)
	}
	files["ledger.log"] = buf
	files["ledger.highwater"] = js(t, map[string]any{"seq": len(entries), "head_digest": prev})
	return files
}

const parentItem = `[{"id":"` + delRes + `","display-name":"` + e2eName + `","state":"AVAILABLE","subnetId":"parent-1","otherId":"parent-2"}]`

// The parents of an adopted object are the ones the host's read shows, recorded by the ledger, each held before the adoption by a create or
// an adoption of the parent's kind.
func TestTheParentsOfAnAdoptionAreTheReadsAndTheLedgers(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(parentItem, nil)
	refs := map[string]string{"subnetId": "create-subnet"}
	fields := map[string]string{"subnetId": "subnetId"}
	pol := parentsPolicy(d, refs, fields)

	// held by an adoption, or by a create bound to it, of the parent's kind
	for name, before := range map[string][]map[string]any{
		"adopted": adoptedParent("parent-1", "create-subnet", "create-subnet"),
		"created": boundParent("parent-1", "create-subnet"),
	} {
		t.Run(name, func(t *testing.T) {
			r := m5evidence.VerifyAdoption(mapFS(withParents(t, good, before, "obj|parent-1")), pol)
			require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
		})
	}
	// held, but not by the parent's kind
	for name, before := range map[string][]map[string]any{
		"adopted as another kind": adoptedParent("parent-1", "create-subnet", "create-other"),
		"created as another kind": boundParent("parent-1", "create-other"),
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, m5evidence.VerifyAdoption(mapFS(withParents(t, good, before, "obj|parent-1")), pol), adoptionChecks, m5evidence.ReasonReferenceUnbound, "ledger")
		})
	}
	// held as another kind, while another object is adopted as the parent's kind
	mixed := append(adoptedParent("parent-1", "create-subnet", "create-other"), adoptedParent("parent-9", "create-subnet", "create-subnet")...)
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(withParents(t, good, mixed, "obj|parent-1")), pol), adoptionChecks, m5evidence.ReasonReferenceUnbound, "ledger")

	// the ledger records no parent, or another one than the read shows; a parent held on the ledger is not recorded for the adoption by that
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(good), pol), adoptionChecks, m5evidence.ReasonReferenceUnbound, "ledger")
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(withParents(t, good, adoptedParent("parent-1", "create-subnet", "create-subnet"), "")), pol),
		adoptionChecks, m5evidence.ReasonReferenceUnbound, "ledger")
	other := append(adoptedParent("parent-1", "create-subnet", "create-subnet"), adoptedParent("parent-2", "create-subnet", "create-subnet")...)
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(withParents(t, good, other, "obj|parent-2")), pol), adoptionChecks, m5evidence.ReasonReferenceUnbound, "ledger")

	// two members that name one parent are one parent
	same := parentsPolicy(d, map[string]string{"subnetId": "create-subnet", "subnetAlias": "create-subnet"}, map[string]string{"subnetId": "subnetId", "subnetAlias": "subnetId"})
	r := m5evidence.VerifyAdoption(mapFS(withParents(t, good, adoptedParent("parent-1", "create-subnet", "create-subnet"), "obj|parent-1")), same)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// two parents, compared as sets: the ledger's order and the members' order are neither of them sorted
	two := parentsPolicy(d, map[string]string{"a": "create-subnet", "b": "create-subnet"}, map[string]string{"a": "otherId", "b": "subnetId"})
	r = m5evidence.VerifyAdoption(mapFS(withParents(t, good, other, "obj|parent-2 obj|parent-1")), two)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
}

// A pinned reference is shown by the listed element or by a pinned relation read; a reference shown by neither is an incomplete policy, and an
// element that does not show the parent shows no adoption.
func TestAnAdoptionsReferenceIsShownOrNotAdopted(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(parentItem, nil)
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(good), parentsPolicy(d, map[string]string{"subnetId": "create-subnet"}, nil)),
		adoptionChecks, m5evidence.ReasonPolicyIncomplete, "adoption")
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(good), parentsPolicy(d, map[string]string{"subnetId": "create-subnet"}, map[string]string{"subnetId": "vcnId"})),
		adoptionChecks, m5evidence.ReasonAdoptionNotShown, "adoption")
	// pinned as a relation read, which the evidence does not carry
	rel := withCreate(d.policy(), func(c *m5evidence.CreatePins) {
		c.References = map[string]string{"subnetId": "create-subnet"}
		c.ParentRelations = map[string]resolutionjudge.RelationPin{"subnetId": relationPin("list_attachments")}
	})
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(good), rel), adoptionChecks, m5evidence.ReasonAdoptionNotShown, "adoption")
}

// The ledger holds the adoption's Approval once, as ADOPTED; a ledger that is not one is corrupt.
func TestTheAdoptionLedgerHoldsTheApprovalAsAdoptedOnly(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(adoptedItem, nil)
	files := copyFiles(good)
	files["ledger.log"] = []byte("")
	refusedBy(t, m5evidence.VerifyAdoption(mapFS(files), d.policy()), adoptionChecks, approvalid.CodeLedgerCorrupt, "ledger")

	files = copyFiles(good)
	rechainEntries(t, files, func(_ string, m map[string]any) {
		m["state"], m["creates"] = "RESERVED", true
		delete(m, "object")
		delete(m, "logical")
		delete(m, "evidence_digest")
	})
	r := m5evidence.VerifyAdoption(mapFS(files), d.policy())
	refusedBy(t, r, adoptionChecks, m5evidence.ReasonChainGap, "ledger")
	assert.Contains(t, r.Detail, "as RESERVED", "the refusal names what the ledger recorded the approval as")
}
