package m5evidence_test

// create_verify_mutation_test.go holds the create and resolution packages, and the create pins of a policy file, to each of their checks one
// at a time: every case departs from a real package of the synthetic world (or from a policy file) in exactly one respect, keeps the proof
// chain honest over the changed files, and names the code and the check that refuses it, or shows that it is accepted.

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/realizationrel"
)

// createChecks and resolutionChecks are the checks of a create and of a resolution package, in the order they run.
var (
	createChecks = []string{"manifest", "retention", "secrets", "record", "approval-chain", "revocation-monotone", "digests", "create-gates", "record-claims",
		"derivation", "execution", "ledger", "evidence-set", "proof-chain"}
	resolutionChecks = []string{"manifest", "format", "retention", "secrets", "record", "approval-chain", "revocation-monotone", "digests", "resolution-gates",
		"original-attempt", "read-origin", "record-claims", "ledger", "proof-chain"}
	createProofSteps     = [][2]string{{"absence", "absence.json"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}, {"execute", "execute_result.json"}}
	resolutionProofSteps = [][2]string{{"evidence", "evidence.bin"}, {"decision", "decision.json"}, {"approval", "approval.json"}, {"record", "record.json"}}
)

// verifyCreateProven verifies files under pol with the proof chain rebuilt over them.
func verifyCreateProven(t *testing.T, files map[string][]byte, pol m5evidence.Policy) m5evidence.Result {
	files = copyFiles(files)
	files["proof.json"] = proof(t, files, createProofSteps)
	return m5evidence.VerifyCreate(mapFS(files), pol)
}

// goodCreate is a real create of the synthetic world and its package.
func goodCreate(t *testing.T) (*world, map[string][]byte) {
	x := newWorld(t)
	good := x.createPackage(x.create(e2eName))
	r := m5evidence.VerifyCreate(mapFS(good), x.policy())
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
	require.Equal(t, createChecks, r.Checks)
	return x, good
}

// policyWithCreate is the recorded policy file with the members of its create_target changed by f, parsed.
func policyWithCreate(t *testing.T, f func(map[string]any)) (m5evidence.Policy, error) {
	_, _, raw := fixturePackage(t, "e3-bind", "binding")
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	f(m["create_target"].(map[string]any))
	return m5evidence.ParsePolicy(js(t, m))
}

func relationPinDoc(t *testing.T) map[string]any {
	var profile any
	require.NoError(t, json.Unmarshal([]byte(relProfile), &profile))
	return map[string]any{"profile": profile, "field": "subnetId", "read_path": "/20160918/vnicAttachments", "scope_query_key": "compartmentId",
		"name_query_key": "instanceId", "grant_operation": "list_attachments"}
}

// The create pins of a policy file are read strictly: a reference, a parent field and a relation pin each need a member and a value that is
// one; a relation pin that parses is kept.
func TestTheCreatePinsOfAPolicyFileAreReadStrictly(t *testing.T) {
	p, err := policyWithCreate(t, func(c map[string]any) { c["parent_relations"] = map[string]any{"subnetId": relationPinDoc(t)} })
	require.NoError(t, err)
	require.NotNil(t, p.Create)
	require.Contains(t, p.Create.ParentRelations, "subnetId")
	require.Equal(t, "list_attachments", p.Create.ParentRelations["subnetId"].GrantOperation)
	// the pins of the recorded policy file are read as written
	require.Equal(t, m5evidence.CreatePins{Operation: "create_vcn", Method: "POST", Path: "/20160918/vcns", BindingDigest: otherDigest("8"),
		Scopes: []string{"ocid1.compartment.oc1..c"}, ScopePath: "compartment", NamePath: "name", CorrelationPath: "tags.cic_approval",
		ParentRelations: p.Create.ParentRelations}, *p.Create)

	for name, f := range map[string]func(map[string]any){
		"a reference without a member":    func(c map[string]any) { c["references"] = map[string]any{"": "create_subnet"} },
		"a parent field without a member": func(c map[string]any) { c["parent_fields"] = map[string]any{"": "subnetId"} },
		"relations that are no object":    func(c map[string]any) { c["parent_relations"] = []any{relationPinDoc(t)} },
		"a relation pin without a member": func(c map[string]any) { c["parent_relations"] = map[string]any{"": relationPinDoc(t)} },
		"a relation pin with an unknown member": func(c map[string]any) {
			pin := relationPinDoc(t)
			pin["extra"] = "x"
			c["parent_relations"] = map[string]any{"subnetId": pin}
		},
		"a relation pin that does not parse": func(c map[string]any) {
			pin := relationPinDoc(t)
			pin["field"] = "vcnId"
			c["parent_relations"] = map[string]any{"subnetId": pin}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := policyWithCreate(t, f)
			require.Error(t, err)
			require.Nil(t, p.Create)
		})
	}
}

// A create pin without scopes is not a complete pin.
func TestACreatePinWithoutScopesIsIncomplete(t *testing.T) {
	x, good := goodCreate(t)
	pol := withCreate(x.policy(), func(c *m5evidence.CreatePins) { c.Scopes = nil })
	refusedBy(t, m5evidence.VerifyCreate(mapFS(good), pol), createChecks, m5evidence.ReasonPolicyIncomplete, "create-gates")
}

// The create record is read strictly, by the record check itself.
func TestTheCreateRecordIsReadStrictly(t *testing.T) {
	x, good := goodCreate(t)
	for name, f := range map[string]func(map[string]any){
		"an unknown member":       func(m map[string]any) { m["unknown"] = "member" },
		"another kind":            func(m map[string]any) { m["kind"] = "CICM5RecordV0" },
		"no method":               func(m map[string]any) { delete(m, "method") },
		"a bundle version string": func(m map[string]any) { m["bundle_version"] = "5" },
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, verifyCreateProven(t, editRecord(t, good, f, nil), x.policy()), createChecks, m5evidence.ReasonEvidenceMalformed, "record")
		})
	}
	files := copyFiles(good)
	files["record.json"] = []byte(strings.Replace(string(good["record.json"]), `"bundle_version":`, `"x":1.5,"bundle_version":`, 1))
	require.NotEqual(t, string(good["record.json"]), string(files["record.json"]))
	refusedBy(t, verifyCreateProven(t, files, x.policy()), createChecks, m5evidence.ReasonNumberNotSupported, "record")

	// a package of the format that names the host's record of the send must name it
	v1 := copyFiles(good)
	v1["manifest.json"] = js(t, map[string]any{"format": m5evidence.CreateFormatIDv1})
	refusedBy(t, verifyCreateProven(t, v1, x.policy()), createChecks, m5evidence.ReasonEvidenceMalformed, "record")
}

// The record's revocation digest is the current bundle's, and a signing time is required where the policy requires one.
func TestTheCreateRecordClaimsAreHeldToTheBundleAndThePolicy(t *testing.T) {
	x, good := goodCreate(t)
	refusedBy(t, verifyCreateProven(t, editRecord(t, good, func(m map[string]any) { m["revokes_digest"] = otherDigest("7") }, nil), x.policy()),
		createChecks, approvalid.CodeBundleMismatch, "record-claims")
	pol := x.policy()
	pol.RecordSignedAt = true
	refusedBy(t, m5evidence.VerifyCreate(mapFS(good), pol), createChecks, m5evidence.ReasonSignedAtMissing, "record-claims")
	r := verifyCreateProven(t, editRecord(t, good, func(m map[string]any) { m["signed_at"] = "2026-12-12T10:30:00Z" }, nil), pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
}

// The retained desired state is the one the Decision names, and one the verifier reads; a Decision of another derivation is not reproduced.
func TestTheCreateGatesHoldTheDesiredStateAndTheDerivation(t *testing.T) {
	x, good := goodCreate(t)
	pol := x.policy()
	refusedBy(t, verifyCreateProven(t, x.forge(good, func(d map[string]any) { d["derivation_id"] = "cic-derive-other-v9" }, nil), pol),
		createChecks, approvalid.CodeDerivationUnsupported, "create-gates")

	files := copyFiles(good)
	files["scs.json"] = []byte(strings.Replace(string(good["scs.json"]), `"to":10`, `"to":10.5`, 1))
	require.NotEqual(t, string(good["scs.json"]), string(files["scs.json"]))
	refusedBy(t, m5evidence.VerifyCreate(mapFS(files), pol), createChecks, m5evidence.ReasonNumberNotSupported, "create-gates")

	files = copyFiles(good)
	files["scs.json"] = []byte(strings.Replace(string(good["scs.json"]), `"to":10`, `"to":11`, 1))
	require.NotEqual(t, string(good["scs.json"]), string(files["scs.json"]))
	refusedBy(t, m5evidence.VerifyCreate(mapFS(files), pol), createChecks, approvalid.CodeSCSDigestMismatch, "create-gates")

	// a document the Decision names that is not a desired state
	notSCS := js(t, map[string]any{"kind": "CICOther", "changes": map[string]any{}})
	files = x.forge(good, func(d map[string]any) { d["scs_digest"] = hexOf(notSCS) }, nil)
	files["scs.json"] = notSCS
	refusedBy(t, verifyCreateProven(t, files, pol), createChecks, m5evidence.ReasonEvidenceMalformed, "create-gates")
}

// forgeAbsence re-issues the create with the absence evidence abs, named by the Decision and the record.
func (x *world) forgeAbsence(good map[string][]byte, abs []byte) map[string][]byte {
	files := x.reissue(good, func(d map[string]any) { d["absence_digest"] = hexOf(abs) }, nil, nil, nil, "")
	files["absence.json"] = abs
	return files
}

// The absence evidence the Decision names is about the Decision's scope and name, and is one.
func TestTheAbsenceOfACreateIsHeldToItsDecision(t *testing.T) {
	x, good := goodCreate(t)
	pol := x.policy()
	abs := func(m map[string]any) []byte {
		base := map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": e2eScope, "logical_target": e2eName}
		for k, v := range m {
			base[k] = v
		}
		return js(t, base)
	}
	r := verifyCreateProven(t, x.forgeAbsence(good, abs(nil)), pol)
	require.True(t, r.Accepted, "the forged create with its own absence: %s %s", r.Code, r.Detail)

	for name, c := range map[string]struct {
		raw  []byte
		code string
	}{
		"another scope":       {abs(map[string]any{"scope_id": "scope-z"}), m5evidence.ReasonAbsenceMismatch},
		"another name":        {abs(map[string]any{"logical_target": "vcn-other"}), m5evidence.ReasonAbsenceMismatch},
		"another kind":        {abs(map[string]any{"kind": "CICPresenceEvidenceV0"}), m5evidence.ReasonEvidenceMalformed},
		"a member more":       {abs(map[string]any{"seen_at": "2026-12-12T10:00:00Z"}), m5evidence.ReasonEvidenceMalformed},
		"no object":           {[]byte(`["CICAbsenceEvidenceV0"]`), m5evidence.ReasonEvidenceMalformed},
		"a number of no form": {[]byte(`{"kind":"CICAbsenceEvidenceV0","logical_target":"vcn-main","n":1.5,"scope_id":"scope-a"}`), m5evidence.ReasonNumberNotSupported},
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, verifyCreateProven(t, x.forgeAbsence(good, c.raw), pol), createChecks, c.code, "create-gates")
		})
	}
}

// The body is derived with the marker at the pinned path, which the desired state may not set itself, and from a desired state the derivation
// takes.
func TestTheCreateDerivationRefusesWhatItCannotDerive(t *testing.T) {
	x, good := goodCreate(t)
	pol := withCreate(x.policy(), func(c *m5evidence.CreatePins) { c.CorrelationPath = "opts.name" })
	refusedBy(t, m5evidence.VerifyCreate(mapFS(good), pol), createChecks, m5evidence.ReasonEvidenceMalformed, "derivation")

	locked := x.refCreate(good, map[string]any{"opts.locked": map[string]any{"to": "yes"}}, nil, nil, "")
	r := verifyCreateProven(t, locked, x.policy())
	refusedBy(t, r, createChecks, m5evidence.ReasonPRRDerivationMismatch, "derivation")
	require.Contains(t, r.Detail, "derivation:", "refused by the derivation, not by a comparison of bodies")
}

// chainLedger is files with the ledger made of entries, renumbered and rechained, its high-water mark at the last.
func chainLedger(t *testing.T, files map[string][]byte, entries []map[string]any) map[string][]byte {
	t.Helper()
	files = copyFiles(files)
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

func ledgerEntries(t *testing.T, raw []byte) []map[string]any {
	var out []map[string]any
	for _, line := range splitLines(raw) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(line, &m))
		out = append(out, m)
	}
	return out
}

// The derivation reads the create's own reservation from the ledger: a ledger that holds none is a gap.
func TestACreateWithoutItsReservationIsNotDerived(t *testing.T) {
	x, good := goodCreate(t)
	var rec map[string]any
	require.NoError(t, json.Unmarshal(good["record.json"], &rec))
	entries := ledgerEntries(t, good["ledger.log"])
	for _, e := range entries {
		if e["approval_digest"] == rec["approval_digest"] {
			e["approval_digest"] = otherDigest("8")
		}
	}
	refusedBy(t, m5evidence.VerifyCreate(mapFS(chainLedger(t, good, entries)), x.policy()), createChecks, m5evidence.ReasonChainGap, "derivation")
}

// refCreate re-issues the create with the changes of the desired state set to changes (member -> change), each member of resolved given its
// parent's identifier in the body, and the ledger holding the entries before ahead of the create's own, whose reservation names the parent
// objects refs.
func (x *world) refCreate(good map[string][]byte, changes map[string]any, resolved map[string]string, before []map[string]any, refs string) map[string][]byte {
	return x.reissue(good, nil, changes, resolved, before, refs)
}

// reissue re-issues the create of good as the controller would have made it: the Decision changed by decMut and its desired state by changes
// (member -> change), re-signed; the body derived again for the new Approval's marker, with each member of resolved given its parent's
// identifier (when the desired state derives at all; otherwise the body is kept); and the ledger holding the entries before ahead of the
// create's own entries, which name the new Approval, its reservation naming the parent objects refs.
func (x *world) reissue(good map[string][]byte, decMut func(map[string]any), changes map[string]any, resolved map[string]string, before []map[string]any, refs string) map[string][]byte {
	t := x.t
	var old map[string]any
	require.NoError(t, json.Unmarshal(good["record.json"], &old))
	files := x.forge(good, decMut, func(s map[string]any) {
		for m, c := range changes {
			s["changes"].(map[string]any)[m] = c
		}
	})
	ap, err := approval.ParseApproval(files["approval.json"])
	require.NoError(t, err)
	apd, err := ap.Payload.Digest()
	require.NoError(t, err)
	var rec map[string]any
	require.NoError(t, json.Unmarshal(files["record.json"], &rec))
	scs, err := realizationrel.ParseSCS(files["scs.json"])
	require.NoError(t, err)
	for m, id := range resolved {
		scs, err = scs.WithResolved(m, id)
		require.NoError(t, err)
	}
	scs, err = scs.WithCorrelation(x.pins.CorrelationPath, apd)
	require.NoError(t, err)
	if exp, err := realizationrel.DeriveCreate(x.a, scs); err == nil {
		files["sent_body.bin"] = exp.CanonicalBytes
		files = editRecord(t, files, func(m map[string]any) {
			m["expected_prr_digest"], m["actual_prr_digest"], m["request_body_sha256"] = exp.CanonicalPRRDigest, exp.CanonicalPRRDigest, hexOf(exp.CanonicalBytes)
		}, nil)
	}
	entries := append([]map[string]any{}, before...)
	for _, e := range ledgerEntries(t, good["ledger.log"]) {
		if e["approval_digest"] == old["approval_digest"] {
			e["approval_digest"], e["decision_digest"] = apd, rec["decision_digest"]
			if e["state"] == "RESERVED" && refs != "" {
				e["refs"], e["realization"] = refs, parentRealization
			}
		}
		entries = append(entries, e)
	}
	files = chainLedger(t, files, entries)
	files["proof.json"] = proof(t, files, createProofSteps)
	return files
}

func refTo(logical string) map[string]any {
	return map[string]any{"to": "cic-ref:" + e2eScope + ":" + logical}
}

// A create that refers to a parent is derived with the parent's identifier, taken from the ledger's binding of the parent's kind and name made
// before the create was reserved, and its reservation names exactly those parents.
func TestACreateIsDerivedWithTheParentsTheLedgerBinds(t *testing.T) {
	x, good := goodCreate(t)
	pol := withCreate(x.policy(), func(c *m5evidence.CreatePins) { c.References = map[string]string{"opts.vcn": "create-vcn"} })
	one := map[string]any{"opts.vcn": refTo("parent-1")}
	ids := map[string]string{"opts.vcn": "parent-1"}

	for name, before := range map[string][]map[string]any{
		"created": boundParent("parent-1", "create-vcn"),
		"adopted": adoptedParent("parent-1", "create-vcn", "create-vcn"),
	} {
		t.Run(name, func(t *testing.T) {
			files := x.refCreate(good, one, ids, before, "obj|parent-1")
			r, f := m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(files), pol)
			require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
			require.Equal(t, []m5evidence.Role{{Member: "opts.vcn", Op: "create-vcn", Token: "cic-ref:" + e2eScope + ":parent-1"}}, f.Roles)
		})
	}

	// the parent is not bound under the referenced kind and name before the reservation
	renamed := boundParent("parent-1", "create-vcn")
	for _, e := range renamed {
		e["target"] = "create-vcn|create@" + e2eScope + "/parent-y"
	}
	for name, before := range map[string][]map[string]any{
		"created under another name": renamed,
		"created as another kind":    boundParent("parent-1", "create-other"),
		"adopted under another name": adoptedParent("parent-1", "create-vcn", "create-other"),
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, x.verifyRef(good, one, ids, before, "obj|parent-1", pol), createChecks, m5evidence.ReasonReferenceUnbound, "derivation")
		})
	}

	// the reservation names no parent, or another one than the reference
	refusedBy(t, x.verifyRef(good, one, ids, boundParent("parent-1", "create-vcn"), "", pol), createChecks, m5evidence.ReasonReferenceUnbound, "derivation")
	two := append(boundParent("parent-1", "create-vcn"), boundParent("parent-2", "create-vcn")...)
	refusedBy(t, x.verifyRef(good, one, ids, two, "obj|parent-2", pol), createChecks, m5evidence.ReasonReferenceUnbound, "derivation")

	// a binding that names no identifier gives the desired state none
	empty := boundParent("parent-1", "create-vcn")
	empty[2]["object"] = "obj|"
	refusedBy(t, x.verifyRef(good, one, nil, empty, "", pol), createChecks, m5evidence.ReasonEvidenceMalformed, "derivation")
}

func (x *world) verifyRef(good map[string][]byte, changes map[string]any, resolved map[string]string, before []map[string]any, refs string, pol m5evidence.Policy) m5evidence.Result {
	return m5evidence.VerifyCreate(mapFS(x.refCreate(good, changes, resolved, before, refs)), pol)
}

// Two references are resolved each to its parent; the ledger and the members need not be in the same order, and the roles are the members'.
func TestACreateWithTwoParentsIsDerivedWithBoth(t *testing.T) {
	x, good := goodCreate(t)
	pol := withCreate(x.policy(), func(c *m5evidence.CreatePins) {
		c.References = map[string]string{"opts.a": "create-vcn", "opts.b": "create-vcn"}
	})
	files := x.refCreate(good, map[string]any{"opts.a": refTo("parent-2"), "opts.b": refTo("parent-1")}, map[string]string{"opts.a": "parent-2", "opts.b": "parent-1"},
		append(boundParent("parent-1", "create-vcn"), boundParent("parent-2", "create-vcn")...), "obj|parent-2 obj|parent-1")
	want := []m5evidence.Role{{Member: "opts.a", Op: "create-vcn", Token: "cic-ref:" + e2eScope + ":parent-2"}, {Member: "opts.b", Op: "create-vcn", Token: "cic-ref:" + e2eScope + ":parent-1"}}
	for i := 0; i < 16; i++ { // the members are taken in their order, whatever order a map gives them in
		r, f := m5evidence.VerifyFacts(m5evidence.KindCreate, mapFS(files), pol)
		require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)
		require.Equal(t, want, f.Roles)
	}
}

// A reference is pinned by the policy and is a well-formed reference, never an identifier the desired state carries.
func TestACreatesReferenceIsPinnedAndAReference(t *testing.T) {
	x, good := goodCreate(t)
	pol := withCreate(x.policy(), func(c *m5evidence.CreatePins) { c.References = map[string]string{"opts.vcn": "create-vcn"} })
	parent := boundParent("parent-1", "create-vcn")
	refusedBy(t, x.verifyRef(good, map[string]any{"opts.vcn": refTo("parent-1")}, nil, parent, "obj|parent-1", x.policy()),
		createChecks, m5evidence.ReasonReferenceNotPinned, "derivation")
	for name, c := range map[string]struct {
		change any
		code   string
	}{
		"an identifier":         {map[string]any{"to": "parent-1"}, m5evidence.ReasonReferenceLiteral},
		"a reference with from": {map[string]any{"from": "parent-0", "to": "cic-ref:" + e2eScope + ":parent-1"}, m5evidence.ReasonReferenceLiteral},
		"no name":               {map[string]any{"to": "cic-ref:" + e2eScope}, m5evidence.ReasonReferenceNotPinned},
		"an empty scope":        {map[string]any{"to": "cic-ref::parent-1"}, m5evidence.ReasonReferenceNotPinned},
		"an empty name":         {map[string]any{"to": "cic-ref:" + e2eScope + ":"}, m5evidence.ReasonReferenceNotPinned},
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, x.verifyRef(good, map[string]any{"opts.vcn": c.change}, nil, parent, "obj|parent-1", pol), createChecks, c.code, "derivation")
		})
	}
}

// verifyResolutionProven verifies files under pol with the proof chain rebuilt over them.
func verifyResolutionProven(t *testing.T, files map[string][]byte, pol m5evidence.Policy) m5evidence.Result {
	files = copyFiles(files)
	files["proof.json"] = proof(t, files, resolutionProofSteps)
	return m5evidence.VerifyResolution(mapFS(files), pol)
}

// The resolution record is read strictly, by the record check itself.
func TestTheResolutionRecordIsReadStrictly(t *testing.T) {
	x := newWorld(t)
	good, _ := x.resolve(x.uncertain(e2eName), "NOT_EFFECTED", []byte("nothing there"))
	require.True(t, verifyResolutionProven(t, editRecord(t, good, func(map[string]any) {}, nil), x.policy()).Accepted, "the record re-encoded is the same record")
	for name, f := range map[string]func(map[string]any){
		"an unknown member":       func(m map[string]any) { m["unknown"] = "member" },
		"another kind":            func(m map[string]any) { m["kind"] = "CICM5CreateRecordV0" },
		"no revokes digest":       func(m map[string]any) { delete(m, "revokes_digest") },
		"a bundle version string": func(m map[string]any) { m["bundle_version"] = "5" },
	} {
		t.Run(name, func(t *testing.T) {
			refusedBy(t, verifyResolutionProven(t, editRecord(t, good, f, nil), x.policy()), resolutionChecks, m5evidence.ReasonEvidenceMalformed, "record")
		})
	}
	files := copyFiles(good)
	files["record.json"] = []byte(strings.Replace(string(good["record.json"]), `"bundle_version":`, `"x":1.5,"bundle_version":`, 1))
	require.NotEqual(t, string(good["record.json"]), string(files["record.json"]))
	refusedBy(t, verifyResolutionProven(t, files, x.policy()), resolutionChecks, m5evidence.ReasonNumberNotSupported, "record")
}

// An update operation pins only the targets of that operation.
func TestAnUpdateOperationPinsItsOwnTargetsOnly(t *testing.T) {
	x := newWorld(t)
	good, _ := x.resolve(x.uncertain(e2eName), "NOT_EFFECTED", []byte("nothing there"))
	pol := x.policy()
	pol.Create, pol.UpdateOperation = nil, "update-synthetic"
	refusedBy(t, m5evidence.VerifyResolution(mapFS(good), pol), resolutionChecks, m5evidence.ReasonResolutionTargetMismatch, "resolution-gates")
}

// The ledger of a resolution is read for the write the Decision names, among the others the ledger holds; it holds that write's reservation,
// its UNCERTAIN entry and its resolution, all on the Decision's target.
func TestTheResolutionLedgerIsReadForTheWriteItNames(t *testing.T) {
	x := newWorld(t)
	good, _ := x.resolve(x.uncertain(e2eName), "NOT_EFFECTED", []byte("nothing there"))
	pol := x.policy()

	// a later create on the same ledger
	x.snd.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{InteractionDigest: hexOf([]byte("the host record of the later send")), Date: "Sat, 12 Dec 2026 10:40:00 GMT", Status: 201, ETag: "etag-l", OpcRequestID: "opc-l"}, nil
	}
	later := copyFiles(good)
	x.create("vcn-later")
	x.common(later)
	require.NotEqual(t, string(good["ledger.log"]), string(later["ledger.log"]))
	r := m5evidence.VerifyResolution(mapFS(later), pol)
	require.True(t, r.Accepted, "%s: %s", r.Code, r.Detail)

	// the ledger before the resolution was written
	entries := ledgerEntries(t, good["ledger.log"])
	require.Equal(t, "RESOLVED", entries[len(entries)-1]["state"])
	refusedBy(t, m5evidence.VerifyResolution(mapFS(chainLedger(t, good, entries[:len(entries)-1])), pol), resolutionChecks, m5evidence.ReasonChainGap, "ledger")

	// the write was reserved on another target than the one it was resolved on
	entries = ledgerEntries(t, good["ledger.log"])
	for _, e := range entries {
		if e["state"] == "RESERVED" {
			e["target"] = "create-synthetic|create@" + e2eScope + "/vcn-other"
		}
	}
	refusedBy(t, m5evidence.VerifyResolution(mapFS(chainLedger(t, good, entries)), pol), resolutionChecks, m5evidence.ReasonChainGap, "ledger")
}

// A resolution of the format that carries its attempt names the attempt, the read and its authority in the record, each a digest.
func TestTheResolutionRecordOfFormatOneNamesItsDigests(t *testing.T) {
	x := newWorld(t)
	_, in := x.resolve(x.uncertain(e2eName), "EFFECTED", observation(`[{"id":"ocid1.thing.a","display-name":"`+e2eName+`"}]`))
	grant := js(t, map[string]any{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": "list-things", "HostBoundary": "sign+send", "Effect": "external-read"})
	a := &pkgwriter.Attempt{Decision: x.decRaw, Approval: x.apRaw, SCS: x.scsRaw, Contract: x.raw, Absence: x.absence, Sent: x.body, AuthorizedAt: x.w.Now,
		Reason: "connection reset", Method: "POST", Path: "/synthetic/things", Module: js(t, map[string]any{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")),
			"ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")), "Operation": "create-synthetic", "HostBoundary": "sign+send", "Effect": "external-write"}),
		ReadAuthz: grant}
	dir := filepath.Join(t.TempDir(), "r1")
	require.NoError(t, pkgwriter.WriteResolution(dir, pkgwriter.Resolution{Input: in, Attempt: a}, x.material(), nil))
	files := packageFilesOf(t, dir)
	require.True(t, m5evidence.VerifyResolution(mapFS(files), x.policy()).Accepted)
	for _, member := range []string{"attempt_digest", "read_interaction_digest", "read_authz_digest"} {
		t.Run(member, func(t *testing.T) {
			r := m5evidence.VerifyResolution(mapFS(editRecord(t, files, func(m map[string]any) { m[member] = "sha256:abc" }, nil)), x.policy())
			refusedBy(t, r, resolutionChecks, m5evidence.ReasonEvidenceMalformed, "record")
		})
	}
}
