package m5evidence_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// adoptionFiles makes an adoption on the evidence (default: a read that lists delRes under the logical name) and returns the package the
// writer made of it, as files, with the authority of the read.
func (d *deleteWorld) adoptionFiles(items string, mut func(map[string]any)) map[string][]byte {
	t := d.t
	seq := delSeqReq - 1
	if d.readSeq != 0 {
		seq = d.readSeq
	}
	ev := d.read(items, seq)
	d.adoptOn(e2eName, delRes, ev, mut)
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	require.NoError(t, err)
	grants := js(t, map[string]any{rd: map[string]string{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": delRead, "HostBoundary": "sign+send", "Effect": "external-read"}})
	dir := filepath.Join(t.TempDir(), "adoption-1")
	require.NoError(t, pkgwriter.WriteAdoption(dir, pkgwriter.AdoptionPackage{Decision: d.adopted.decision, Approval: d.adopted.approval, Evidence: ev, ReadAuthz: grants}, d.material(), nil))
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

const adoptedItem = `[{"id":"` + delRes + `","display-name":"` + e2eName + `","state":"AVAILABLE"}]`

func copyFiles(in map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range in {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

// An adoption verifies offline on its own, with no delete: the Decision, the Approval, the binding, the host's read, the authority of the read
// and the ledger's ADOPTED entry are tied, and the package says the binding was made and nothing of the state of the object.
func TestAnAdoptionIsVerifiedOfflineOnItsOwn(t *testing.T) {
	d := newDeleteWorld(t)
	files := d.adoptionFiles(adoptedItem, nil)
	res, f := m5evidence.VerifyFacts(m5evidence.KindAdoption, mapFS(files), d.policy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	for _, c := range []string{"manifest", "retention", "record", "approval-chain", "digests", "adoption", "ledger", "proof-chain"} {
		assert.Contains(t, res.Checks, c)
	}
	assert.Equal(t, "create-synthetic|adopt@"+e2eScope+"/"+e2eName+"/"+delRes, f.Target)
	assert.NotEmpty(t, f.ReadInteractionDigest)
	assert.Equal(t, uint64(1), uint64(len(f.Ledger)), "the ledger holds the adoption")
	assert.Equal(t, "ADOPTED", f.Ledger[0].State)
	assert.Empty(t, f.AdoptionApproval, "an adoption is not a delete")
	// a drifted object is bound as well: nothing here compares its other fields
	d2 := newDeleteWorld(t)
	drift := d2.adoptionFiles(`[{"id":"`+delRes+`","display-name":"`+e2eName+`","state":"SOMETHING-ELSE","extra":{"a":1}}]`, nil)
	assert.True(t, m5evidence.VerifyAdoption(mapFS(drift), d2.policy()).Accepted)
	// from a directory too, and through the verifier a kind unknown to the older ones refuses
	dir := t.TempDir()
	for n, b := range files {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), b, 0o600))
	}
	assert.True(t, m5evidence.VerifyAdoptionDir(dir, d.policy()).Accepted)
	assert.False(t, m5evidence.VerifyDelete(mapFS(files), d.policy()).Accepted, "an adoption package is not a delete package")
	assert.False(t, m5evidence.VerifyWriteResolution(mapFS(files), d.policy()).Accepted)
}

// What the verifier holds the adoption to on its own: the operator's pins, the judge, and what the read shows.
func TestTheAuditHoldsTheAdoptionToWhatTheOperatorPinnedAndTheReadShows(t *testing.T) {
	d := newDeleteWorld(t)
	files := d.adoptionFiles(adoptedItem, nil)
	check := func(name, code string, mut func(*m5evidence.Policy)) {
		p := d.policy()
		mut(&p)
		res := m5evidence.VerifyAdoption(mapFS(files), p)
		require.False(t, res.Accepted, name)
		assert.Equal(t, code, res.Code, "%s: %s", name, res.Detail)
	}
	check("another operation pinned", m5evidence.ReasonCreateTargetMismatch, func(p *m5evidence.Policy) { cp := *p.Create; cp.Operation = "other"; p.Create = &cp })
	check("another binding pinned", m5evidence.ReasonCreateTargetMismatch, func(p *m5evidence.Policy) { cp := *p.Create; cp.BindingDigest = hexOf([]byte("x")); p.Create = &cp })
	check("a scope not pinned", m5evidence.ReasonCreateTargetMismatch, func(p *m5evidence.Policy) { cp := *p.Create; cp.Scopes = []string{"other"}; p.Create = &cp })
	check("no create target pinned", m5evidence.ReasonPolicyIncomplete, func(p *m5evidence.Policy) { p.Create = nil })
	check("no judge pinned", m5evidence.ReasonEvidenceNotJudged, func(p *m5evidence.Policy) { p.Judge = nil })
	check("no id field pinned", m5evidence.ReasonEvidenceNotJudged, func(p *m5evidence.Policy) { p.Absence = nil })
	check("another read pinned", m5evidence.ReasonCreateTargetMismatch, func(p *m5evidence.Policy) {
		j := theJudge
		j.ReadOperation = "other-read"
		p.Judge = j
	})
	check("a trust bundle that is not the pinned one", "BUNDLE_MISMATCH", func(p *m5evidence.Policy) { p.PinnedCurrentBundleDigest = hexOf([]byte("x")) })

	// a read that does not show the object under the name: the Decision names it faithfully, the judge does not find the object
	for name, items := range map[string]string{
		"the object not listed":         `[]`,
		"the object listed twice":       `[{"id":"` + delRes + `","display-name":"` + e2eName + `"},{"id":"` + delRes + `","display-name":"` + e2eName + `"}]`,
		"the object under another name": `[{"id":"` + delRes + `","display-name":"vcn-other"}]`,
		"only another object":           `[{"id":"someone-else","display-name":"` + e2eName + `"}]`,
	} {
		dd := newDeleteWorld(t)
		res := m5evidence.VerifyAdoption(mapFS(dd.adoptionFiles(items, nil)), dd.policy())
		require.False(t, res.Accepted, name)
		assert.Equal(t, m5evidence.ReasonAdoptionNotShown, res.Code, "%s: %s", name, res.Detail)
	}
}

// Every file of the package is held to the others: a changed byte anywhere is a refusal that names where the chain breaks.
func TestAnAdoptionPackageIsRefusedWhereItDeparts(t *testing.T) {
	d := newDeleteWorld(t)
	good := d.adoptionFiles(adoptedItem, nil)
	run := func(f func(map[string][]byte)) m5evidence.Result {
		files := copyFiles(good)
		f(files)
		return m5evidence.VerifyAdoption(mapFS(files), d.policy())
	}
	setJSON := func(files map[string][]byte, name string, f func(map[string]any)) {
		var m map[string]any
		require.NoError(t, json.Unmarshal(files[name], &m))
		f(m)
		files[name] = js(t, m)
	}
	for name, tc := range map[string]struct {
		code string
		mut  func(map[string][]byte)
	}{
		"a file that is not retained":      {m5evidence.ReasonEvidenceNotRetained, func(f map[string][]byte) { delete(f, "read_authz.json") }},
		"the evidence that is not kept":    {m5evidence.ReasonEvidenceNotRetained, func(f map[string][]byte) { delete(f, "adopt_evidence.bin") }},
		"a manifest of another format":     {m5evidence.ReasonFormatUnsupported, func(f map[string][]byte) { f["manifest.json"] = js(t, map[string]any{"format": "other/0"}) }},
		"another kind of record":           {m5evidence.ReasonEvidenceMalformed, func(f map[string][]byte) { setJSON(f, "record.json", func(m map[string]any) { m["kind"] = "x" }) }},
		"a member the record may not hold": {m5evidence.ReasonEvidenceMalformed, func(f map[string][]byte) { setJSON(f, "record.json", func(m map[string]any) { m["extra"] = "x" }) }},
		"a record that lacks a member": {m5evidence.ReasonEvidenceMalformed, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { delete(m, "resource_id") })
		}},
		"a record of another object": {m5evidence.ReasonChainGap, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m["resource_id"] = "thing-9" })
		}},
		"a record of another logical": {m5evidence.ReasonChainGap, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m["logical_target"] = "other" })
		}},
		"a record of another evidence": {m5evidence.ReasonChainGap, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m["evidence_digest"] = hexOf([]byte("x")) })
		}},
		"a record naming another read": {m5evidence.ReasonEvidenceMismatch, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m["read_interaction_digest"] = hexOf([]byte("x")) })
		}},
		"a record naming another authority": {m5evidence.ReasonChainGap, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m["read_authz_digest"] = hexOf([]byte("x")) })
		}},
		"a record of another Approval": {m5evidence.ReasonChainGap, func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m["approval_digest"] = hexOf([]byte("x")) })
		}},
		"a record of another Decision": {"DECISION_MISMATCH", func(f map[string][]byte) {
			setJSON(f, "record.json", func(m map[string]any) { m["decision_digest"] = hexOf([]byte("x")) })
		}},
		"evidence that is not the one the Decision names": {m5evidence.ReasonEvidenceMismatch, func(f map[string][]byte) { f["adopt_evidence.bin"] = append(f["adopt_evidence.bin"], ' ') }},
		"an authority that is not a read grant": {m5evidence.ReasonCreateTargetMismatch, func(f map[string][]byte) {
			var m map[string]map[string]string
			require.NoError(t, json.Unmarshal(f["read_authz.json"], &m))
			for k := range m {
				m[k]["Effect"] = "external-write"
			}
			f["read_authz.json"] = js(t, m)
			setJSON(f, "record.json", func(r map[string]any) { r["read_authz_digest"] = hexOf(f["read_authz.json"]) })
		}},
		"an authority of another read": {m5evidence.ReasonEvidenceMalformed, func(f map[string][]byte) {
			var m map[string]any
			require.NoError(t, json.Unmarshal(f["read_authz.json"], &m))
			for k, v := range m {
				delete(m, k)
				m[hexOf([]byte("another"))] = v
			}
			f["read_authz.json"] = js(t, m)
			setJSON(f, "record.json", func(r map[string]any) { r["read_authz_digest"] = hexOf(f["read_authz.json"]) })
		}},
		"a second grant beside the read's": {m5evidence.ReasonCreateTargetMismatch, func(f map[string][]byte) {
			var m map[string]any
			require.NoError(t, json.Unmarshal(f["read_authz.json"], &m))
			for _, v := range m {
				m[hexOf([]byte("another"))] = v
				break
			}
			f["read_authz.json"] = js(t, m)
			setJSON(f, "record.json", func(r map[string]any) { r["read_authz_digest"] = hexOf(f["read_authz.json"]) })
		}},
		"a proof that no longer matches": {m5evidence.ReasonChainGap, func(f map[string][]byte) {
			setJSON(f, "proof.json", func(m map[string]any) { m["head"] = hexOf([]byte("x")) })
		}},
		"a Decision that was altered":  {"", func(f map[string][]byte) { f["decision.json"] = append(f["decision.json"], ' ') }},
		"an Approval that was altered": {"", func(f map[string][]byte) { f["approval.json"] = append(f["approval.json"], ' ') }},
	} {
		res := run(tc.mut)
		require.False(t, res.Accepted, name)
		if tc.code != "" {
			assert.Equal(t, tc.code, res.Code, "%s: %s", name, res.Detail)
		}
	}
	assert.True(t, run(func(map[string][]byte) {}).Accepted, "positive control")

	// the ledger, rewritten as a consistent chain, is held to the adoption in each member the verifier knows
	other := hexOf([]byte("other"))
	for name, mut := range map[string]func(map[string]any){
		"another object":   func(m map[string]any) { m["object"] = "obj|thing-9" },
		"another logical":  func(m map[string]any) { m["logical"] = "create-synthetic|create@scope-a/other" },
		"another evidence": func(m map[string]any) { m["evidence_digest"] = other },
		"another Decision": func(m map[string]any) { m["decision_digest"] = other },
		"another target":   func(m map[string]any) { m["target"] = "create-synthetic|adopt@scope-a/x/y" },
		"another Approval": func(m map[string]any) { m["approval_digest"] = other },
		"not an adoption": func(m map[string]any) {
			m["state"] = "RESERVED"
			m["creates"] = true
			delete(m, "object")
			delete(m, "logical")
			delete(m, "evidence_digest")
		},
	} {
		files := copyFiles(good)
		rechainEntries(t, files, func(_ string, m0 map[string]any) { mut(m0) })
		res := m5evidence.VerifyAdoption(mapFS(files), d.policy())
		require.False(t, res.Accepted, name)
		assert.NotEqual(t, "", res.Code, name)
	}
	files := copyFiles(good)
	rechainEntries(t, files, func(string, map[string]any) {})
	assert.True(t, m5evidence.VerifyAdoption(mapFS(files), d.policy()).Accepted, "a ledger rewritten to the same content is the same ledger")
}

// The name and the object are free again once the delete that names the adoption is released: a new adoption of the same object under a new
// Approval has a package that verifies, with the earlier adoption, the delete and its release in the same ledger. The verifier's mirror of the
// ledger must free the binding on the release, or it would refuse a ledger the controller's own ledger keeps.
func TestAnAdoptionAfterTheReleaseOfAnEarlierOneIsVerified(t *testing.T) {
	d := newDeleteWorld(t)
	d.adoptRun = true
	first, r := d.good()
	require.True(t, m5evidence.VerifyDelete(mapFS(first), d.policy()).Accepted)
	assert.NotEmpty(t, r.out.Record.ApprovalDigest)
	d.readSeq = delSeqReq - 2
	second := d.adoptionFiles(adoptedItem, nil)
	res, f := m5evidence.VerifyFacts(m5evidence.KindAdoption, mapFS(second), d.policy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	states := map[string]int{}
	for _, e := range f.Ledger {
		states[e.State]++
	}
	assert.Equal(t, 2, states["ADOPTED"], "both adoptions are in the ledger")
	assert.Equal(t, 1, states["RELEASED"])
}

// The roles an adoption's Decision states are facts of the verified package, read from the signed Decision and from nothing the host
// observed; an adoption whose Decision states none carries none.
func TestTheFactsOfAnAdoptionCarryTheSignedRolesOnly(t *testing.T) {
	d := newDeleteWorld(t)
	_, plain := m5evidence.VerifyFacts(m5evidence.KindAdoption, mapFS(d.adoptionFiles(adoptedItem, nil)), d.policy())
	require.NotNil(t, plain)
	assert.Empty(t, plain.Roles)
	d2 := newDeleteWorld(t)
	files := d2.adoptionFiles(adoptedItem, func(m map[string]any) {
		m["expected_relations"] = map[string]any{"subnetId": "cic-ref:" + e2eScope + ":prod-subnet"}
	})
	res, f := m5evidence.VerifyFacts(m5evidence.KindAdoption, mapFS(files), d2.policy())
	require.True(t, res.Accepted, res.Detail)
	assert.Equal(t, []m5evidence.Role{{Member: "subnetId", Token: "cic-ref:" + e2eScope + ":prod-subnet"}}, f.Roles)
}
