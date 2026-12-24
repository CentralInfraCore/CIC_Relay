// Known discrepancies between the signing side and the verifier, or inside the verifier, found by the CIR-01 survivor
// review (CentralInfraResearch/CIC_Relay PR #2, docs/research/cir-01/p1a-evidence/objqueue/eqrev2 at 375a248). Each test
// pins the CURRENT behaviour so that a change to it is seen. A passing test does NOT accept the behaviour as correct:
// that is the owner's decision in the linked issue (#329, #330, #331), not these tests'.
package m5evidence_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/m5evidence/pkgwriter"
	"centralrelay/pkg/resolutionjudge"
)

// An adoption Decision whose wire bytes carry an empty expected_relations is signed over canonical bytes that omit it: the
// verifier's own digest of the retained bytes differs from the shared one, and the self-check refuses.
// Open question: CentralInfraCore/CIC_Relay #329.
func TestKnownDiscrepancyAnEmptyExpectedRelationsFailsTheSelfCheck(t *testing.T) {
	d := newDeleteWorld(t)
	files := d.adoptionFiles(adoptedItem, func(m map[string]any) { m["expected_relations"] = map[string]any{} })
	res := m5evidence.VerifyAdoption(mapFS(files), d.policy())
	require.False(t, res.Accepted)
	require.Equal(t, m5evidence.ReasonSelfCheckFailed, res.Code, "%s (after %v)", res.Detail, res.Checks)
	require.Equal(t, "revocation-monotone", res.Checks[len(res.Checks)-1])
}

// adoptionWithRawDecision is adoptionFiles with the Decision's wire bytes rewritten by raw before it is signed and adopted.
func (d *deleteWorld) adoptionWithRawDecision(mut func(map[string]any), raw func([]byte) []byte) map[string][]byte {
	t := d.t
	ev := d.read(adoptedItem, delSeqReq-1)
	m := map[string]any{"kind": approval.KindAdoptDecision, "operation": "create-synthetic", "binding_digest": e2eBind, "scope_id": e2eScope, "logical_target": e2eName,
		"resource_id": delRes, "evidence_digest": hexOf(ev), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": d.w.Current.Version}
	mut(m)
	decRaw := raw(synthetic.Bytes(t, m))
	ad, err := approval.ParseAdopt(decRaw)
	require.NoError(t, err)
	dg, err := ad.Digest()
	require.NoError(t, err)
	d.sc.ApprovalNonce = "nonce-adopt-0123456789"
	ap := d.sc.ApprovalFor(dg, d.w.Approver, d.w.Approver.ID)
	d.rebuild()
	_, err = d.c.Adopt(controlledwrite.AdoptInput{DecisionRaw: decRaw, ApprovalRaw: ap, Evidence: ev})
	require.NoError(t, err)
	rd, err := resolutionjudge.ReadInteractionDigest(ev)
	require.NoError(t, err)
	grants := js(t, map[string]any{rd: map[string]string{"ModuleID": "mod-1", "EnvelopeDigest": hexOf([]byte("e")), "ProfileID": "cic:provider@0.1.0", "ProfileDigest": hexOf([]byte("p")),
		"Operation": delRead, "HostBoundary": "sign+send", "Effect": "external-read"}})
	dir := filepath.Join(t.TempDir(), "adoption-1")
	require.NoError(t, pkgwriter.WriteAdoption(dir, pkgwriter.AdoptionPackage{Decision: decRaw, Approval: ap, Evidence: ev, ReadAuthz: grants}, d.material(), nil))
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

// An adoption Decision whose wire bytes are not valid UTF-8 (a relation member name) is accepted by the shared parser, which
// replaces the bytes, and signed: the verifier's own strict decoding of the retained Decision refuses it as malformed.
// Open question: CentralInfraCore/CIC_Relay #330.
func TestKnownDiscrepancyADecisionTheSignerAcceptsWithANonUTF8KeyIsMalformed(t *testing.T) {
	d := newDeleteWorld(t)
	files := d.adoptionWithRawDecision(func(m map[string]any) {
		m["expected_relations"] = map[string]any{"relXX": "cic-ref:" + e2eScope + ":vcn-parent"}
	},
		func(b []byte) []byte { return bytes.Replace(b, []byte("relXX"), []byte("rel\xff\xfe"), 1) })
	res := m5evidence.VerifyAdoption(mapFS(files), d.policy())
	require.False(t, res.Accepted)
	require.Equal(t, "DECISION_MALFORMED", res.Code, "%s (after %v)", res.Detail, res.Checks)
	require.Equal(t, "revocation-monotone", res.Checks[len(res.Checks)-1])
}

// TestKnownDiscrepancyAResolvedDeleteOfAnObjectWithASlash: the resolution judge reads the object of the delete from the resolution's target, whose
// last segment is not the object when the object's id holds a slash; the request record of the DELETE of the whole id is then not the
// request it judges, and the resolution is refused. The same delete of an id without a slash verifies.
// Open question: CentralInfraCore/CIC_Relay #331.
func TestKnownDiscrepancyAResolvedDeleteOfAnObjectWithASlash(t *testing.T) {
	d, good := resolvedGood(t)
	r := m5evidence.VerifyDelete(mapFS(d.eqResolvedDeleteOf(good, "thing-2")), d.policy())
	require.True(t, r.Accepted, "control: %s: %s (after %v)", r.Code, r.Detail, r.Checks)
	r = m5evidence.VerifyDelete(mapFS(d.eqResolvedDeleteOf(good, "thing/2")), d.policy())
	refusedAt(t, r, m5evidence.ReasonRequestMismatch, "resolution")
}
