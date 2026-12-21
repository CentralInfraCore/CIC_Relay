package controlledwrite_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/realizationrel"
)

// evidenceFor builds the measurement evidence artifact of the synthetic contract, and its digest.
func evidenceFor(t *testing.T, mut func(m map[string]any)) ([]byte, string) {
	t.Helper()
	m := map[string]any{
		"kind": controlledwrite.KindMeasurementEvidence, "contract_id": "synthetic-rr", "contract_version": "1.0.0",
		"members": []any{
			map[string]any{"body_member": "labels", "semantics": realizationrel.SemReplaceWholeMap},
			map[string]any{"body_member": "options", "semantics": realizationrel.SemMergeKeys},
			map[string]any{"body_member": "size", "semantics": realizationrel.SemReplaceScalar},
		},
	}
	if mut != nil {
		mut(m)
	}
	raw := synthetic.Bytes(t, m)
	s := sha256.Sum256(raw)
	return raw, "sha256:" + hex.EncodeToString(s[:])
}

// measuredDoc is the synthetic contract relabelled provider-measured with the given evidence digest.
func measuredDoc(digest string) map[string]any {
	d := synthetic.ContractDoc()
	d["measured"] = realizationrel.MeasuredProviderMeasured
	if digest != "" {
		d["measurement_evidence_digest"] = digest
	}
	return d
}

// admitDoc admits a contract document under a pin of its own digest through the evidence-checking admission.
func admitDoc(t *testing.T, doc map[string]any, src controlledwrite.EvidenceSource) (*realizationrel.Admitted, error) {
	t.Helper()
	raw := synthetic.Bytes(t, doc)
	d, err := realizationrel.DigestOf(raw)
	require.NoError(t, err)
	return controlledwrite.AdmitContract(raw, []string{d}, src)
}

// TestProviderMeasuredNeedsRealEvidence: a provider-measured label is admitted only with an artifact that hashes to the named
// digest and says it is this contract's measurement; the label alone is never evidence. The synthetic contract stays synthetic.
func TestProviderMeasuredNeedsRealEvidence(t *testing.T) {
	good, digest := evidenceFor(t, nil)
	src := func(d string) ([]byte, bool) {
		if d == digest {
			return good, true
		}
		return nil, false
	}

	// positive control
	a, err := admitDoc(t, measuredDoc(digest), src)
	require.NoError(t, err)
	assert.Equal(t, realizationrel.MeasuredProviderMeasured, a.Measured())

	// the synthetic contract is admitted without evidence and is reported as synthetic
	s, err := admitDoc(t, synthetic.ContractDoc(), nil)
	require.NoError(t, err)
	assert.Equal(t, realizationrel.MeasuredSynthetic, s.Measured())

	otherRaw, otherDigest := evidenceFor(t, func(m map[string]any) { m["contract_id"] = "another-contract" })
	badMember, badMemberDigest := evidenceFor(t, func(m map[string]any) {
		m["members"].([]any)[0].(map[string]any)["semantics"] = realizationrel.SemMergeKeys
	})
	fewMembers, fewDigest := evidenceFor(t, func(m map[string]any) { m["members"] = m["members"].([]any)[:2] })
	dupMember, dupDigest := evidenceFor(t, func(m map[string]any) {
		mm := m["members"].([]any)
		mm[2] = mm[1]
	})
	wrongKind, kindDigest := evidenceFor(t, func(m map[string]any) { m["kind"] = "CICSomethingElse" })
	wrongVersion, versionDigest := evidenceFor(t, func(m map[string]any) { m["contract_version"] = "2.0.0" })
	extraKey, extraDigest := evidenceFor(t, func(m map[string]any) { m["note"] = "x" })

	byDigest := map[string][]byte{otherDigest: otherRaw, badMemberDigest: badMember, fewDigest: fewMembers, dupDigest: dupMember,
		kindDigest: wrongKind, versionDigest: wrongVersion, extraDigest: extraKey}
	cases := []struct {
		name   string
		digest string
		src    controlledwrite.EvidenceSource
	}{
		{"the label alone: no evidence source", digest, nil},
		{"the named digest is not in the source", "sha256:" + stringsRepeat("d"), src},
		{"the source returns other bytes than the digest names", digest, func(string) ([]byte, bool) { return []byte(`{"kind":"x"}`), true }},
		{"the artifact is the evidence of another contract", otherDigest, func(d string) ([]byte, bool) { b, ok := byDigest[d]; return b, ok }},
		{"a member's semantics differ from the contract's", badMemberDigest, func(d string) ([]byte, bool) { b, ok := byDigest[d]; return b, ok }},
		{"the artifact covers fewer members", fewDigest, func(d string) ([]byte, bool) { b, ok := byDigest[d]; return b, ok }},
		{"the artifact lists a member twice", dupDigest, func(d string) ([]byte, bool) { b, ok := byDigest[d]; return b, ok }},
		{"wrong artifact kind", kindDigest, func(d string) ([]byte, bool) { b, ok := byDigest[d]; return b, ok }},
		{"wrong contract version", versionDigest, func(d string) ([]byte, bool) { b, ok := byDigest[d]; return b, ok }},
		{"unknown member in the artifact", extraDigest, func(d string) ([]byte, bool) { b, ok := byDigest[d]; return b, ok }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := admitDoc(t, measuredDoc(c.digest), c.src)
			require.Error(t, err)
			assert.Equal(t, approvalid.CodeMeasurementEvidenceInvalid, controlledwrite.CodeOf(err), "%v", err)
		})
	}
	t.Run("a provider-measured contract without any evidence digest is refused with both codes", func(t *testing.T) {
		_, err := admitDoc(t, measuredDoc(""), src)
		require.Error(t, err)
		assert.Equal(t, approvalid.CodeMeasurementEvidenceInvalid, controlledwrite.CodeOf(err))
		assert.Equal(t, realizationrel.CodeContractNoEvidence, controlledwrite.RealizationOf(err))
	})
	t.Run("unmeasured semantics stay refused", func(t *testing.T) {
		d := synthetic.ContractDoc()
		d["members"].([]any)[1].(map[string]any)["semantics"] = realizationrel.SemUnmeasured
		_, err := admitDoc(t, d, nil)
		require.Error(t, err)
		assert.Equal(t, string(realizationrel.CodeContractUnmeasured), controlledwrite.CodeOf(err))
	})
	t.Run("an unpinned contract is refused whatever its evidence", func(t *testing.T) {
		raw := synthetic.Bytes(t, measuredDoc(digest))
		_, err := controlledwrite.AdmitContract(raw, []string{"sha256:" + stringsRepeat("1")}, src)
		require.Error(t, err)
		assert.Equal(t, string(realizationrel.CodeContractNotPinned), controlledwrite.CodeOf(err))
	})
}

// TestProviderMeasuredIsRecordedAsSuch: the proof record names the measured marker of the contract that was used.
func TestProviderMeasuredIsRecordedAsSuch(t *testing.T) {
	good, digest := evidenceFor(t, nil)
	a, err := admitDoc(t, measuredDoc(digest), func(string) ([]byte, bool) { return good, true })
	require.NoError(t, err)
	e := newEnv(t)
	e.a = a
	e.sc = synthetic.NewScenario(e.w, e.p, a)
	e.rebuild()
	out := e.mustSucceed()
	assert.Equal(t, "provider-measured", out.Record.Measured)
}

// stringsRepeat is a 64-character run of s.
func stringsRepeat(s string) string {
	out := ""
	for i := 0; i < 64; i++ {
		out += s
	}
	return out
}
