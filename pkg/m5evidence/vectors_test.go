package m5evidence

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
)

// vector is one row of the WP6 spec-derived vector table: the mutation applied to the V00 baseline and the verdict the
// specification demands. mut changes exactly one thing of the baseline spec.
type vector struct {
	id     string
	expect string // "verify" or the refusal reason
	ctl    string // the control vector (V00 unless stated)
	mut    func(t *testing.T, s *spec)
}

// replaceOnce replaces the first occurrence of old in raw and fails when old is absent.
func replaceOnce(t *testing.T, raw []byte, old, new string) []byte {
	t.Helper()
	require.Contains(t, string(raw), old)
	return []byte(strings.Replace(string(raw), old, new, 1))
}

// vectors is the table V00..V35 of vectors.yaml. The ids, verdicts and reasons are checked against that file by
// TestVectorTableMatchesSpecFile; the mutations are this verifier's reading of each vector's text.
var vectors = []vector{
	{"V00", "verify", "", func(t *testing.T, s *spec) {}},
	{"V01", approvalid.CodeApprovalSignature, "V00", func(t *testing.T, s *spec) {
		s.apPostSign = func(b []byte) []byte { return replaceOnce(t, b, "nonce-0123456789abcdef", "nonce-0123456789abcdeg") }
	}},
	{"V02", approvalid.CodeApproverIsWriter, "V00", func(t *testing.T, s *spec) {
		s.polMut = func(p *Policy, ap, w tkey) { p.WriterKeyID = ap.id }
	}},
	{"V03", approvalid.CodeApproverRole, "V00", func(t *testing.T, s *spec) { s.approverRoles = []string{} }},
	{"V04", approvalid.CodeBundleMismatch, "V00", func(t *testing.T, s *spec) { s.issuedVersion, s.issuedDigest = 3, hx("9") }},
	{"V05", approvalid.CodeApprovalRevoked, "V00", func(t *testing.T, s *spec) { s.revokeApproval = true }},
	{"V06", approvalid.CodeRevocationsShrink, "V00", func(t *testing.T, s *spec) { s.v2Revoked = []string{hx("2")} }},
	{"V07", approvalid.CodeNotYetValid, "V00", func(t *testing.T, s *spec) { s.authorizedAt = "2026-12-12T10:02:00Z" }},
	{"V08", approvalid.CodeExpired, "V00", func(t *testing.T, s *spec) { s.authorizedAt = "2026-12-12T11:30:00Z" }},
	{"V09", approvalid.CodeDecisionMismatch, "V00", func(t *testing.T, s *spec) {
		s.decPostSign = func(b []byte) []byte { return replaceOnce(t, b, `"etag":"etag-1"`, `"etag":"etag-9"`) }
	}},
	{"V10", ReasonPRRDerivationMismatch, "V00", func(t *testing.T, s *spec) {
		s.sent = []byte(`{"freeformTags":{"env":"prod","extra":"x","team":"net"}}`)
	}},
	{"V11", ReasonPRRDerivationMismatch, "V00", func(t *testing.T, s *spec) { s.sent = []byte(`{"freeformTags":{"env":"prod"}}`) }},
	{"V12", ReasonReservedPathPresent, "V00", func(t *testing.T, s *spec) {
		s.sent = []byte(`{"freeformTags":{"env":"prod","managed":"x","team":"net"}}`)
	}},
	{"V13", ReasonBodyBytesMismatch, "V00", func(t *testing.T, s *spec) { s.sent = []byte(`{"freeformTags": {"env":"prod","team":"net"}}`) }},
	{"V14", ReasonSerializerMismatch, "V00", func(t *testing.T, s *spec) {
		s.recMut = func(r map[string]any) { r["serializer_id"] = "cic-canonical-json-v2" }
	}},
	{"V15", ReasonContractDigestMismatch, "V00", func(t *testing.T, s *spec) {
		s.decMut = func(d map[string]any) { d["member_contract_digest"] = hx("9") }
	}},
	{"V16", ReasonIfMatchMismatch, "V00", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["if_match"] = "etag-2" } }},
	{"V17", ReasonSignedAtMissing, "V00", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { delete(r, "signed_at") } }},
	{"V18", ReasonSignedAtMissing, "V00", func(t *testing.T, s *spec) {
		s.recMut = func(r map[string]any) { r["signed_at"] = "2026-12-12T10:30:01+01:00" }
	}},
	{"V19", ReasonPostStateMismatch, "V00", func(t *testing.T, s *spec) {
		s.observe2["observed"] = map[string]any{"tags.env": "prod", "lifecycle_state": "AVAILABLE"}
	}},
	{"V20", ReasonPostStateMismatch, "V00", func(t *testing.T, s *spec) {
		s.observe2["observed"] = map[string]any{"tags.env": "prod", "tags.team": "other", "lifecycle_state": "AVAILABLE"}
	}},
	{"V21", "verify", "", func(t *testing.T, s *spec) {
		s.observe2["etag"] = "etag-3"
		s.observe2["observed"] = map[string]any{"tags.env": "prod", "tags.team": "net", "lifecycle_state": "UPDATING"}
	}},
	{"V22", ReasonApprovalReused, "V00", func(t *testing.T, s *spec) {
		s.setMut = func(set []map[string]any, seqs [2]int64) []map[string]any {
			dup := map[string]any{"approval_digest": set[len(set)-1]["approval_digest"], "ledger_seq": seqs[1] + 2, "ledger_head": hx("7")}
			return append(set, dup)
		}
	}},
	{"V23", ReasonLedgerHeadRegressed, "V00", func(t *testing.T, s *spec) {
		s.setMut = func(set []map[string]any, seqs [2]int64) []map[string]any {
			set[len(set)-1]["ledger_seq"] = int64(1)
			return set
		}
	}},
	{"V24", ReasonEvidenceNotRetained, "V00", func(t *testing.T, s *spec) {
		s.manifest = map[string]any{"format": FormatID, "references": map[string]any{"observe1.json": "store://obs/1"}}
		s.filesMut = func(f map[string][]byte) { delete(f, "observe1.json") }
	}},
	{"V25", ReasonChainGap, "V00", func(t *testing.T, s *spec) { s.dropProofStep = "execute" }},
	{"V26", ReasonSecretInEvidence, "V00", func(t *testing.T, s *spec) {
		s.filesMut = func(f map[string][]byte) {
			f["logs/relay.log"] = []byte("vault: login ok token=hvs.CAESIJlkjhgfdsaqwertyuiop1234567890\n")
		}
	}},
	{"V27", ReasonProducerClaimOnly, "V28", func(t *testing.T, s *spec) { s.filesMut = func(f map[string][]byte) { delete(f, "observe1.json") } }},
	{"V28", "verify", "", func(t *testing.T, s *spec) {}},
	{"V29", approvalid.CodeApprovalWindowOutsideDecision, "V00", func(t *testing.T, s *spec) { s.apNB = "2026-12-12T09:55:00Z" }},
	{"V30", approvalid.CodeDecisionMalformed, "V00", func(t *testing.T, s *spec) { s.decMut = func(d map[string]any) { d["unknown_member"] = "x" } }},
	{"V31", approvalid.CodeObserveDigestUnbound, "V00", func(t *testing.T, s *spec) {
		s.decMut = func(d map[string]any) { d["observe_digest"] = hx("8") }
	}},
	{"V32", approvalid.CodeSCSDigestMismatch, "V00", func(t *testing.T, s *spec) { s.decMut = func(d map[string]any) { d["scs_digest"] = hx("8") } }},
	{"V33", approvalid.CodeDerivationUnsupported, "V00", func(t *testing.T, s *spec) {
		s.decMut = func(d map[string]any) { d["derivation_id"] = "cic-derive-v9" }
	}},
	{"V34", approvalid.CodeMeasurementEvidenceInvalid, "V00", func(t *testing.T, s *spec) {
		s.contract["measured"] = realizationrel.MeasuredProviderMeasured
		s.contract["measurement_evidence_digest"] = measurementFor(t, s.contract, "freeformTags")
		s.measurement = measurementDoc(s.contract)
		s.measurement["members"].(map[string]any)["freeformTags"] = "merge-keys" // well formed, but not what the contract declares
	}},
	{"V35", approvalid.CodeCarriedNotPreserved, "V00", func(t *testing.T, s *spec) { s.scs["preserve"] = map[string]any{} }},
}

// measurementDoc is the honest measurement evidence of a contract: the declared semantics of each member.
func measurementDoc(contract map[string]any) map[string]any {
	members := map[string]any{}
	for _, m := range contract["members"].([]any) {
		mm := m.(map[string]any)
		members[mm["body_member"].(string)] = mm["semantics"]
	}
	return map[string]any{"kind": "CICMeasurementEvidenceV0", "contract_id": contract["contract_id"], "contract_version": contract["version"], "members": members}
}

// measurementFor returns the digest the contract must name for the evidence that V34 retains (the mutated document, so that
// the digest binding holds and only the content check can refuse).
func measurementFor(t *testing.T, contract map[string]any, member string) string {
	d := measurementDoc(contract)
	d["members"].(map[string]any)[member] = "merge-keys"
	dg, err := canonicalDigest(jb(t, d))
	require.NoError(t, err)
	return dg
}

// TestVectorsV00ToV35 runs every spec-derived vector through the verifier, with the control of each refusal.
func TestVectorsV00ToV35(t *testing.T) {
	require.Len(t, vectors, 36)
	for _, v := range vectors {
		t.Run(v.id, func(t *testing.T) {
			s := newSpec()
			v.mut(t, s)
			r := build(t, s).check()
			if v.expect == "verify" {
				accept(t, r)
				return
			}
			need(t, r, v.expect)
			// the positive control: the same baseline without the mutation verifies
			accept(t, build(t, newSpec()).check())
		})
	}
}

var vecIDRE = regexp.MustCompile(`(?m)^  - id: (V[0-9]+)\s*$`)

// TestVectorTableMatchesSpecFile compares the table with the vectors.yaml of the specification when that file is available.
func TestVectorTableMatchesSpecFile(t *testing.T) {
	path := os.Getenv("M5_VECTORS_YAML")
	if path == "" {
		t.Skip("M5_VECTORS_YAML is not set; the spec file lives outside the repository")
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc struct {
		Vectors []struct {
			ID     string `yaml:"id"`
			Expect string `yaml:"expect"`
			Reason string `yaml:"reason"`
			Ctl    string `yaml:"control"`
		} `yaml:"vectors"`
	}
	require.NoError(t, yamlUnmarshal(raw, &doc))
	require.Len(t, doc.Vectors, len(vectors))
	for i, sv := range doc.Vectors {
		v := vectors[i]
		require.Equal(t, sv.ID, v.id)
		if sv.Expect == "must_verify" {
			require.Equal(t, "verify", v.expect, sv.ID)
		} else {
			require.Equal(t, sv.Reason, v.expect, sv.ID)
			require.Equal(t, sv.Ctl, v.ctl, sv.ID)
		}
	}
	require.Len(t, vecIDRE.FindAllString(string(raw), -1), len(vectors))
}

var _ = approval.KindDecision
