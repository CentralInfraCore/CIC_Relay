package m5evidence

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/resolutionjudge"
)

// modJSON rewrites a retained JSON file through fn.
func modJSON(t *testing.T, f map[string][]byte, name string, fn func(m map[string]any)) {
	t.Helper()
	m, err := decodeObject(f[name])
	require.NoError(t, err)
	fn(m)
	f[name] = jb(t, m)
}

// refusalCase is one refusal beyond the vector table: a mutation of the baseline and the reason it must give.
type refusalCase struct {
	name string
	mut  func(t *testing.T, s *spec)
	want string
}

// runCases runs each case against the baseline (the positive control is the baseline itself, run once per case).
func runCases(t *testing.T, cases []refusalCase) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newSpec()
			c.mut(t, s)
			need(t, build(t, s).check(), c.want)
			accept(t, build(t, newSpec()).check())
		})
	}
}

// TestManifestAndRetention covers the package envelope: format, references, absent files.
func TestManifestAndRetention(t *testing.T) {
	rm := func(name string) func(t *testing.T, s *spec) {
		return func(t *testing.T, s *spec) { s.filesMut = func(f map[string][]byte) { delete(f, name) } }
	}
	runCases(t, []refusalCase{
		{"manifest missing", func(t *testing.T, s *spec) { s.filesMut = func(f map[string][]byte) { delete(f, "manifest.json") } }, ReasonEvidenceNotRetained},
		{"manifest not json", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["manifest.json"] = []byte("{") }
		}, ReasonEvidenceMalformed},
		{"manifest float", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["manifest.json"] = []byte(`{"format":"` + FormatID + `","x":1.5}`) }
		}, ReasonNumberNotSupported},
		{"unknown format", func(t *testing.T, s *spec) { s.manifest = map[string]any{"format": "cic-m5-write-evidence/9"} }, ReasonFormatUnsupported},
		{"unknown manifest member", func(t *testing.T, s *spec) { s.manifest = map[string]any{"format": FormatID, "result": "ACCEPTED"} }, ReasonEvidenceMalformed},
		{"references not an object", func(t *testing.T, s *spec) { s.manifest = map[string]any{"format": FormatID, "references": []any{}} }, ReasonEvidenceMalformed},
		{"referenced although present", func(t *testing.T, s *spec) {
			s.manifest = map[string]any{"format": FormatID, "references": map[string]any{"observe1.json": "store://x"}}
		}, ReasonEvidenceNotRetained},
		{"referenced and absent (not a claim file)", func(t *testing.T, s *spec) {
			s.manifest = map[string]any{"format": FormatID, "references": map[string]any{"sent_body.bin": "store://x"}}
			s.filesMut = func(f map[string][]byte) { delete(f, "sent_body.bin") }
		}, ReasonEvidenceNotRetained},
		{"absent sent body", rm("sent_body.bin"), ReasonEvidenceNotRetained},
		{"absent ledger", rm("ledger.log"), ReasonEvidenceNotRetained},
		{"absent scs", rm("scs.json"), ReasonProducerClaimOnly},
		{"absent contract", rm("contract.json"), ReasonProducerClaimOnly},
		{"absent record", rm("record.json"), ReasonEvidenceNotRetained},
	})
}

// TestRecordShape covers the record's own well-formedness.
func TestRecordShape(t *testing.T) {
	runCases(t, []refusalCase{
		{"unknown member", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["result"] = "VERIFIED" } }, ReasonEvidenceMalformed},
		{"wrong kind", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["kind"] = "CICM5RecordV1" } }, ReasonEvidenceMalformed},
		{"missing claim", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { delete(r, "expected_prr_digest") } }, ReasonEvidenceMalformed},
		{"empty claim", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["if_match"] = "" } }, ReasonEvidenceMalformed},
		{"no bundle version", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { delete(r, "bundle_version") } }, ReasonEvidenceMalformed},
		{"bundle version zero", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["bundle_version"] = 0 } }, ReasonEvidenceMalformed},
		{"authorized_at with offset", func(t *testing.T, s *spec) { s.authorizedAt = "2026-12-12T10:30:00+01:00" }, ReasonEvidenceMalformed},
		{"float in the record", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["record.json"] = []byte(strings.Replace(string(f["record.json"]), `"bundle_version":2`, `"bundle_version":2.0`, 1))
			}
		}, ReasonNumberNotSupported},
	})
}

// TestBundleChain covers the trust bundle anchoring and the history.
func TestBundleChain(t *testing.T) {
	runCases(t, []refusalCase{
		{"policy without a pin", func(t *testing.T, s *spec) {
			s.polMut = func(p *Policy, a, w tkey) { p.PinnedCurrentBundleDigest = "" }
		}, ReasonPolicyIncomplete},
		{"policy pin is not a digest", func(t *testing.T, s *spec) {
			s.polMut = func(p *Policy, a, w tkey) { p.PinnedCurrentBundleDigest = "x" }
		}, ReasonPolicyIncomplete},
		{"record bundle is not the pinned one", func(t *testing.T, s *spec) {
			s.polMut = func(p *Policy, a, w tkey) { p.PinnedCurrentBundleDigest = hx("5") }
		}, approvalid.CodeBundleMismatch},
		{"history lacks the current version", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				modJSON(t, f, "history.json", func(m map[string]any) { m["admission_history"] = m["admission_history"].([]any)[:1] })
			}
		}, approvalid.CodeBundleMismatch},
		{"history is not ascending", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				modJSON(t, f, "history.json", func(m map[string]any) {
					h := m["admission_history"].([]any)
					m["admission_history"] = []any{h[1], h[0]}
				})
			}
		}, ReasonEvidenceMalformed},
		{"history has an extra member", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				modJSON(t, f, "history.json", func(m map[string]any) { m["claimed"] = true })
			}
		}, ReasonEvidenceMalformed},
		{"current bundle not retained", func(t *testing.T, s *spec) { s.filesMut = func(f map[string][]byte) { delete(f, "bundles/2.json") } }, ReasonEvidenceNotRetained},
		{"current bundle bytes differ from the digest", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["bundles/2.json"] = append(f["bundles/2.json"], ' ') }
		}, approvalid.CodeBundleMismatch},
		{"issuance bundle not retained", func(t *testing.T, s *spec) { s.filesMut = func(f map[string][]byte) { delete(f, "bundles/1.json") } }, approvalid.CodeHistoricalBundleUnavailable},
		{"approval names another digest for its version", func(t *testing.T, s *spec) { s.issuedDigest = hx("9") }, approvalid.CodeBundleMismatch},
		{"approval version below the minimum", func(t *testing.T, s *spec) { s.v2Min = 2 }, approvalid.CodeApprovalGenerationRevoked},
		{"minimum approval version lowered", func(t *testing.T, s *spec) { s.v1Min, s.v2Min = 1, 0 }, approvalid.CodeMinApprovalVersionLowered},
		{"keys file malformed", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["keys.json"] = []byte(`{"k":"!!!"}`) }
		}, ReasonEvidenceMalformed},
		{"approver key material absent", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["keys.json"] = []byte(`{}`) }
		}, approvalid.CodeApprovalSignature},
		{"record revokes_digest is not the list's", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["revokes_digest"] = hx("6") } }, approvalid.CodeBundleMismatch},
		{"record claims another decision", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["decision_digest"] = hx("6") } }, approvalid.CodeDecisionMismatch},
		{"record claims another approval", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["approval_digest"] = hx("6") } }, ReasonChainGap},
	})
}

// TestCrossCheck pins the self-check: a disagreement between the shared and the independent digests is refused.
func TestCrossCheck(t *testing.T) {
	ref := approvalid.Ref{ApprovalDigest: hx("1"), DecisionDigest: hx("2"), Target: "t"}
	require.Nil(t, crossCheck(ref, hx("2"), hx("1")), "positive control: agreement")
	require.Equal(t, ReasonSelfCheckFailed, crossCheck(ref, hx("3"), hx("1")).code)
	require.Equal(t, ReasonSelfCheckFailed, crossCheck(ref, hx("2"), hx("3")).code)
}

// TestIntegrationGates covers the bindings of the Decision to the retained evidence beyond V31-V35.
func TestIntegrationGates(t *testing.T) {
	runCases(t, []refusalCase{
		{"observation evidence of another kind", func(t *testing.T, s *spec) { s.observe1["kind"] = "CICObservationEvidenceV1" }, ReasonEvidenceMalformed},
		{"observation without an etag", func(t *testing.T, s *spec) { delete(s.observe1, "etag") }, ReasonEvidenceMalformed},
		{"observation etag differs from the Decision's", func(t *testing.T, s *spec) {
			s.decMut = func(d map[string]any) { d["etag"] = "etag-9" }
			s.recMut = func(r map[string]any) { r["if_match"] = "etag-9" }
		}, approvalid.CodeObserveDigestUnbound},
		{"observed path is invalid", func(t *testing.T, s *spec) { s.observe1["observed"].(map[string]any)["bad path"] = "x" }, ReasonEvidenceMalformed},
		{"scs with a float", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["scs.json"] = []byte(strings.Replace(string(f["scs.json"]), `"net"}`, `"net","tags.n":1.5}`, 1))
			}
			s.decMut = func(d map[string]any) {}
		}, ReasonNumberNotSupported},
		{"stale observation (the approved from is not observed)", func(t *testing.T, s *spec) {
			s.scs["changes"] = map[string]any{"tags.env": map[string]any{"from": "other", "to": "prod"}}
		}, ReasonPRRDerivationMismatch},
		{"contract not pinned", func(t *testing.T, s *spec) {
			s.polMut = func(p *Policy, a, w tkey) { p.PinnedContractDigests = []string{hx("5")} }
		}, ReasonContractNotPinned},
		{"contract malformed", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				modJSON(t, f, "contract.json", func(m map[string]any) { m["kind"] = "CICMemberContractV9" })
			}
		}, ReasonEvidenceMalformed},
		{"contract unknown serializer", func(t *testing.T, s *spec) { s.contract["serializer_id"] = "cic-canonical-json-v2" }, ReasonSerializerMismatch},
		{"contract with unmeasured semantics", func(t *testing.T, s *spec) {
			s.contract["members"].([]any)[0].(map[string]any)["semantics"] = realizationrel.SemUnmeasured
		}, approvalid.CodeMeasurementEvidenceInvalid},
		{"provider-measured without an evidence digest", func(t *testing.T, s *spec) { s.contract["measured"] = realizationrel.MeasuredProviderMeasured }, approvalid.CodeMeasurementEvidenceInvalid},
		{"provider-measured, evidence not retained", func(t *testing.T, s *spec) {
			s.contract["measured"] = realizationrel.MeasuredProviderMeasured
			s.contract["measurement_evidence_digest"] = hx("4")
		}, approvalid.CodeMeasurementEvidenceInvalid},
		{"provider-measured, evidence digest differs", func(t *testing.T, s *spec) {
			s.contract["measured"] = realizationrel.MeasuredProviderMeasured
			s.contract["measurement_evidence_digest"] = hx("4")
			s.measurement = measurementDoc(s.contract)
		}, approvalid.CodeMeasurementEvidenceInvalid},
		{"provider-measured, evidence of another contract", func(t *testing.T, s *spec) {
			s.contract["measured"] = realizationrel.MeasuredProviderMeasured
			doc := measurementDoc(s.contract)
			doc["contract_id"] = "another"
			s.measurement = doc
			s.contract["measurement_evidence_digest"] = digestOf(t, doc)
		}, approvalid.CodeMeasurementEvidenceInvalid},
		{"provider-measured, evidence misses a member", func(t *testing.T, s *spec) {
			s.contract["measured"] = realizationrel.MeasuredProviderMeasured
			doc := measurementDoc(s.contract)
			delete(doc["members"].(map[string]any), "lifecycleState")
			s.measurement = doc
			s.contract["measurement_evidence_digest"] = digestOf(t, doc)
		}, approvalid.CodeMeasurementEvidenceInvalid},
		{"provider-measured, evidence of another kind", func(t *testing.T, s *spec) {
			s.contract["measured"] = realizationrel.MeasuredProviderMeasured
			doc := measurementDoc(s.contract)
			doc["kind"] = "label"
			s.measurement = doc
			s.contract["measurement_evidence_digest"] = digestOf(t, doc)
		}, approvalid.CodeMeasurementEvidenceInvalid},
	})
	// the positive control of the measured path: honest evidence verifies
	s := newSpec()
	s.contract["measured"] = realizationrel.MeasuredProviderMeasured
	s.measurement = measurementDoc(s.contract)
	s.contract["measurement_evidence_digest"] = digestOf(t, s.measurement)
	accept(t, build(t, s).check())
}

// digestOf is the canonical digest of a document.
func digestOf(t *testing.T, doc map[string]any) string {
	d, err := canonicalDigest(jb(t, doc))
	require.NoError(t, err)
	return d
}

// TestRecordClaimsAndBody covers the record's claims about the contract, the body and the digests.
func TestRecordClaimsAndBody(t *testing.T) {
	runCases(t, []refusalCase{
		{"record claims another contract", func(t *testing.T, s *spec) {
			s.recMut = func(r map[string]any) { r["member_contract_digest"] = hx("6") }
		}, ReasonContractDigestMismatch},
		{"sent body is not json", func(t *testing.T, s *spec) { s.sent = []byte(`[1]`) }, ReasonBodyBytesMismatch},
		{"sent body has a duplicate key", func(t *testing.T, s *spec) {
			s.sent = []byte(`{"freeformTags":{"env":"prod","env":"prod","team":"net"}}`)
		}, ReasonBodyBytesMismatch},
		{"sent body has a float", func(t *testing.T, s *spec) {
			s.sent = []byte(`{"freeformTags":{"env":"prod","n":1.0,"team":"net"}}`)
		}, ReasonNumberNotSupported},
		{"sent body has an exponent", func(t *testing.T, s *spec) {
			s.sent = []byte(`{"freeformTags":{"env":"prod","n":1e3,"team":"net"}}`)
		}, ReasonNumberNotSupported},
		{"sent body has a negative zero", func(t *testing.T, s *spec) {
			s.sent = []byte(`{"freeformTags":{"env":"prod","n":-0,"team":"net"}}`)
		}, ReasonNumberNotSupported},
		{"sent body has a number beyond 2^53-1", func(t *testing.T, s *spec) {
			s.sent = []byte(`{"freeformTags":{"env":"prod","n":9007199254740992,"team":"net"}}`)
		}, ReasonNumberNotSupported},
		{"sent body with a trailing newline", func(t *testing.T, s *spec) { s.sent = []byte(`{"freeformTags":{"env":"prod","team":"net"}}` + "\n") }, ReasonBodyBytesMismatch},
		{"sent body changes a value", func(t *testing.T, s *spec) { s.sent = []byte(`{"freeformTags":{"env":"dev","team":"net"}}`) }, ReasonPRRDerivationMismatch},
		{"sent body adds a member", func(t *testing.T, s *spec) {
			s.sent = []byte(`{"displayName":"x","freeformTags":{"env":"prod","team":"net"}}`)
		}, ReasonPRRDerivationMismatch},
		{"record expected_prr_digest is not the derived one", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["expected_prr_digest"] = hx("6") } }, ReasonPRRDerivationMismatch},
		{"record actual_prr_digest is not the sent body's", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["actual_prr_digest"] = hx("6") } }, ReasonPRRDerivationMismatch},
		{"record request_body_sha256 is not the sent bytes'", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["request_body_sha256"] = hx("6") } }, ReasonBodyBytesMismatch},
		{"record uses the canonical digest as the body digest", func(t *testing.T, s *spec) {
			s.recMut = func(r map[string]any) { r["request_body_sha256"] = r["actual_prr_digest"] }
		}, ReasonBodyBytesMismatch},
	})
	// the two digests differ although the serializer is the canonical one: the domain prefix is what separates them
	b := build(t, newSpec())
	require.NotEqual(t, sha256Hex(b.files["sent_body.bin"]), canonicalPRRDigest(b.files["sent_body.bin"]))
}

// TestNumericProfileTokens pins the raw-token scan.
func TestNumericProfileTokens(t *testing.T) {
	for _, tok := range []string{"0", "-5", "7", "9007199254740991", "-9007199254740991"} {
		_, err := decodeStrict([]byte(`{"n":` + tok + `}`))
		require.NoError(t, err, tok)
	}
	for _, tok := range []string{"1.0", "1e3", "1E3", "-0", "9007199254740992", "-9007199254740992", "01", "1.", "0.5", "1e-3"} {
		_, err := decodeStrict([]byte(`{"n":` + tok + `}`))
		require.Error(t, err, tok)
		_, isNum := err.(*numberError)
		require.True(t, isNum, tok)
	}
	for _, syntax := range []string{"+1", ".5"} {
		_, err := decodeStrict([]byte(`{"n":` + syntax + `}`))
		require.Error(t, err, syntax)
	}
	_, err := decodeStrict([]byte(`{"s":"1.0 and 1e3 inside a string"}`))
	require.NoError(t, err, "a number-like text inside a string is not a number")
	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":1} x`, `{"a":`, "\xff", `{"a":{"b":{"c":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}}}`} {
		_, err := decodeStrict([]byte(bad))
		require.Error(t, err, bad)
	}
}

// TestExecutionResult covers the response facts.
func TestExecutionResult(t *testing.T) {
	mod := func(fn func(m map[string]any)) func(t *testing.T, s *spec) {
		return func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { modJSON(t, f, "execute_result.json", fn) }
		}
	}
	runCases(t, []refusalCase{
		{"provider refused", mod(func(m map[string]any) { m["status"] = 412 }), ReasonExecutionNotSuccessful},
		{"no etag", mod(func(m map[string]any) { m["etag"] = "" }), ReasonEvidenceNotRetained},
		{"no opc-request-id", mod(func(m map[string]any) { delete(m, "opc_request_id"); m["x"] = 1 }), ReasonEvidenceNotRetained},
		{"no date", mod(func(m map[string]any) { m["date"] = "" }), ReasonEvidenceNotRetained},
		{"wrong kind", mod(func(m map[string]any) { m["kind"] = "x" }), ReasonEvidenceMalformed},
		{"status is not a number", mod(func(m map[string]any) { m["status"] = "200" }), ReasonEvidenceMalformed},
		{"status differs from the ledger's", mod(func(m map[string]any) { m["status"] = 201 }), ReasonChainGap},
		{"etag differs from the ledger's", mod(func(m map[string]any) { m["etag"] = "etag-9" }), ReasonChainGap},
		{"opc id differs from the ledger's", mod(func(m map[string]any) { m["opc_request_id"] = "opc-9" }), ReasonChainGap},
	})
}

// TestPostStateBeyondVectors covers M31 (the write returned 200 but the object is still drifted) and the observation shape.
func TestPostStateBeyondVectors(t *testing.T) {
	runCases(t, []refusalCase{
		{"observe#2 still drifted", func(t *testing.T, s *spec) {
			s.observe2["observed"] = map[string]any{"tags.env": "drift", "tags.team": "net", "lifecycle_state": "AVAILABLE"}
		}, ReasonPostStateMismatch},
		{"observe#2 gains a mutable key", func(t *testing.T, s *spec) {
			s.observe2["observed"] = map[string]any{"tags.env": "prod", "tags.team": "net", "tags.extra": "x", "lifecycle_state": "AVAILABLE"}
		}, ReasonPostStateMismatch},
		{"observe#2 of another kind", func(t *testing.T, s *spec) { s.observe2["kind"] = "x" }, ReasonEvidenceMalformed},
	})
}

// TestSecretScan covers each secret pattern with a harmless control.
func TestSecretScan(t *testing.T) {
	for name, line := range map[string]string{
		"private-key-block":  "-----BEGIN EC PRIVATE KEY-----",
		"vault-token":        "token: hvs.CAESIJlkjhgfdsaqwertyuiop12345",
		"legacy-vault-token": "auth s.ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"bearer-credential":  "Authorization: Bearer abcdefghijklmnop0123456789",
		"provider-ocid":      "vcn ocid1.vcn.oc1.iad.aaaaaaaabbbbbbbbccccccccdddddddd",
		"assigned-secret":    `password="abcdefghijklmnop0123"`,
	} {
		t.Run(name, func(t *testing.T) {
			s := newSpec()
			s.filesMut = func(f map[string][]byte) { f["logs/extra.log"] = []byte("ok\n" + line + "\n") }
			r := build(t, s).check()
			need(t, r, ReasonSecretInEvidence)
			require.Contains(t, r.Detail, name)
			require.NotContains(t, r.Detail, "CAESIJ", "the detail never repeats the match")
		})
	}
	s := newSpec()
	s.filesMut = func(f map[string][]byte) {
		f["logs/extra.log"] = []byte("target res-1 status 200 token-count=3 ocid-style text without a full identifier\n")
	}
	accept(t, build(t, s).check())
}

// TestLedger covers damage to the ledger and its high-water mark.
func TestLedger(t *testing.T) {
	runCases(t, []refusalCase{
		{"not newline terminated", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["ledger.log"] = f["ledger.log"][:len(f["ledger.log"])-1] }
		}, approvalid.CodeLedgerCorrupt},
		{"broken hash chain", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.log"] = []byte(strings.Replace(string(f["ledger.log"]), `"etag":"etag-0"`, `"etag":"etag-X"`, 1))
			}
		}, approvalid.CodeLedgerCorrupt},
		{"unknown member in an entry", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.log"] = []byte(strings.Replace(string(f["ledger.log"]), `{"seq":1,`, `{"seq":1,"claimed":1,`, 1))
			}
		}, approvalid.CodeLedgerCorrupt},
		{"high-water ahead of the ledger", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { modJSON(t, f, "ledger.highwater", func(m map[string]any) { m["seq"] = 9 }) }
		}, ReasonLedgerHeadRegressed},
		{"high-water head is not the chain's", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				modJSON(t, f, "ledger.highwater", func(m map[string]any) { m["head_digest"] = hx("6") })
			}
		}, ReasonLedgerHeadRegressed},
		{"high-water file malformed", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				modJSON(t, f, "ledger.highwater", func(m map[string]any) { m["extra"] = 1 })
			}
		}, ReasonEvidenceMalformed},
		{"ledger without this approval", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["ledger.log"], f["ledger.highwater"] = onlyOtherLedger(t, f) }
		}, ReasonChainGap},
		{"ledger outcome is UNCERTAIN", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.log"], f["ledger.highwater"] = ledgerEndingWith(t, f, "UNCERTAIN")
			}
		}, ReasonChainGap},
		{"the approval is reserved twice", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.log"], f["ledger.highwater"] = ledgerEndingWith(t, f, "RESERVED-AGAIN")
			}
		}, ReasonApprovalReused},
		{"ledger entry in an unknown state", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.log"], f["ledger.highwater"] = ledgerEndingWith(t, f, "UNKNOWN-STATE")
			}
		}, approvalid.CodeLedgerCorrupt},
		{"ledger entry with a malformed reference", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["ledger.log"], f["ledger.highwater"] = ledgerEndingWith(t, f, "BAD-REF") }
		}, approvalid.CodeLedgerCorrupt},
		{"a completion for an approval that is not reserved", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["ledger.log"], f["ledger.highwater"] = ledgerEndingWith(t, f, "ORPHAN") }
		}, approvalid.CodeLedgerCorrupt},
		{"a second reservation of a held target", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.log"], f["ledger.highwater"] = ledgerEndingWith(t, f, "TARGET-HELD")
			}
		}, approvalid.CodeLedgerCorrupt},
		{"ledger entry names another target", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["ledger.log"], f["ledger.highwater"] = ledgerEndingWith(t, f, "OTHER-TARGET")
			}
		}, ReasonChainGap},
	})
}

// chainOf rebuilds a ledger from lines, chaining each to its predecessor, and returns the bytes and a matching high-water file.
func chainOf(t *testing.T, lines []ledgerLine) (ledger, hw []byte) {
	prev := genesisDigest
	var raw [][]byte
	for i := range lines {
		lines[i].Seq, lines[i].Prev = uint64(i+1), prev
		b := jb(t, lines[i])
		raw = append(raw, b)
		prev = sha256Hex(b)
	}
	return joinLines(raw), jb(t, map[string]any{"seq": len(lines), "head_digest": prev})
}

// ledgerOf reads the baseline's ledger lines back.
func ledgerOf(t *testing.T, f map[string][]byte) []ledgerLine {
	var out []ledgerLine
	for _, l := range strings.Split(strings.TrimSuffix(string(f["ledger.log"]), "\n"), "\n") {
		var e ledgerLine
		require.NoError(t, jsonUnmarshal([]byte(l), &e))
		out = append(out, e)
	}
	return out
}

// onlyOtherLedger is the baseline ledger without this execution's two entries.
func onlyOtherLedger(t *testing.T, f map[string][]byte) ([]byte, []byte) {
	return chainOf(t, ledgerOf(t, f)[:2])
}

// ledgerEndingWith replaces the last entry of the baseline ledger (or appends one) to model a ledger defect.
func ledgerEndingWith(t *testing.T, f map[string][]byte, what string) ([]byte, []byte) {
	l := ledgerOf(t, f)
	last := l[3]
	switch what {
	case "UNCERTAIN":
		l[3] = ledgerLine{State: "UNCERTAIN", Approval: last.Approval, Decision: last.Decision, Target: last.Target, Reason: "RESTART"}
	case "RESERVED-AGAIN":
		l = append(l, ledgerLine{State: "RESERVED", Approval: last.Approval, Decision: last.Decision, Target: last.Target})
	case "UNKNOWN-STATE":
		l[3].State = "ABORTED"
	case "BAD-REF":
		l[3].Decision = "not-a-digest"
	case "ORPHAN":
		l = append(l, ledgerLine{State: "COMPLETED", Approval: hx("c"), Decision: hx("d"), Target: "update-resource|res-8", Status: 200, ETag: "e", OPC: "o"})
	case "TARGET-HELD":
		l = l[:3]
		l = append(l, ledgerLine{State: "RESERVED", Approval: hx("c"), Decision: hx("d"), Target: last.Target})
	case "OTHER-TARGET":
		l[2].Target = "update-resource|res-7"
		l[3].Target = "update-resource|res-7"
	}
	return chainOf(t, l)
}

// TestEvidenceSet covers the cross-execution checks beyond V22 and V23.
func TestEvidenceSet(t *testing.T) {
	runCases(t, []refusalCase{
		{"set without this execution", func(t *testing.T, s *spec) {
			s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any { return set[:1] }
		}, ReasonChainGap},
		{"an earlier head forked from this chain", func(t *testing.T, s *spec) {
			s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any { set[0]["ledger_head"] = hx("5"); return set }
		}, ReasonLedgerHeadRegressed},
		{"this execution's position is not its COMPLETED entry", func(t *testing.T, s *spec) {
			s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any { set[1]["ledger_seq"] = int64(3); return set }
		}, ReasonLedgerHeadRegressed},
		{"set entry malformed", func(t *testing.T, s *spec) {
			s.setMut = func(set []map[string]any, _ [2]int64) []map[string]any { set[0]["approval_digest"] = "x"; return set }
		}, ReasonEvidenceMalformed},
		{"set file malformed", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) { f["evidence_set.json"] = []byte(`{"executions":{}}`) }
		}, ReasonEvidenceMalformed},
	})
	s := newSpec()
	s.noSet = true
	accept(t, build(t, s).check())
}

// TestProofChain covers the hash-linked step list beyond V25.
func TestProofChain(t *testing.T) {
	proof := func(fn func(t *testing.T, f map[string][]byte, m map[string]any)) func(t *testing.T, s *spec) {
		return func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				m, err := decodeObject(proofFor(t, f, ""))
				require.NoError(t, err)
				fn(t, f, m)
				f["proof.json"] = jb(t, m)
			}
		}
	}
	steps := func(m map[string]any) []any { return m["steps"].([]any) }
	runCases(t, []refusalCase{
		{"two steps swapped (M33)", proof(func(t *testing.T, f map[string][]byte, m map[string]any) {
			st := steps(m)
			st[0], st[5] = st[5], st[0]
		}), ReasonChainGap},
		{"a step digest is not the retained file's", proof(func(t *testing.T, f map[string][]byte, m map[string]any) {
			steps(m)[2].(map[string]any)["digest"] = hx("6")
		}), ReasonChainGap},
		{"the head is not the chain's", proof(func(t *testing.T, f map[string][]byte, m map[string]any) { m["head"] = hx("6") }), ReasonChainGap},
		{"a file altered after the proof (whitespace only)", func(t *testing.T, s *spec) {
			s.filesMut = func(f map[string][]byte) {
				f["proof.json"] = proofFor(t, f, "")
				f["observe2.json"] = append([]byte(" "), f["observe2.json"]...)
			}
		}, ReasonChainGap},
		{"proof of another kind", proof(func(t *testing.T, f map[string][]byte, m map[string]any) { m["kind"] = "x" }), ReasonEvidenceMalformed},
	})
}

// TestPolicyParsing pins the policy file reader.
func TestPolicyParsing(t *testing.T) {
	p, err := ParsePolicy([]byte(`{"pinned_current_bundle_digest":"` + hx("1") + `","writer_key_id":"w","pinned_contract_digests":["` + hx("2") + `"],"record_signed_at":true,"supported_derivations":["d"]}`))
	require.NoError(t, err)
	require.Equal(t, Policy{PinnedCurrentBundleDigest: hx("1"), WriterKeyID: "w", PinnedContractDigests: []string{hx("2")}, RecordSignedAt: true, SupportedDerivations: []string{"d"}}, p)
	_, err = ParsePolicy([]byte(`{"surprise":1}`))
	require.Error(t, err)
	_, err = ParsePolicy([]byte(`[]`))
	require.Error(t, err)
	_, err = ParsePolicy([]byte(`{"record_signed_at":1.5}`))
	require.Error(t, err)
}

// TestSupportedDerivationsPolicy checks that the verifier's own default is the derivation id of this build.
func TestSupportedDerivationsPolicy(t *testing.T) {
	s := newSpec()
	s.polMut = func(p *Policy, a, w tkey) { p.SupportedDerivations = []string{realizationrel.DerivationID, "other"} }
	accept(t, build(t, s).check())
	s = newSpec()
	s.polMut = func(p *Policy, a, w tkey) { p.SupportedDerivations = []string{"other"} }
	need(t, build(t, s).check(), approvalid.CodeDerivationUnsupported)
}

// TestRefusalIsNeverAcceptedOnGarbage runs the verifier on an empty and on a junk package: a refusal, never a panic.
func TestRefusalIsNeverAcceptedOnGarbage(t *testing.T) {
	r := Verify(emptyFS{}, Policy{})
	require.False(t, r.Accepted)
	b := build(t, newSpec())
	for name := range b.files {
		s := newSpec()
		n := name
		s.filesMut = func(f map[string][]byte) { f[n] = []byte("\x00\xff{{") }
		if n == "proof.json" || strings.HasPrefix(n, "logs/") {
			continue
		}
		r := build(t, s).check()
		require.False(t, r.Accepted, n)
	}
}

// TestTheUpdatePackageOfFormat1 covers the interaction digest of an update record: format 1 requires it, format 0 refuses it.
func TestTheUpdatePackageOfFormat1(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	v1 := map[string]any{"format": FormatIDv1}
	s := newSpec()
	s.manifest, s.recMut = v1, func(r map[string]any) { r["interaction_digest"] = d }
	// the fixture's Decision binds the wrapper document, as a format 0 package does; format 1 binds the observed projection (a
	// package of a real controller run is accepted in TestARuntimeUpdatePackageVerifiesAndNamesTheInteraction)
	need(t, build(t, s).check(), approvalid.CodeObserveDigestUnbound)
	runCases(t, []refusalCase{
		{"format 0 with the member", func(t *testing.T, s *spec) { s.recMut = func(r map[string]any) { r["interaction_digest"] = d } }, ReasonEvidenceMalformed},
		{"format 1 without the member", func(t *testing.T, s *spec) { s.manifest = v1 }, ReasonEvidenceMalformed},
		{"format 1 with a malformed member", func(t *testing.T, s *spec) {
			s.manifest, s.recMut = v1, func(r map[string]any) { r["interaction_digest"] = "x" }
		}, ReasonEvidenceMalformed},
		{"another format", func(t *testing.T, s *spec) { s.manifest = map[string]any{"format": "cic-m5-write-evidence/2"} }, ReasonFormatUnsupported},
	})
}

// TestThePolicyFileNamesTheResolutionJudge: a policy file may set the one judge the repository ships, and only completely.
func TestThePolicyFileNamesTheResolutionJudge(t *testing.T) {
	full := map[string]string{"operation": "create-vcn", "name_field": "display-name", "correlation_field": "cic-approval", "read_operation": "list-vcns",
		"read_path": "/20160918/vcns", "scope_query_key": "compartmentId", "name_query_key": "displayName", "paging_header": "opc-next-page"}
	enc := func(m map[string]any) []byte { b, _ := json.Marshal(map[string]any{"resolution_judge": m}); return b }
	as := map[string]any{}
	for k, v := range full {
		as[k] = v
	}
	p, err := ParsePolicy(enc(as))
	require.NoError(t, err)
	require.Equal(t, resolutionjudge.Judge{Operation: "create-vcn", NameField: "display-name", CorrelationField: "cic-approval", ReadOperation: "list-vcns",
		ReadPath: "/20160918/vcns", ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"}, p.Judge)
	for k := range full {
		cut := map[string]any{}
		for kk, vv := range full {
			if kk != k {
				cut[kk] = vv
			}
		}
		_, err = ParsePolicy(enc(cut))
		require.Error(t, err, "without "+k)
		empty := map[string]any{}
		for kk, vv := range full {
			empty[kk] = vv
		}
		empty[k] = ""
		_, err = ParsePolicy(enc(empty))
		require.Error(t, err, "empty "+k)
	}
	as["extra"] = 1
	_, err = ParsePolicy(enc(as))
	require.Error(t, err)
	_, err = ParsePolicy([]byte(`{"resolution_judge":"yes"}`))
	require.Error(t, err)
}
