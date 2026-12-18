package controlledwrite

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
	"centralrelay/pkg/strictjson"
)

// KindMeasurementEvidence is the wire kind of the measurement evidence artifact a provider-measured contract points to.
const KindMeasurementEvidence = "CICMeasurementEvidenceV1"

// EvidenceSource returns the bytes of the evidence artifact stored under a digest, or false when it has none. The bytes are
// never trusted: AdmitContract recomputes their digest.
type EvidenceSource func(digest string) ([]byte, bool)

// evidenceShape is the strict JSON shape of a measurement evidence artifact.
var evidenceShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "contract_id": nil, "contract_version": nil,
		"members": {Elem: &strictjson.Shape{Keys: map[string]*strictjson.Shape{"body_member": nil, "semantics": nil}, Required: []string{"body_member", "semantics"}}},
	},
	Required: []string{"kind", "contract_id", "contract_version", "members"},
}

// evidenceWire is the decoded evidence artifact, read only after the strict scan.
type evidenceWire struct {
	Kind            string `json:"kind"`
	ContractID      string `json:"contract_id"`
	ContractVersion string `json:"contract_version"`
	Members         []struct {
		BodyMember string `json:"body_member"`
		Semantics  string `json:"semantics"`
	} `json:"members"`
}

// evidenceDigest is the content digest of an evidence artifact: sha256 of its exact bytes.
func evidenceDigest(raw []byte) string {
	s := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(s[:])
}

// AdmitContract admits a member contract for the runtime. The pin and every rule of realizationrel.Admit apply first. A
// contract marked provider-measured is then admitted only if its measurement_evidence_digest names an artifact that the
// source returns, whose content digest recomputed here is that digest, and which says it is the measurement of exactly this
// contract (kind, contract_id, version, and the semantics of every body member); anything else is MEASUREMENT_EVIDENCE_INVALID.
// The label alone is never evidence. A synthetic contract is admitted as synthetic and stays reported as such (Measured).
// The evidence artifact is checked for content and binding, not for who produced it; its authenticity rests on the operator's
// pin of the contract that names its digest.
func AdmitContract(contractBytes []byte, pinned []string, evidence EvidenceSource) (*realizationrel.Admitted, error) {
	a, err := realizationrel.Admit(contractBytes, pinned)
	if err != nil {
		return nil, fromRealization(StageContract, err)
	}
	if a.Measured() != realizationrel.MeasuredProviderMeasured {
		return a, nil
	}
	bad := func(format string, args ...any) error {
		return denyf(StageContract, approvalid.CodeMeasurementEvidenceInvalid, format, args...)
	}
	want := a.MeasurementEvidenceDigest()
	if evidence == nil {
		return nil, bad("no evidence source is configured for the provider-measured contract %s", a.ID())
	}
	raw, ok := evidence(want)
	if !ok {
		return nil, bad("no evidence artifact is available for %s", want)
	}
	if got := evidenceDigest(raw); got != want {
		return nil, bad("the evidence artifact hashes to %s, the contract names %s", got, want)
	}
	if err := strictjson.Scan(raw, evidenceShape); err != nil {
		return nil, bad("the evidence artifact is not well formed: %v", err)
	}
	var w evidenceWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, bad("the evidence artifact is not well formed: %v", err)
	}
	if w.Kind != KindMeasurementEvidence {
		return nil, bad("the evidence artifact kind is %q, not %s", w.Kind, KindMeasurementEvidence)
	}
	if w.ContractID != a.ID() || w.ContractVersion != a.Version() {
		return nil, bad("the evidence artifact is for contract %s %s, not %s %s", w.ContractID, w.ContractVersion, a.ID(), a.Version())
	}
	have := map[string]string{}
	for _, m := range w.Members {
		if _, dup := have[m.BodyMember]; dup {
			return nil, bad("the evidence artifact lists member %q twice", m.BodyMember)
		}
		have[m.BodyMember] = m.Semantics
	}
	sem := a.BodyMemberSemantics()
	if len(have) != len(sem) {
		return nil, bad("the evidence artifact covers %d members, the contract has %d", len(have), len(sem))
	}
	for name, s := range sem {
		if have[name] != s {
			return nil, bad("the evidence artifact says member %q has semantics %q, the contract says %q", name, have[name], s)
		}
	}
	return a, nil
}
