package o1verify

import (
	"bytes"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/ledgerpos"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// effectProblems judges one step with the given decision fields and interaction records.
func effectProblems(t *testing.T, change map[string]any, records ...map[string]any) string {
	t.Helper()
	dec := map[string]any{}
	for _, f := range authzFields {
		dec[f] = "x"
	}
	for k, v := range map[string]any{"decision": "ALLOWED", "host_boundary": "sign+send", "effect": "external-read", "operation": "observe", "principal": "service:s/bearer"} {
		dec[k] = v
	}
	for k, v := range change {
		dec[k] = v
	}
	digest, _, ok := recordDigest(authzHeader, authzFields, dec)
	require.True(t, ok)
	step := map[string]any{"references": map[string]any{"authorization_decision": map[string]any{"digest": digest}, "host_interactions": map[string]any{"digest": "L"}}}
	var out []string
	checkEffects([]any{step}, Options{AuthorizationDecisions: map[string]map[string]any{digest: dec}, HostInteractions: map[string][]map[string]any{"L": records}},
		func(f string, a ...any) { out = append(out, f) })
	return strings.Join(out, "\n")
}

func sentRec(decision, method, operation string) map[string]any {
	return map[string]any{"decision": decision, "method": method, "intent": map[string]any{"operation": operation}, "request_body_sha256": nil, "status": nil, "response_body_sha256": nil}
}

func TestCheckEffects(t *testing.T) {
	get := sentRec("allowed", "GET", "observe")
	assert.Empty(t, effectProblems(t, nil, get))
	assert.Empty(t, effectProblems(t, map[string]any{"effect": "external-write", "operation": "destroy"}, sentRec("allowed", "DELETE", "destroy")))
	assert.Empty(t, effectProblems(t, nil, sentRec("denied", "DELETE", "destroy")), "a refusal sent nothing")
	for name, c := range map[string]struct {
		change map[string]any
		rec    map[string]any
		code   string
	}{
		"a delete under a read":          {nil, sentRec("allowed", "DELETE", "observe"), "HOST_INTERACTION_EFFECT_MISMATCH"},
		"a failed delete under a read":   {nil, sentRec("failed", "DELETE", "observe"), "HOST_INTERACTION_EFFECT_MISMATCH"},
		"an unknown record decision":     {nil, sentRec("maybe", "DELETE", "observe"), "HOST_INTERACTION_EFFECT_MISMATCH"},
		"another operation":              {nil, sentRec("allowed", "GET", "destroy"), "HOST_INTERACTION_OPERATION_MISMATCH"},
		"a send under a local effect":    {map[string]any{"effect": "local"}, get, "HOST_INTERACTION_EFFECT_MISMATCH"},
		"a send under a denial":          {map[string]any{"decision": "DENIED"}, get, "HOST_INTERACTION_UNAUTHORIZED"},
		"a send of another boundary":     {map[string]any{"host_boundary": "none"}, get, "HOST_INTERACTION_UNAUTHORIZED"},
		"a send without a principal":     {map[string]any{"principal": "unavailable"}, get, "HOST_INTERACTION_UNAUTHORIZED"},
		"an empty principal record":      {map[string]any{"principal": ":/"}, get, "HOST_INTERACTION_UNAUTHORIZED"},
		"a principal without an id":      {map[string]any{"principal": "service:/bearer"}, get, "HOST_INTERACTION_UNAUTHORIZED"},
		"a principal without a method":   {map[string]any{"principal": ":op/"}, get, "HOST_INTERACTION_UNAUTHORIZED"},
		"a principal of an unknown type": {map[string]any{"principal": "bogus:op/bearer"}, get, "HOST_INTERACTION_UNAUTHORIZED"},
		"a denial that has an answer":    {nil, map[string]any{"decision": "denied", "status": "200"}, "HOST_INTERACTION_DENIED_BUT_ANSWERED"},
		"a body sent under a read":       {nil, map[string]any{"decision": "allowed", "method": "GET", "intent": map[string]any{"operation": "observe"}, "request_body_sha256": "sha256:00"}, "HOST_INTERACTION_EFFECT_MISMATCH"},
		"a record without a method":      {nil, map[string]any{"decision": "allowed", "intent": map[string]any{"operation": "observe"}}, "HOST_INTERACTION_EFFECT_MISMATCH"},
	} {
		assert.Contains(t, effectProblems(t, c.change, c.rec), c.code, name)
	}
	var none []string
	checkEffects([]any{map[string]any{"references": map[string]any{"host_interactions": map[string]any{"digest": "L"}}}},
		Options{HostInteractions: map[string][]map[string]any{"L": {get}}}, func(f string, a ...any) { none = append(none, f) })
	assert.Contains(t, strings.Join(none, "\n"), "HOST_INTERACTION_UNAUTHORIZED", "a send of a step without any decision")
}

// The host's record of the ledger position before a read is not a request: a list that holds it next to the allowed read has no problem, and
// the read after it is still judged (a delete there is still a mismatch).
func TestAPositionRecordBeforeAReadIsNoSentRequest(t *testing.T) {
	marker := map[string]any{ledgerpos.Header: "CICLEDGERPOS\nseq=0\n"}
	assert.Empty(t, effectProblems(t, nil, marker, sentRec("allowed", "GET", "observe")), "the marker is no sent request")
	assert.Contains(t, effectProblems(t, nil, marker, sentRec("allowed", "DELETE", "observe")), "HOST_INTERACTION_EFFECT_MISMATCH", "the read after it is judged as before")
	assert.Contains(t, effectProblems(t, nil, marker, sentRec("allowed", "GET", "destroy")), "HOST_INTERACTION_OPERATION_MISMATCH")
}

// The artifact the relay produced before the host was bound to the step: an observe step of an authenticated caller whose
// guest deleted. Every digest in it is right, and the verifier of that version accepted it.
func TestVerifyRefusesADeleteSealedUnderAnObserveStep(t *testing.T) {
	raw, err := os.ReadFile("testdata/delete-in-observe-step.json")
	require.NoError(t, err)
	var f struct {
		Artifact     json.RawMessage             `json:"artifact"`
		Interactions map[string][]map[string]any `json:"host_interactions"`
		Decisions    map[string]map[string]any   `json:"authorization_decisions"`
		Contexts     map[string]map[string]any   `json:"execution_contexts"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	require.NoError(t, dec.Decode(&f))
	res := Verify(f.Artifact, Options{Verifier: VerifierInfo{ID: "o1verify", Version: "14"}, HostInteractions: f.Interactions,
		AuthorizationDecisions: f.Decisions, ExecutionContexts: f.Contexts})
	require.Len(t, res.Problems, 2, "nothing else is wrong with it: %v", res.Problems)
	assert.Contains(t, res.Problems[0], "HOST_INTERACTION_OPERATION_MISMATCH")
	assert.Contains(t, res.Problems[1], "HOST_INTERACTION_EFFECT_MISMATCH")
	assert.NotEqual(t, VerdictVerified, res.EvidenceVerdict)
	assert.NotEqual(t, AcceptanceAccepted, res.Acceptance)
}

// Every native component known to have an effect leaves the verification incomplete; a refused step had none, and a
// component the list does not name is not flagged (the list is not a proof of coverage).
func TestEveryKnownEffectfulNativeStepIsNotCovered(t *testing.T) {
	step := func(side, module, execution string) any {
		return map[string]any{side: map[string]any{"module_id": module}, "outcome": map[string]any{"execution": execution}}
	}
	for _, id := range []string{"http@1.0", "cic.artifact.sign@1.0", "cic.pipeline.start@1.0", "cic.pipeline.test@1.0",
		"cic.pipeline.validate@1.0", "cic.pipeline.release@1.0", "cic.repo.build@1.0", "ci.build@1.0"} {
		for _, side := range []string{"requested", "executed"} {
			got := unrecordedEffects([]any{step(side, id, "SUCCEEDED")})
			require.Len(t, got, 1, "%s %s", side, id)
			assert.Contains(t, got[0], id)
			assert.Contains(t, got[0], "NATIVE_EFFECT_NOT_COVERED")
		}
		assert.Empty(t, unrecordedEffects([]any{step("requested", id, "REJECTED")}), id)
	}
	for _, id := range []string{"core.test@1.0", "cert.selfsigned@1.0", "m@1.0"} {
		assert.Empty(t, unrecordedEffects([]any{step("requested", id, "SUCCEEDED")}), id)
	}
}

// A step of the native HTTP capability leaves the verification incomplete, whatever else the artifact says; a refused one
// sent nothing.
func TestANativeHTTPStepIsNeverCovered(t *testing.T) {
	step := func(module, execution string) any {
		return map[string]any{"requested": map[string]any{"module_id": module}, "outcome": map[string]any{"execution": execution}}
	}
	for _, execution := range []string{"SUCCEEDED", "FAILED", "ABORTED", ""} {
		got := unrecordedEffects([]any{step("m@1.0", "SUCCEEDED"), step("http@1.0", execution)})
		require.Len(t, got, 1, execution)
		assert.Contains(t, got[0], "step 1")
		assert.Contains(t, got[0], "NATIVE_EFFECT_NOT_COVERED")
	}
	assert.Empty(t, unrecordedEffects([]any{step("http@1.0", "REJECTED"), step("m@1.0", "SUCCEEDED"), "not a step"}))
	res := Verify([]byte(`{"kind":"ProofArtifact","version":"2.0","chain_version":"CICCHAINv2","steps":[{"requested":{"module_id":"http@1.0"},"outcome":{"execution":"SUCCEEDED"}}]}`),
		Options{Verifier: VerifierInfo{ID: "o1verify", Version: "14"}})
	assert.Contains(t, strings.Join(res.UnresolvedReferences, "\n"), "NATIVE_EFFECT_NOT_COVERED")
	assert.NotEqual(t, VerdictVerified, res.EvidenceVerdict)
	assert.NotEqual(t, AcceptanceAccepted, res.Acceptance)
}

// A companion read is accepted inside a step only where the record's own retained policy declares it a companion of the step's operation and
// the step reads: not under a write step's decision, not of another operation, not for an operation the policy does not declare so, and not
// when the policy is not retained.
func TestACompanionReadIsAcceptedOnlyWhereTheRetainedPolicyDeclaresIt(t *testing.T) {
	pol := hostsign.Policy{Hosts: []string{"h"}, Bindings: map[string]string{}, Operations: map[string]hostsign.OperationPolicy{
		"observe":             {Methods: []string{"GET"}, PathTemplate: "/x/{resource_id}"},
		"observe-attachments": {Methods: []string{"GET"}, PathTemplate: "/y", Collection: true, ReadsFor: "observe"},
		"plain-list":          {Methods: []string{"GET"}, PathTemplate: "/z", Collection: true},
	}}
	raw := pol.Bytes()
	store := originEvidence{pol.Digest(): raw}
	rec := map[string]any{"policy_digest": pol.Digest()}
	read := map[string]string{"effect": "external-read", "operation": "observe"}
	for name, c := range map[string]struct {
		opt  Options
		op   string
		dec  map[string]string
		want bool
	}{
		"the declared companion of a read step": {Options{Evidence: store}, "observe-attachments", read, true},
		"under a write step":                    {Options{Evidence: store}, "observe-attachments", map[string]string{"effect": "external-write", "operation": "observe"}, false},
		"of another operation":                  {Options{Evidence: store}, "observe-attachments", map[string]string{"effect": "external-read", "operation": "poll"}, false},
		"an operation that is no companion":     {Options{Evidence: store}, "plain-list", read, false},
		"an operation the policy does not know": {Options{Evidence: store}, "nothing", read, false},
		"a policy that is not retained":         {Options{Evidence: originEvidence{}}, "observe-attachments", read, false},
		"no evidence at all":                    {Options{}, "observe-attachments", read, false},
	} {
		assert.Equal(t, c.want, companionRead(c.opt, rec, c.op, c.dec), name)
	}
}
