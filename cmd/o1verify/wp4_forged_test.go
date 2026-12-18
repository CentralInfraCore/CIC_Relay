// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/o1verify/attest"
	"centralrelay/pkg/trustbundle"
)

// A valid signature is not a valid statement. Each case takes the recorded real run, changes what it says, rebuilds every
// digest up to the chain hash, signs the persistence with a recorder key the pinned bundle trusts, and runs the whole
// verification command: the cryptography holds, and the verifier refuses the content with its own code.

// forgery is the recorded run opened up for rewriting by who holds the recorder key.
type forgery struct {
	art       cabinet.ProofArtifactV2
	list      []evalrecord.Record
	decision  cabinet.AuthorizationRecordV2
	context   map[string]string
	objects   map[string][]byte
	accepted  []string
	recorder  key
	forgetObj string // an object left out of the store
}

func openRecorded(t *testing.T) *forgery {
	t.Helper()
	fx := filepath.Join("..", "..", "pkg", "o1verify", "testdata", "wp4-v4")
	read := func(name string, into any) []byte {
		b, err := os.ReadFile(filepath.Join(fx, name))
		require.NoError(t, err)
		if into != nil {
			require.NoError(t, json.Unmarshal(b, into))
		}
		return b
	}
	f := &forgery{objects: map[string][]byte{}, recorder: newKey(t), accepted: []string{string(read("accepted.txt", nil))}}
	read("artifact.json", &f.art)
	var lists map[string][]map[string]string
	read("interactions.json", &lists)
	for _, item := range lists[f.art.Steps[0].References.HostInteractions.Digest] {
		rec, err := evalrecord.Parse([]byte(item[evalrecord.Header]))
		require.NoError(t, err)
		f.list = append(f.list, rec)
	}
	var decisions map[string]cabinet.AuthorizationRecordV2
	read("decisions.json", &decisions)
	f.decision = decisions[f.art.Steps[0].References.AuthorizationDecision.Digest]
	var contexts map[string]map[string]string
	read("contexts.json", &contexts)
	f.context = contexts[f.art.Steps[0].References.ExecutionContext.Digest]
	entries, err := os.ReadDir(filepath.Join(fx, "objects"))
	require.NoError(t, err)
	for _, e := range entries {
		f.put(read(filepath.Join("objects", e.Name()), nil))
	}
	return f
}

func (f *forgery) put(b []byte) string {
	d := sha(b)
	f.objects[d] = b
	return d
}

func (f *forgery) contextText() []byte {
	c := f.context
	fields := fmt.Sprintf("workflow_id=%s\ntrust_mode=%s\nprincipal=%s\nrealization_context_digest=%s\n",
		c["workflow_id"], c["trust_mode"], c["principal"], c["realization_context_digest"])
	if id, ok := c["execution_id"]; ok {
		return []byte("CICEXECCTXv3\n" + fields + "execution_id=" + id + "\n")
	}
	return []byte("CICEXECCTXv2\n" + fields)
}

// bound opens the step's output and bound record; sealed writes them back, every digest recomputed.
func (f *forgery) bound(t *testing.T) (out map[string]any, rec boundrecord.Record) {
	t.Helper()
	require.NoError(t, json.Unmarshal(f.objects[*f.art.Steps[0].OutputDigest], &out))
	require.NoError(t, json.Unmarshal(f.objects[out["record_digest"].(string)], &rec))
	return out, rec
}

func (f *forgery) sealed(t *testing.T, out map[string]any, rec boundrecord.Record) {
	t.Helper()
	rec = boundrecord.Seal(rec.Input, rec.Result)
	f.put(rec.Input.Bytes())
	out["binding_digest"], out["record_digest"], out["verdict_object"] = rec.BindingDigest, f.put(rec.Bytes()), rec.Result.Object
	b, err := json.Marshal(out)
	require.NoError(t, err)
	d := f.put(b)
	f.art.Steps[0].OutputDigest = &d
}

// verify rebuilds the chain over what the forgery now says, signs it and runs the command.
func (f *forgery) verify(t *testing.T) (int, o1verify.Result) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, v any) string {
		b, ok := v.([]byte)
		if !ok {
			var err error
			b, err = json.Marshal(v)
			require.NoError(t, err)
		}
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	step := &f.art.Steps[0]
	records := []map[string]any{}
	for _, r := range f.list {
		b, err := evalrecord.Bytes(r)
		require.NoError(t, err)
		f.put(b)
		records = append(records, map[string]any{evalrecord.Header: string(b)})
	}
	listDigest, err := o1verify.InteractionsDigest(records)
	require.NoError(t, err)
	step.References.HostInteractions = cabinet.HostInteractionsRefV2{Digest: listDigest, Count: len(records)}
	f.put([]byte(f.decision.Canonical()))
	step.References.AuthorizationDecision = &cabinet.DigestRefV2{Digest: f.decision.Digest()}
	step.References.ExecutionContext = cabinet.DigestRefV2{Digest: f.put(f.contextText())}
	require.NoError(t, cabinet.SealArtifactV2(&f.art))

	require.NoError(t, os.Mkdir(filepath.Join(dir, "objects"), 0o700))
	for d, b := range f.objects {
		if d != f.forgetObj {
			write(filepath.Join("objects", strings.TrimPrefix(d, "sha256:")), b)
		}
	}
	chain := f.art.ChainHash
	sig := ed25519.Sign(f.recorder.priv, attest.RecorderSignedBytes(chain, f.recorder.id, attest.AlgEd25519))
	accepted, err := json.Marshal(f.accepted)
	require.NoError(t, err)
	bundle := []byte(`{"kind":"CICTrustBundle","bundle_version":3,"issued_at":"2026-11-28T10:00:00Z","authorities":[{"key_id":"` + f.recorder.id +
		`","roles":["recorder:attest"]}],"accepted_profiles":[],"accepted_evaluator_policies":` + string(accepted) + `}`)
	code, doc, stderr := exec(t,
		"--artifact", write("artifact.json", f.art),
		"--interactions", write("interactions.json", map[string]any{listDigest: records}),
		"--decisions", write("decisions.json", map[string]any{f.decision.Digest(): f.decision}),
		"--contexts", write("contexts.json", map[string]any{step.References.ExecutionContext.Digest: f.context}),
		"--persistence", write("persistence.json", o1verify.Persistence{ArtifactChainHash: chain, Persisted: true, Recorder: "relay", Commit: "file:" + d("99"),
			Attestation: &o1verify.Attestation{Kind: "recorder-signature", SignerKeyID: f.recorder.id, SignatureDigest: sha(sig)}}),
		"--attestation-material", write("material.json", map[string]string{"signature_b64": base64.StdEncoding.EncodeToString(sig),
			"spki_b64": base64.StdEncoding.EncodeToString(f.recorder.spki)}),
		"--bundle", write("bundle.json", bundle), "--bundle-pin", trustbundle.Digest(bundle),
		"--evidence", filepath.Join(dir, "objects"), "--require-persistence", "--policy-digest", d("cc"))
	require.NotEqual(t, 2, code, stderr)
	raw, err := json.Marshal(doc["result"])
	require.NoError(t, err)
	var res o1verify.Result
	require.NoError(t, json.Unmarshal(raw, &res))
	return code, res
}

func TestARebuiltAndSignedUnchangedRunIsAccepted(t *testing.T) {
	f := openRecorded(t)
	original := f.art.ChainHash
	code, res := f.verify(t)
	require.Empty(t, res.Problems)
	assert.Equal(t, 0, code)
	assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance)
	assert.Equal(t, original, f.art.ChainHash, "the rebuild reproduces the recorded chain")
}

func TestAValidSignatureDoesNotMakeAWrongStatementAcceptable(t *testing.T) {
	other := "sha256:" + strings.Repeat("9", 64)
	cases := map[string]struct {
		code  string
		forge func(t *testing.T, f *forgery)
	}{
		"a record of another execution": {"EVALUATION_CONTEXT_MISMATCH", func(_ *testing.T, f *forgery) {
			f.context["execution_id"] = "00000000-0000-4000-8000-000000000000"
		}},
		"a record of another input": {"EVALUATION_CONTEXT_MISMATCH", func(_ *testing.T, f *forgery) { f.list[0].InputDigest = other }},
		"a module the policy does not grant, said consistently": {"BINDING_MODULE_UNAUTHORIZED", func(_ *testing.T, f *forgery) {
			f.art.Steps[0].Executed.EnvelopeDigest, f.list[0].ModuleEnvelopeDigest, f.decision.EnvelopeDigest = &other, &other, other
		}},
		"a policy of the forger's own": {"EVALUATOR_POLICY_UNACCEPTED", func(_ *testing.T, f *forgery) {
			d := f.put(append(bytes.Clone(f.objects[*f.list[0].EvaluatorPolicyDigest]), ' '))
			f.list[0].EvaluatorPolicyDigest = &d
		}},
		"an evaluator the policy does not allow, said consistently": {"EVALUATOR_UNAUTHORIZED", func(t *testing.T, f *forgery) {
			f.list[0].EvaluatorBinarySHA256 = &other
			out, rec := f.bound(t)
			rec.Result.BinaryDigest = other
			f.sealed(t, out, rec)
		}},
		"an outcome the verdict does not say": {"BOUND_", func(t *testing.T, f *forgery) {
			out, rec := f.bound(t)
			rec.Result.Object = "DRIFT"
			f.sealed(t, out, rec)
		}},
		"a request whose observed side is not the observation": {"BOUND_", func(t *testing.T, f *forgery) {
			out, rec := f.bound(t)
			request := f.objects[rec.Input.Request.Digest]
			at := bytes.Index(request, []byte(`"observation"`))
			forged := append(bytes.Clone(request[:at]), bytes.Replace(request[at:], []byte("prod-vcn"), []byte("other-vcn"), 1)...)
			require.NotEqual(t, request, forged)
			rec.Input.Request.Digest, rec.Input.Request.Locator = f.put(forged), "cas:"+sha(forged)
			response := bytes.Replace(f.objects[*f.list[0].ResponseSHA256], []byte(sha(request)), []byte(sha(forged)), 1)
			rd, qd, bd := f.put(response), sha(forged), rec.Input.Digest()
			f.list[0].ResponseSHA256, f.list[0].RequestSHA256, f.list[0].BindingDigest = &rd, &qd, &bd
			rec.Result.RequestDigest, rec.Result.InputBindingDigest = qd, bd
			f.sealed(t, out, rec)
		}},
		"a second evaluation beside the successful one": {"EVALUATION_AMBIGUOUS", func(_ *testing.T, f *forgery) {
			second := f.list[0]
			second.Seq, second.InteractionID = 1, fmt.Sprintf("%s/0/1", second.ExecutionID)
			f.list = append(f.list, second)
		}},
		"success over a failed evaluation": {"EVALUATION_OUTCOME_MISMATCH", func(_ *testing.T, f *forgery) {
			c := "EVALUATOR_FAILED"
			f.list[0].Decision, f.list[0].Code, f.list[0].VerdictDigest = evalrecord.Failed, &c, nil
		}},
		"an evaluate step dressed as one from before the evaluation": {"EVALUATION_MISSING", func(_ *testing.T, f *forgery) {
			delete(f.context, "execution_id")
			f.list = nil
		}},
		"success without any evaluation": {"EVALUATION_MISSING", func(_ *testing.T, f *forgery) { f.list = nil }},
		"evidence withheld":              {"EVIDENCE_MISSING", func(_ *testing.T, f *forgery) { f.forgetObj = *f.list[0].ResponseSHA256 }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := openRecorded(t)
			c.forge(t, f)
			code, res := f.verify(t)
			assert.Equal(t, 1, code)
			assert.Equal(t, o1verify.EvidencePersisted, res.Dimensions.Evidence, "the signature over the rebuilt chain holds")
			assert.Equal(t, o1verify.VerdictNotVerified, res.EvidenceVerdict)
			assert.NotEqual(t, o1verify.AcceptanceAccepted, res.Acceptance)
			require.NotEmpty(t, res.Problems)
			for _, p := range res.Problems {
				assert.True(t, strings.HasPrefix(p, c.code), "only the semantic refusal, got %q", p)
			}
		})
	}
}

// KNOWN LIMIT (contract 11): the verifier does not run the evaluator again. Who holds the recorder key and rewrites the
// evaluator's answer and everything that rests on it, consistently, is believed. If a re-execution check is added, this test
// has to turn into a refusal.
func TestKnownLimitAConsistentlyForgedAnswerIsAccepted(t *testing.T) {
	f := openRecorded(t)
	out, rec := f.bound(t)
	response := f.objects[*f.list[0].ResponseSHA256]
	verdict := f.objects[rec.Result.VerdictDigest]
	forgedVerdict := bytes.ReplaceAll(verdict, []byte("CONFORMANT"), []byte("DRIFT"))
	require.NotEqual(t, verdict, forgedVerdict)
	forged := bytes.Replace(response, verdict, forgedVerdict, 1)
	forged = bytes.Replace(forged, []byte(sha(verdict)), []byte(sha(forgedVerdict)), 1)
	rd, vd := f.put(forged), f.put(forgedVerdict)
	f.list[0].ResponseSHA256, f.list[0].VerdictDigest = &rd, &vd
	rec.Result.VerdictDigest, rec.Result.VerdictLocator, rec.Result.Object = vd, "cas:"+vd, "DRIFT"
	f.sealed(t, out, rec)

	code, res := f.verify(t)
	assert.Equal(t, 0, code, "%v", res.Problems)
	assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance)
}
