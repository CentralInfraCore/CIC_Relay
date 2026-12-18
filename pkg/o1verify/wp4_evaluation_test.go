// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/evidencestore"
)

// The rules of WP4-VER against a recorded run of the real binding module and evaluator (testdata/wp4): the run verifies as
// recorded, and each row of 8.1 and case of 8.2 is refused when it alone is broken.

// wp4Fixture is the recorded run of the current verdict contract; wp4/ is the one of the earlier contract.
const wp4Fixture = "wp4-v4"

type memEvidence map[string][]byte

func (m memEvidence) Get(d string) ([]byte, error) {
	b, ok := m[d]
	if !ok {
		return nil, &evidencestore.Error{Code: evidencestore.CodeMissing, Digest: d, Detail: "absent"}
	}
	return b, nil
}

func (m memEvidence) put(b []byte) string {
	d := sha(b)
	m[d] = b
	return d
}

type wp4Run struct {
	doc []byte
	art map[string]any
	opt Options
	mem memEvidence
}

func wp4File(t *testing.T, name string, into any) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", wp4Fixture, name))
	require.NoError(t, err)
	if into != nil {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		require.NoError(t, dec.Decode(into))
	}
	return raw
}

func recorded(t *testing.T) *wp4Run {
	t.Helper()
	r := &wp4Run{mem: memEvidence{}}
	r.doc = wp4File(t, "artifact.json", &r.art)
	r.opt = Options{HostInteractions: map[string][]map[string]any{}, AuthorizationDecisions: map[string]map[string]any{},
		ExecutionContexts: map[string]map[string]any{}, Evidence: r.mem,
		AcceptedEvaluatorPolicies: []string{string(wp4File(t, "accepted.txt", nil))}}
	wp4File(t, "interactions.json", &r.opt.HostInteractions)
	wp4File(t, "decisions.json", &r.opt.AuthorizationDecisions)
	wp4File(t, "contexts.json", &r.opt.ExecutionContexts)
	entries, err := os.ReadDir(filepath.Join("testdata", wp4Fixture, "objects"))
	require.NoError(t, err)
	for _, e := range entries {
		r.mem.put(wp4File(t, filepath.Join("objects", e.Name()), nil))
	}
	return r
}

func (r *wp4Run) step() map[string]any { return r.art["steps"].([]any)[0].(map[string]any) }

func (r *wp4Run) at(path string) (map[string]any, string) {
	parts := strings.Split(path, ".")
	m := r.step()
	for _, p := range parts[:len(parts)-1] {
		m = m[p].(map[string]any)
	}
	return m, parts[len(parts)-1]
}

func (r *wp4Run) set(path string, v any) { m, k := r.at(path); m[k] = v }

func (r *wp4Run) list() string { return str(r.step(), "references.host_interactions.digest") }

func (r *wp4Run) record(t *testing.T) evalrecord.Record {
	t.Helper()
	rec, err := evalrecord.Parse([]byte(r.opt.HostInteractions[r.list()][0][evalrecord.Header].(string)))
	require.NoError(t, err)
	return rec
}

func (r *wp4Run) records(t *testing.T, recs ...evalrecord.Record) {
	t.Helper()
	list := []map[string]any{}
	for _, rec := range recs {
		b, err := evalrecord.Bytes(rec)
		require.NoError(t, err)
		list = append(list, map[string]any{evalrecord.Header: string(b)})
	}
	r.opt.HostInteractions[r.list()] = list
}

func (r *wp4Run) alter(t *testing.T, f func(*evalrecord.Record)) {
	t.Helper()
	rec := r.record(t)
	f(&rec)
	rec.InteractionID = fmt.Sprintf("%s/%d/%d", rec.ExecutionID, rec.StepIndex, rec.Seq)
	r.records(t, rec)
}

// judge runs the evaluation rules alone: a test that rewrites a record does not have to rebuild the chain around it.
func (r *wp4Run) judge() string {
	var problems []string
	checkEvaluations(r.art, r.art["steps"].([]any), r.opt, &Result{}, func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) })
	return strings.Join(problems, " | ")
}

// output replaces the step's output and the record behind it; the evaluation record keeps naming what it named.
func (r *wp4Run) output(t *testing.T, f func(out map[string]any, rec *boundrecord.Record) []byte) {
	t.Helper()
	var out map[string]any
	require.NoError(t, json.Unmarshal(r.mem[str(r.step(), "output_digest")], &out))
	var rec boundrecord.Record
	require.NoError(t, json.Unmarshal(r.mem[out["record_digest"].(string)], &rec))
	if b := f(out, &rec); b != nil {
		out["record_digest"] = r.mem.put(b)
	}
	b, err := json.Marshal(out)
	require.NoError(t, err)
	r.set("output_digest", r.mem.put(b))
}

func ptr(s string) *string { return &s }

func TestTheRecordedRunVerifies(t *testing.T) {
	r := recorded(t)
	res := Verify(r.doc, r.opt)
	require.Empty(t, res.Problems)
	assert.Equal(t, VerificationComplete, res.Dimensions.Verification)
	assert.Equal(t, VerdictVerified, res.EvidenceVerdict)
	assert.Empty(t, r.judge())

	claim, ok := ClaimOf(r.doc, r.opt.ExecutionContexts)
	require.True(t, ok)
	r.opt.PriorClaims = []ExecutionClaim{claim}
	assert.Empty(t, Verify(r.doc, r.opt).Problems, "the same artifact again is the same execution")
	r.opt.PriorClaims = []ExecutionClaim{{ExecutionID: claim.ExecutionID, ChainHash: sha([]byte("another chain"))}}
	assert.Contains(t, joined(Verify(r.doc, r.opt)), "EXECUTION_ID_REUSED")

	r = recorded(t)
	r.opt.Evidence = nil
	res = Verify(r.doc, r.opt)
	assert.Equal(t, VerdictNotVerified, res.EvidenceVerdict)
	assert.Contains(t, joined(res), evidencestore.CodeMissing)
}

// Missing evidence is a failure, and so is altered evidence, whichever object it is.
func TestEveryStoredObjectIsNeededAndChecked(t *testing.T) {
	all := recorded(t).mem
	require.Greater(t, len(all), 10)
	for d, b := range all {
		// the evaluation record's own bytes travel in the interaction list; the stored copy is not read
		if bytes.HasPrefix(b, []byte(evalrecord.Header)) {
			continue
		}
		r := recorded(t)
		delete(r.mem, d)
		assert.Contains(t, r.judge(), evidencestore.CodeMissing+": step 0", "without %s: %.90s", d, b)
		r = recorded(t)
		r.mem[d] = append(bytes.Clone(b), ' ')
		assert.Contains(t, r.judge(), evidencestore.CodeMismatch+": step 0", "altered %s: %.90s", d, b)
	}
}

func TestEveryRowOfTheEvaluationBindingIsRefusedOnItsOwn(t *testing.T) {
	other := "sha256:" + strings.Repeat("9", 64)
	cases := map[string]struct {
		code  string
		spoil func(t *testing.T, r *wp4Run)
	}{
		"execution": {codeContext, func(t *testing.T, r *wp4Run) {
			r.alter(t, func(e *evalrecord.Record) { e.ExecutionID = "00000000-0000-4000-8000-000000000000" })
		}},
		"workflow": {codeContext, func(t *testing.T, r *wp4Run) {
			r.alter(t, func(e *evalrecord.Record) { e.WorkflowID = "wf.other@1.0" })
		}},
		"step":     {codeContext, func(t *testing.T, r *wp4Run) { r.alter(t, func(e *evalrecord.Record) { e.StepIndex = 1 }) }},
		"input":    {codeContext, func(t *testing.T, r *wp4Run) { r.alter(t, func(e *evalrecord.Record) { e.InputDigest = other }) }},
		"position": {codeBinding, func(t *testing.T, r *wp4Run) { r.alter(t, func(e *evalrecord.Record) { e.Seq = 1 }) }},
		"interaction id": {codeKindUnknown, func(t *testing.T, r *wp4Run) {
			l := r.opt.HostInteractions[r.list()][0]
			l[evalrecord.Header] = strings.Replace(l[evalrecord.Header].(string), "/0/0\n", "/0/7\n", 1)
		}},
		"operation": {codeBinding, func(t *testing.T, r *wp4Run) { r.alter(t, func(e *evalrecord.Record) { e.Operation = "other" }) }},
		"envelope": {codeBinding, func(t *testing.T, r *wp4Run) {
			r.alter(t, func(e *evalrecord.Record) { e.ModuleEnvelopeDigest = ptr(other) })
		}},
		"profile": {codeBinding, func(t *testing.T, r *wp4Run) { r.alter(t, func(e *evalrecord.Record) { e.ProfileDigest = ptr(other) }) }},
		"contract": {codeBinding, func(t *testing.T, r *wp4Run) {
			r.alter(t, func(e *evalrecord.Record) { e.ContractID = "cic-eval/other@1" })
		}},
		"foreign module": {codeModule, func(t *testing.T, r *wp4Run) {
			r.set("executed.envelope_digest", other)
			r.alter(t, func(e *evalrecord.Record) { e.ModuleEnvelopeDigest = ptr(other) })
		}},
		"another profile id":     {codeModule, func(_ *testing.T, r *wp4Run) { r.set("executed.profile.id", "cic:other@1") }},
		"unauthenticated module": {codeModule, func(_ *testing.T, r *wp4Run) { r.set("executed.trust_state", "unauthenticated") }},
		"no envelope": {codeModule, func(t *testing.T, r *wp4Run) {
			r.set("executed.envelope_digest", "")
		}},
		"unaccepted policy": {codePolicy, func(_ *testing.T, r *wp4Run) { r.opt.AcceptedEvaluatorPolicies = nil }},
		"accepted non-policy": {codeKindUnknown, func(t *testing.T, r *wp4Run) {
			d := r.mem.put([]byte(`{"kind":"other"}`))
			r.opt.AcceptedEvaluatorPolicies = []string{d}
			r.alter(t, func(e *evalrecord.Record) { e.EvaluatorPolicyDigest = ptr(d) })
		}},
		"evaluator": {codeEvaluator, func(t *testing.T, r *wp4Run) {
			r.alter(t, func(e *evalrecord.Record) { e.EvaluatorBinarySHA256 = ptr(other) })
		}},
		"input binding": {codeBinding + ": step 0: the record's input binding", func(t *testing.T, r *wp4Run) {
			d := r.mem.put([]byte("another binding"))
			r.alter(t, func(e *evalrecord.Record) { e.BindingDigest = ptr(d) })
		}},
		"request": {codeBinding + ": step 0: the record's request", func(t *testing.T, r *wp4Run) {
			d := r.mem.put([]byte("another request"))
			r.alter(t, func(e *evalrecord.Record) { e.RequestSHA256 = ptr(d) })
		}},
		"verdict": {codeBinding + ": step 0: the record's verdict", func(t *testing.T, r *wp4Run) {
			d := r.mem.put([]byte("another verdict"))
			r.alter(t, func(e *evalrecord.Record) { e.VerdictDigest = ptr(d) })
		}},
		"response of nothing": {codeBinding + ": step 0: the response does not answer", func(t *testing.T, r *wp4Run) {
			d := r.mem.put([]byte("{}"))
			r.alter(t, func(e *evalrecord.Record) { e.ResponseSHA256 = ptr(d) })
		}},
		"response with another verdict": {codeBinding + ": step 0: the verdict is not the one", func(t *testing.T, r *wp4Run) {
			rec := r.record(t)
			var env map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(r.mem[*rec.ResponseSHA256], &env))
			verdict := bytes.Replace(env["verdict"], []byte("CONFORMANT"), []byte("DRIFT"), 1)
			require.NotEqual(t, []byte(env["verdict"]), verdict)
			response := bytes.Replace(r.mem[*rec.ResponseSHA256], env["verdict"], verdict, 1)
			response = bytes.Replace(response, []byte(sha(env["verdict"])), []byte(sha(verdict)), 1)
			d := r.mem.put(response)
			r.alter(t, func(e *evalrecord.Record) { e.ResponseSHA256 = ptr(d) })
		}},
		"failed evaluation, successful step": {codeOutcome, func(t *testing.T, r *wp4Run) {
			r.alter(t, func(e *evalrecord.Record) {
				e.Decision, e.Code, e.VerdictDigest = evalrecord.Failed, ptr("EVALUATOR_FAILED"), nil
			})
		}},
		"output beside a failed step": {codeOutcome, func(_ *testing.T, r *wp4Run) { r.set("outcome.execution", "FAILED") }},
		"two records": {codeAmbiguous, func(t *testing.T, r *wp4Run) {
			first := r.record(t)
			second := first
			second.Seq, second.InteractionID = 1, fmt.Sprintf("%s/0/1", first.ExecutionID)
			r.records(t, first, second)
		}},
		"no record": {codeMissingEvaluation, func(t *testing.T, r *wp4Run) { r.records(t) }},
		"unknown kind": {codeKindUnknown, func(_ *testing.T, r *wp4Run) {
			r.opt.HostInteractions[r.list()][0][evalrecord.Header] = "CICEVALINTv9\n"
		}},
		"older context": {codeUnbound, func(_ *testing.T, r *wp4Run) {
			delete(r.opt.ExecutionContexts[str(r.step(), "references.execution_context.digest")], executionIDField)
		}},
		"another boundary": {codeBinding + ": step 0: evaluation records in a step", func(_ *testing.T, r *wp4Run) {
			r.opt.AuthorizationDecisions[str(r.step(), "references.authorization_decision.digest")]["host_boundary"] = "none"
		}},
		"denied step":        {codeBinding + ": step 0: evaluation records in a step", func(_ *testing.T, r *wp4Run) { r.set("outcome.authorization", "DENIED") }},
		"not a bound output": {codeKindUnknown, func(t *testing.T, r *wp4Run) { r.set("output_digest", r.mem.put([]byte(`{"status":"ok"}`))) }},
		"another output kind": {codeKindUnknown, func(t *testing.T, r *wp4Run) {
			r.output(t, func(o map[string]any, _ *boundrecord.Record) []byte { o["kind"] = "Other"; return nil })
		}},
		"another output version": {codeKindUnknown, func(t *testing.T, r *wp4Run) {
			r.output(t, func(o map[string]any, _ *boundrecord.Record) []byte { o["version"] = 2; return nil })
		}},
		"output's own claim": {codeBinding + ": step 0: the output's", func(t *testing.T, r *wp4Run) {
			r.output(t, func(o map[string]any, _ *boundrecord.Record) []byte { o["verdict_object"] = "DRIFT"; return nil })
		}},
		"output's binding digest": {codeBinding + ": step 0: the output's", func(t *testing.T, r *wp4Run) {
			r.output(t, func(o map[string]any, _ *boundrecord.Record) []byte { o["binding_digest"] = other; return nil })
		}},
		"record not canonical": {codeKindUnknown, func(t *testing.T, r *wp4Run) {
			r.output(t, func(_ map[string]any, rec *boundrecord.Record) []byte { return append(rec.Bytes(), ' ') })
		}},
		"record altered": {"BOUND_", func(t *testing.T, r *wp4Run) {
			r.output(t, func(o map[string]any, rec *boundrecord.Record) []byte {
				rec.Input.Observation.ReportedID = "ocid1.vcn.oc1..other"
				return rec.Bytes()
			})
		}},
		"locator not content-derived": {evidencestore.CodeMissing + ": step 0: the schema: the locator", func(t *testing.T, r *wp4Run) {
			r.output(t, func(_ map[string]any, rec *boundrecord.Record) []byte {
				rec.Input.Schema.Locator = "store://schema"
				return rec.Bytes()
			})
		}},
		"rules of no kind": {codeKindUnknown + ": step 0: the coverage rules", func(t *testing.T, r *wp4Run) {
			d := r.mem.put([]byte("no rules"))
			r.output(t, func(_ map[string]any, rec *boundrecord.Record) []byte {
				rec.Input.Observation.RulesDigest = d
				return rec.Bytes()
			})
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := recorded(t)
			c.spoil(t, r)
			assert.Contains(t, r.judge(), c.code)
		})
	}
}

// A step that did not succeed and gave no output is a verified failed execution, whatever its evaluation said.
func TestAFailedEvaluationOfAFailedStepHolds(t *testing.T) {
	r := recorded(t)
	r.alter(t, func(e *evalrecord.Record) {
		e.Decision, e.Code, e.VerdictDigest, e.ResponseSHA256 = evalrecord.Denied, ptr("EVALUATOR_UNAUTHORIZED"), nil, nil
	})
	r.set("outcome.execution", "FAILED")
	r.set("output_digest", nil)
	assert.Empty(t, r.judge())
}

func TestAnUnknownHostBoundaryIsRefused(t *testing.T) {
	r := recorded(t)
	rec := r.opt.AuthorizationDecisions[str(r.step(), "references.authorization_decision.digest")]
	_, v, ok := recordDigest(authzHeader, authzFields, rec)
	require.True(t, ok)
	for boundary, refused := range map[string]bool{"evaluate": false, "sign+send": false, "none": false, "teleport": true} {
		v["host_boundary"] = boundary
		var problems []string
		checkDecisionContent(0, r.step(), v, "wf.e2e.eval@1.0", r.opt, &Result{}, func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) })
		assert.Equal(t, refused, strings.Contains(strings.Join(problems, "|"), codeKindUnknown), "%s: %v", boundary, problems)
	}
}
