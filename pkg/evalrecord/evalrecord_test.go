package evalrecord

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func p(s string) *string { return &s }

func d(c string) string { return "sha256:" + strings.Repeat(c, 64) }

const exec = "0b1c2d3e-4f50-4a61-9b72-8c93a4b5c6d7"

func allowed() Record {
	return Record{InteractionID: exec + "/1/0", Seq: 0, Decision: Allowed, Operation: "bind", ContractID: "cic-eval/engine-process@2",
		ExecutionID: exec, WorkflowID: "wf", StepIndex: 1, InputDigest: d("1"), ModuleEnvelopeDigest: p(d("2")), ProfileDigest: p(d("3")),
		EvaluatorBinarySHA256: p(d("4")), EvaluatorPolicyDigest: p(d("5")), BindingDigest: p(d("6")), RequestSHA256: p(d("7")),
		ResponseSHA256: p(d("8")), VerdictDigest: p(d("9"))}
}

func denied() Record {
	r := allowed()
	r.Decision, r.Code, r.ResponseSHA256, r.VerdictDigest = Denied, p("BINDING_MODULE_UNAUTHORIZED"), nil, nil
	r.EvaluatorPolicyDigest, r.ModuleEnvelopeDigest = nil, nil
	return r
}

func TestTheByteFormIsFixed(t *testing.T) {
	b, err := Bytes(allowed())
	require.NoError(t, err)
	want := "CICEVALINTv1\ninteraction_id=" + exec + "/1/0\nseq=0\ndecision=allowed\ncode=null\noperation=bind\n" +
		"contract_id=cic-eval/engine-process@2\nexecution_id=" + exec + "\nworkflow_id=wf\nstep_index=1\ninput_digest=" + d("1") +
		"\nbinding_module_envelope_digest=" + d("2") + "\nprofile_digest=" + d("3") + "\nevaluator_binary_sha256=" + d("4") +
		"\nevaluator_policy_digest=" + d("5") + "\nintent.binding_digest=" + d("6") + "\nrequest_sha256=" + d("7") +
		"\nresponse_sha256=" + d("8") + "\nverdict_digest=" + d("9") + "\n"
	assert.Equal(t, want, string(b))
}

func TestEveryDecisionRoundTrips(t *testing.T) {
	failed := allowed()
	failed.Decision, failed.Code, failed.ResponseSHA256, failed.VerdictDigest = Failed, p("ENGINE_TIMEOUT"), nil, nil
	rejected := failed // an answer arrived and was not accepted: the response exists, the verdict does not
	rejected.Code, rejected.ResponseSHA256 = p("ENGINE_DIGEST_MISMATCH"), p(d("8"))
	for _, r := range []Record{allowed(), denied(), failed, rejected} {
		b, err := Bytes(r)
		require.NoError(t, err)
		back, err := Parse(b)
		require.NoError(t, err)
		assert.Equal(t, r, back)
	}
}

func TestTheExecutionIdentityChangesTheRecordDigestOnly(t *testing.T) {
	a, b := allowed(), allowed()
	b.ExecutionID = "1b1c2d3e-4f50-4a61-9b72-8c93a4b5c6d7"
	b.InteractionID = b.ExecutionID + "/1/0"
	da, err := Digest(a)
	require.NoError(t, err)
	db, err := Digest(b)
	require.NoError(t, err)
	assert.NotEqual(t, da, db)
	assert.Equal(t, a.VerdictDigest, b.VerdictDigest)
}

func TestInconsistentRecordsAreRefused(t *testing.T) {
	cases := map[string]func(r *Record){
		"allowed with a code":     func(r *Record) { r.Code = p("X") },
		"allowed without verdict": func(r *Record) { r.VerdictDigest = nil },
		"allowed without policy":  func(r *Record) { r.EvaluatorPolicyDigest = nil },
		"allowed without module":  func(r *Record) { r.ModuleEnvelopeDigest = nil },
		"denied without code":     func(r *Record) { *r = denied(); r.Code = nil },
		"denied with a response":  func(r *Record) { *r = denied(); r.ResponseSHA256 = p(d("8")) },
		"failed with a verdict":   func(r *Record) { r.Decision, r.Code = Failed, p("X") },
		"unknown decision":        func(r *Record) { r.Decision = "maybe" },
		"the text null":           func(r *Record) { *r = denied(); r.Code = p("null") },
		"newline in a value":      func(r *Record) { r.WorkflowID = "wf\nstep_index=9" },
		"non-ASCII":               func(r *Record) { r.WorkflowID = "wé" },
		"empty operation":         func(r *Record) { r.Operation = "" },
		"negative step":           func(r *Record) { r.StepIndex, r.InteractionID = -1, exec+"/-1/0" },
		"execution id not version 4": func(r *Record) {
			r.ExecutionID = strings.Replace(exec, "-4a61", "-1a61", 1)
			r.InteractionID = r.ExecutionID + "/1/0"
		},
		"execution id in upper case":   func(r *Record) { r.ExecutionID = strings.ToUpper(exec); r.InteractionID = r.ExecutionID + "/1/0" },
		"interaction id of other step": func(r *Record) { r.StepIndex = 2 },
		"interaction id of other seq":  func(r *Record) { r.Seq = 1 },
		"input digest malformed":       func(r *Record) { r.InputDigest = "sha256:1" },
		"binding digest malformed":     func(r *Record) { r.BindingDigest = p("x") },
	}
	for name, mutate := range cases {
		r := allowed()
		mutate(&r)
		_, err := Bytes(r)
		assert.ErrorIs(t, err, ErrBadRecord, name)
	}
}

func TestOnlyTheExactBytesAreRead(t *testing.T) {
	good, err := Bytes(allowed())
	require.NoError(t, err)
	s := string(good)
	for name, raw := range map[string]string{
		"other header":     strings.Replace(s, Header, "CICEVALINTv2", 1),
		"no final newline": strings.TrimSuffix(s, "\n"),
		"extra line":       s + "extra=1\n",
		"swapped lines":    strings.Replace(s, "seq=0\ndecision=allowed\n", "decision=allowed\nseq=0\n", 1),
		"leading zero":     strings.Replace(s, "seq=0\n", "seq=00\n", 1),
		"signed number":    strings.Replace(s, "step_index=1\n", "step_index=+1\n", 1),
		"carriage return":  strings.Replace(s, "operation=bind\n", "operation=bind\r\n", 1),
		"an HTTP record":   "interaction_id=x\nseq=0\n",
		"empty":            "",
	} {
		require.NotEqual(t, s, raw, name)
		_, err := Parse([]byte(raw))
		assert.ErrorIs(t, err, ErrBadRecord, name)
	}
}

func FuzzParse(f *testing.F) {
	for _, r := range []Record{allowed(), denied()} {
		b, err := Bytes(r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := Parse(raw)
		if err != nil {
			return
		}
		back, err := Bytes(r)
		if err != nil || string(back) != string(raw) {
			t.Fatalf("accepted bytes are not the written form: %v\n%q\n%q", err, raw, back)
		}
	})
}

// printable ASCII is the space through the tilde, both included.
func TestTheBoundsOfAPrintableValue(t *testing.T) {
	for value, accepted := range map[string]bool{"a b": true, " ": true, "~": true, "a\x1f": false, "a\x7f": false} {
		r := allowed()
		r.WorkflowID = value
		_, err := Bytes(r)
		assert.Equal(t, accepted, err == nil, "%q: %v", value, err)
	}
}

func TestAMisplacedLineIsNamedByItsNumber(t *testing.T) {
	good, err := Bytes(allowed())
	require.NoError(t, err)
	_, err = Parse([]byte(strings.Replace(string(good), "seq=", "sequence=", 1)))
	assert.ErrorContains(t, err, "line 3 is not seq")
}
