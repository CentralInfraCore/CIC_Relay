package o1verify

import (
	"strings"
	"testing"

	"centralrelay/pkg/evalrecord"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An archived evaluation record is its exact bytes; the list line is their digest, at the position the record names.
func TestAnArchivedEvaluationRecordEntersTheListDigest(t *testing.T) {
	code := "EVALUATOR_UNAUTHORIZED"
	text, err := evalrecord.Bytes(evalrecord.Record{InteractionID: execA + "/0/0", Decision: evalrecord.Denied, Code: &code, Operation: "bind",
		ContractID: "cic-eval/engine-process@2", ExecutionID: execA, WorkflowID: "wf", InputDigest: sha([]byte("in"))})
	require.NoError(t, err)
	got, err := InteractionsDigest([]map[string]any{{evalrecord.Header: string(text)}})
	require.NoError(t, err)
	assert.Equal(t, sha([]byte("CICHOSTINTv1\ncount=1\n0:"+sha(text)+"\n")), got)

	for name, c := range map[string]struct {
		records []map[string]any
		want    string
	}{
		"not text":        {[]map[string]any{{evalrecord.Header: 7}}, "that one member"},
		"a second member": {[]map[string]any{{evalrecord.Header: string(text), "seq": "0"}}, "that one member"},
		"not a record":    {[]map[string]any{{evalrecord.Header: "x"}}, "EVALUATION_RECORD_INVALID"},
		"twice":           {[]map[string]any{{evalrecord.Header: string(text)}, {evalrecord.Header: string(text)}}, "not contiguous"},
		"altered":         {[]map[string]any{{evalrecord.Header: strings.Replace(string(text), "wf", "wf ", 1) + "x"}}, "EVALUATION_RECORD_INVALID"},
	} {
		_, err := InteractionsDigest(c.records)
		assert.ErrorContains(t, err, c.want, name)
	}
}
