package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/evalpolicy"
)

func TestEvaluatorConfiguration(t *testing.T) {
	t.Setenv(evaluatorPathEnv, "")
	t.Setenv(evaluatorPinEnv, "")
	h, err := evalHostFromEnv()
	require.NoError(t, err)
	require.NotNil(t, h)

	t.Setenv(evaluatorPathEnv, "/opt/evaluator")
	_, err = evalHostFromEnv()
	assert.ErrorContains(t, err, "together")
	t.Setenv(evaluatorPinEnv, "not-a-digest")
	_, err = evalHostFromEnv()
	assert.ErrorContains(t, err, evaluatorPathEnv)
	t.Setenv(evaluatorPinEnv, "sha256:"+strings.Repeat("a", 64))
	_, err = evalHostFromEnv()
	assert.NoError(t, err)
}

func TestTheEvaluatorPolicyIsAdmittedOnlyFromTheBundlesList(t *testing.T) {
	t.Setenv(evaluatorPolicyEnv, "")
	p, err := installEvaluatorPolicy(struct{}{}, nil)
	assert.NoError(t, err)
	assert.Nil(t, p, "no policy named: nothing to install")

	doc := []byte(`{"kind":"CICEvaluatorPolicy","version":1,"binding_modules":[],"contracts":[]}`)
	path := filepath.Join(t.TempDir(), "p.json")
	require.NoError(t, os.WriteFile(path, doc, 0o600))
	t.Setenv(evaluatorPolicyEnv, path)
	_, err = installEvaluatorPolicy(struct{}{}, nil)
	assert.ErrorContains(t, err, evalpolicy.CodeUnaccepted)
	_, err = installEvaluatorPolicy(struct{}{}, []string{evalpolicy.Digest(doc)})
	assert.ErrorContains(t, err, "takes no evaluator policy")
	t.Setenv(evaluatorPolicyEnv, path+".gone")
	_, err = installEvaluatorPolicy(struct{}{}, nil)
	assert.ErrorContains(t, err, evaluatorPolicyEnv)
}
