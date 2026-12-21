package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A kind is built only from a contract the pins admit and a target that names its operation: each missing or unreadable part stops the load
// before anything is configured.
func TestAKindIsNotLoadedFromAContractOrTargetThatIsMissingOrUnadmitted(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	pin := "sha256:" + strings.Repeat("a", 64)
	load := func(vals map[string]string) error {
		_, err := loadKind(kindSource{name: "k", vals: vals}, &writeFiles{}, nil, nil, nil, nil, nil)
		return err
	}
	assert.ErrorContains(t, load(map[string]string{}), "needs")
	assert.ErrorContains(t, load(map[string]string{controlledWriteContractEnv: filepath.Join(dir, "none.json"), controlledWriteTargetEnv: "t", controlledWritePinsEnv: pin}), controlledWriteContractEnv)
	notContract := write("contract.json", `{"not":"a contract"}`)
	assert.ErrorContains(t, load(map[string]string{controlledWriteContractEnv: notContract, controlledWriteTargetEnv: "t", controlledWritePinsEnv: pin}), "contract admission")
}

// The kinds of a relay come from its own name and a strict document: a name that is not closed, a missing or unreadable document, no kind, a
// kind with a bad name, and a setting that is shared by all kinds each stop the configuration.
func TestTheKindsOfARelayComeOnlyFromAClosedNameAndAStrictDocument(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "kinds.json")
		require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
		return p
	}
	t.Setenv(controlledWriteKindNameEnv, "Not A Name")
	_, err := kindSources()
	assert.ErrorContains(t, err, "is not a kind name")
	t.Setenv(controlledWriteKindNameEnv, "")
	srcs, err := kindSources()
	require.NoError(t, err)
	assert.Len(t, srcs, 1)

	for name, body := range map[string]string{
		"no kind":         `{"kinds":[]}`,
		"a bad name":      `{"kinds":[{"name":"Bad Name","env":{}}]}`,
		"a shared key":    `{"kinds":[{"name":"ok","env":{"CIC_RELAY_SOME_SHARED_SETTING":"x"}}]}`,
		"not a document":  `["x"]`,
		"an unknown part": `{"kinds":[{"name":"ok","env":{}}],"other":1}`,
	} {
		t.Setenv(controlledWriteKindsEnv, write(body))
		_, err := kindSources()
		assert.Error(t, err, name)
	}
	t.Setenv(controlledWriteKindsEnv, filepath.Join(dir, "missing.json"))
	_, err = kindSources()
	assert.Error(t, err)
	t.Setenv(controlledWriteKindsEnv, write(`{"kinds":[{"name":"ok","env":{}}]}`))
	srcs, err = kindSources()
	require.NoError(t, err)
	assert.Len(t, srcs, 2)
}
