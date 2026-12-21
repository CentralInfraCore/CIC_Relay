package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
)

// The operator's pins of the provider's answers to a write are loaded whole or the relay does not start: the status sets must be non-empty,
// sorted, unique, in range and disjoint; the state after an update needs the list read, the create target, an id field and a projection.

func TestTheRequestPinsAreLoadedOnlyWhenTheStatusSetsAreSound(t *testing.T) {
	dir := t.TempDir()
	write := func(doc map[string]any) kindSource {
		p := filepath.Join(dir, "pins.json")
		require.NoError(t, os.WriteFile(p, synthetic.Bytes(t, doc), 0o600))
		return kindSource{name: "k", vals: map[string]string{controlledWriteRequestPinsEnv: p}}
	}
	statuses := func(acc, ref []int) map[string]any {
		return map[string]any{"accepted_statuses": acc, "refused_statuses": ref}
	}
	good := func() map[string]any {
		return map[string]any{"create": statuses([]int{200, 201}, []int{400, 409}), "update": statuses([]int{200}, []int{412}),
			"update_state": map[string]any{"id_field": "id", "projection": map[string]any{"name": "displayName"}}}
	}
	jd := &judgeDoc{Operation: "create_vcn", NameField: "displayName", CorrelationField: "freeformTags.cic_approval", ReadOperation: "list_vcns", ReadPath: "/20160918/vcns",
		ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"}
	ct := &controlledwrite.CreateTarget{Operation: "create_vcn", Method: "POST", Path: "/20160918/vcns", BindingDigest: cwBind, Scopes: []string{vcnCompartment}}
	td := targetDoc{Operation: "update_vcn", Method: "PUT", PathTemplate: "/20160918/vcns/{resource_id}", BindingDigest: cwBind}

	j, err := loadRequestJudges(kindSource{name: "k", vals: map[string]string{}}, jd, ct, td)
	require.NoError(t, err)
	assert.Nil(t, j, "no pins named, no judges")
	j, err = loadRequestJudges(write(good()), jd, ct, td)
	require.NoError(t, err)
	require.NotNil(t, j)
	assert.NotNil(t, j.create)
	assert.NotNil(t, j.update)
	assert.NotNil(t, j.state)
	noState := good()
	delete(noState, "update_state")
	j, err = loadRequestJudges(write(noState), jd, nil, td)
	require.NoError(t, err, "without a create target only the update is judged")
	assert.Nil(t, j.create)
	assert.Nil(t, j.state)

	for name, mut := range map[string]func(m map[string]any){
		"no accepted create status":   func(m map[string]any) { m["create"] = statuses(nil, []int{400}) },
		"unsorted create statuses":    func(m map[string]any) { m["create"] = statuses([]int{201, 200}, []int{400}) },
		"overlapping create statuses": func(m map[string]any) { m["create"] = statuses([]int{200}, []int{200}) },
		"a status out of range":       func(m map[string]any) { m["create"] = statuses([]int{99}, []int{400}) },
		"no refused update status":    func(m map[string]any) { m["update"] = statuses([]int{200}, nil) },
		"duplicate update statuses":   func(m map[string]any) { m["update"] = statuses([]int{200, 200}, []int{412}) },
		"no id field": func(m map[string]any) {
			m["update_state"] = map[string]any{"id_field": "", "projection": map[string]any{"a": "b"}}
		},
		"no projection": func(m map[string]any) {
			m["update_state"] = map[string]any{"id_field": "id", "projection": map[string]any{}}
		},
	} {
		m := good()
		mut(m)
		_, err := loadRequestJudges(write(m), jd, ct, td)
		assert.Error(t, err, name)
	}
	_, err = loadRequestJudges(write(good()), nil, ct, td)
	assert.Error(t, err, "the state after an update needs the list read")
	_, err = loadRequestJudges(write(good()), jd, nil, td)
	assert.Error(t, err, "the state after an update needs the create target's scopes")
	m := good()
	m["unknown"] = 1
	_, err = loadRequestJudges(write(m), jd, ct, td)
	assert.Error(t, err)
	missing := kindSource{name: "k", vals: map[string]string{controlledWriteRequestPinsEnv: filepath.Join(dir, "missing.json")}}
	_, err = loadRequestJudges(missing, jd, ct, td)
	assert.Error(t, err)
}

// The body digest of a write is the host's only when its retained attempt agrees with the sent bytes it kept.
func TestTheBodyOfAWriteIsKnownOnlyFromAnAttemptThatAgreesWithTheSentBytes(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	ad, _, _ := e.uncertainCreate(t, 400)
	wf := controlledWriteFiles
	digest, ok := createBodyOf(ad)
	require.True(t, ok)
	assert.True(t, strings.HasPrefix(digest, "sha256:"))
	_, ok = createBodyOf("sha256:" + strings.Repeat("c", 64))
	assert.False(t, ok, "no attempt")
	sent := filepath.Join(wf.packageDir, attemptDirPrefix+strings.TrimPrefix(ad, "sha256:"), "sent_body.bin")
	good, err := os.ReadFile(sent)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(sent, append(good, ' '), 0o600))
	_, ok = createBodyOf(ad)
	assert.False(t, ok, "sent bytes that are not the recorded body")
	require.NoError(t, os.Remove(sent))
	_, ok = createBodyOf(ad)
	assert.False(t, ok, "sent bytes that are gone")
	require.NoError(t, os.WriteFile(sent, good, 0o600))
	_, ok = createBodyOf(ad)
	assert.True(t, ok)
	saved := controlledWriteFiles
	t.Cleanup(func() { controlledWriteFiles = saved })
	controlledWriteFiles = nil
	_, ok = createBodyOf(ad)
	assert.False(t, ok, "no retention")
	controlledWriteFiles = &writeFiles{}
	_, ok = createBodyOf(ad)
	assert.False(t, ok, "no directory")
	controlledWriteFiles = saved
	_, ok = updateBodyOf("sha256:" + strings.Repeat("c", 64))
	assert.False(t, ok, "no update attempt")
}
