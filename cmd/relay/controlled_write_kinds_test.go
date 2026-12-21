// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite/synthetic"
)

func twoKinds() *kindSet {
	s := &kindSet{byName: map[string]*writeKind{}, byOp: map[string]*writeKind{}}
	_ = s.add(&writeKind{name: "vcn", ops: []string{"vcn-update", "vcn-create", "vcn-delete"}})
	_ = s.add(&writeKind{name: "subnet", ops: []string{"subnet-update", "subnet-create", "subnet-delete"}})
	return s
}

// A request selects one target: by the kind it names, by the operations its Decisions name, or by the only kind there is. An unknown or
// mixed kind or operation is refused, and so is a request that says nothing when there are several.
func TestTheTargetOfARequestIsSelectedOrRefused(t *testing.T) {
	s := twoKinds()
	ok := func(name string, ops ...string) string {
		k, err := s.pick(name, ops...)
		require.Nil(t, err, "%s %v", name, ops)
		return k.name
	}
	bad := func(want, name string, ops ...string) {
		k, err := s.pick(name, ops...)
		require.NotNil(t, err, "%s %v", name, ops)
		assert.Nil(t, k)
		assert.Equal(t, want, err.code, "%s %v", name, ops)
	}
	assert.Equal(t, "vcn", ok("vcn"))
	assert.Equal(t, "subnet", ok("", "subnet-create"))
	assert.Equal(t, "subnet", ok("subnet", "subnet-delete", "subnet-create"))
	bad("KIND_REQUIRED", "")
	bad("UNKNOWN_KIND", "volume")
	bad("UNKNOWN_OPERATION", "", "volume-create")
	bad("UNKNOWN_OPERATION", "vcn", "vcn-create", "volume-create")
	bad("KIND_MISMATCH", "vcn", "subnet-create")
	bad("MIXED_KIND", "", "vcn-create", "subnet-create")
	// the only kind is the target of a request that names none; an operation it does not pin is left to its controller to refuse
	one := &kindSet{byName: map[string]*writeKind{}, byOp: map[string]*writeKind{}}
	require.NoError(t, one.add(&writeKind{name: "vcn", ops: []string{"vcn-create"}}))
	k, err := one.pick("", "volume-create")
	require.Nil(t, err)
	assert.Equal(t, "vcn", k.name)
	_, err = one.pick("subnet")
	require.NotNil(t, err)
	assert.Equal(t, "UNKNOWN_KIND", err.code)
}

// Two kinds cannot pin the same write operation or share a name: the target a request takes must be one.
func TestTwoKindsCannotShareANameOrAnOperation(t *testing.T) {
	s := twoKinds()
	assert.ErrorContains(t, s.add(&writeKind{name: "vcn", ops: []string{"x"}}), "twice")
	assert.ErrorContains(t, s.add(&writeKind{name: "other", ops: []string{"subnet-create"}}), "pinned by the kinds")
	assert.Len(t, s.byName, 2, "a refused kind is not registered")
	_, there := s.byOp["x"]
	assert.False(t, there)
}

func TestTheOperationsOfADecisionAreRead(t *testing.T) {
	assert.Equal(t, []string{"op-a"}, opsOfDecision([]byte(`{"operation":"op-a"}`)))
	assert.Equal(t, []string{"op-b"}, opsOfDecision([]byte(`{"target":{"operation":"op-b","resource_id":"r"}}`)))
	assert.Equal(t, []string{"op-c"}, opsOfDecision([]byte(`{"target":"op-c|delete@s/n/r"}`)))
	assert.Equal(t, []string{"op-a", "op-c"}, opsOfDecision([]byte(`{"operation":"op-a","target":"op-c|create@s/n"}`)))
	assert.Empty(t, opsOfDecision([]byte(`not json`)))
	assert.Empty(t, opsOfDecision([]byte(`{"target":"no-separator"}`)))
}

// The routes refuse before any body is read into a controller: with several kinds configured a request without a kind, with an unknown one, or
// with a kind that disagrees with its Decision is answered with a closed code.
func TestTheRoutesRefuseARequestWithoutOneTarget(t *testing.T) {
	x := newCWCreate(t, false)
	real := writeKinds.first
	real.name = "vcn"
	real.ops = []string{"create-synthetic"}
	set := &kindSet{byName: map[string]*writeKind{}, byOp: map[string]*writeKind{}}
	require.NoError(t, set.add(real))
	require.NoError(t, set.add(&writeKind{name: "subnet", ops: []string{"subnet-create"}}))
	writeKinds = set
	for _, route := range []string{"create", "resolve", "execute", "delete", "close", "adopt", "update-close", "request-evidence", "absence", "observe", "adopt-observe", "update-state", "update-evidence"} {
		code, body := x.post("/v1/controlled-write/"+route, map[string]any{})
		assert.Equal(t, http.StatusUnprocessableEntity, code, route)
		assert.Equal(t, "KIND_REQUIRED", errCode(body), route)
		code, body = x.post("/v1/controlled-write/"+route, map[string]any{"kind": "volume"})
		assert.Equal(t, http.StatusUnprocessableEntity, code, route)
		assert.Equal(t, "UNKNOWN_KIND", errCode(body), route)
	}
	code, body := x.post("/v1/controlled-write/create", map[string]any{"kind": "vcn", "decision": map[string]any{"operation": "subnet-create"}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "KIND_MISMATCH", errCode(body))
	code, body = x.post("/v1/controlled-write/create", map[string]any{"decision": map[string]any{"operation": "volume-create"}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, "UNKNOWN_OPERATION", errCode(body))
}

// The settings of a kinds document are the kind's own targets only; a shared setting, a kind named like the default one, and a kind that pins
// an operation another kind pins stop the start-up.
func TestTheKindsDocumentIsClosed(t *testing.T) {
	x := newCWCreate(t, false)
	doc := func(kinds ...map[string]any) {
		x.write("kinds.json", synthetic.Bytes(t, map[string]any{"kinds": kinds}))
		t.Setenv(controlledWriteKindsEnv, filepath.Join(x.dir, "kinds.json"))
		closeControlledWrite()
	}
	load := func() error { return loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now }) }
	doc(map[string]any{"name": "subnet", "env": map[string]string{controlledWriteDirEnv: "/elsewhere"}})
	assert.ErrorContains(t, load(), "shared by all kinds")
	doc(map[string]any{"name": defaultKindName, "env": map[string]string{}})
	assert.Error(t, load(), "a name the default kind has")
	doc(map[string]any{"name": "Subnet", "env": map[string]string{}})
	assert.ErrorContains(t, load(), "not a kind name")
	doc(map[string]any{"name": "subnet", "env": map[string]string{}})
	assert.ErrorContains(t, load(), "needs", "a kind without its own contract and targets is not a kind")
	doc()
	assert.ErrorContains(t, load(), "no kind", "an empty document names no kind")
	t.Setenv(controlledWriteKindNameEnv, "Bad Name")
	assert.ErrorContains(t, load(), "not a kind name")
	t.Setenv(controlledWriteKindNameEnv, "")
	// a kind with its own update target but the default's create target pins the create operation again: each write operation counts
	raw, err := os.ReadFile(os.Getenv(controlledWriteTargetEnv))
	require.NoError(t, err)
	other := bytes.Replace(raw, []byte(`"operation":"`+x.sc.Target.Operation+`"`), []byte(`"operation":"other-update"`), 1)
	require.NotEqual(t, raw, other, "the update operation is in the document")
	x.write("other-target.json", other)
	own := map[string]string{}
	for _, k := range []string{controlledWriteContractEnv, controlledWritePinsEnv, controlledWriteCreateTargetEnv, controlledWriteJudgeEnv} {
		own[k] = os.Getenv(k)
	}
	own[controlledWriteTargetEnv] = filepath.Join(x.dir, "other-target.json")
	doc(map[string]any{"name": "subnet", "env": own})
	assert.ErrorContains(t, load(), `"create-synthetic" is pinned by the kinds`)
	// a kind with the very documents of the default one pins its operations again
	same := map[string]string{}
	for _, k := range []string{controlledWriteContractEnv, controlledWritePinsEnv, controlledWriteTargetEnv, controlledWriteCreateTargetEnv, controlledWriteJudgeEnv} {
		same[k] = os.Getenv(k)
	}
	doc(map[string]any{"name": "subnet", "env": same})
	assert.ErrorContains(t, load(), "pinned by the kinds")
	assert.Nil(t, writeKinds, "nothing is installed on a failure")
	t.Setenv(controlledWriteKindsEnv, "")
	closeControlledWrite()
	require.NoError(t, load())
	assert.Len(t, writeKinds.byName, 1)
	assert.Same(t, writeKinds.first.files, controlledWriteFiles, "the default kind's files are the shared ones the helpers read")
}

// A further kind may carry the policy its packages verify under only where packages are kept at all, and only a readable, parseable policy:
// a policy that cannot be used stops the start-up, as the shared one does.
func TestAKindsPackagePolicyNeedsPackagesAndAReadablePolicy(t *testing.T) {
	x := newCWCreate(t, false)
	own := map[string]string{}
	for _, k := range []string{controlledWriteContractEnv, controlledWritePinsEnv, controlledWriteCreateTargetEnv, controlledWriteJudgeEnv} {
		own[k] = os.Getenv(k)
	}
	raw, err := os.ReadFile(os.Getenv(controlledWriteTargetEnv))
	require.NoError(t, err)
	other := bytes.Replace(raw, []byte(`"operation":"`+x.sc.Target.Operation+`"`), []byte(`"operation":"other-update"`), 1)
	x.write("other-target.json", other)
	own[controlledWriteTargetEnv] = filepath.Join(x.dir, "other-target.json")
	own[controlledWriteCreateTargetEnv] = filepath.Join(x.dir, "other-create-target.json")
	var ct map[string]any
	ctRaw, err := os.ReadFile(os.Getenv(controlledWriteCreateTargetEnv))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(ctRaw, &ct))
	ct["operation"] = "other-create"
	x.write("other-create-target.json", synthetic.Bytes(t, ct))
	own[controlledWritePackagePolicyEnv] = filepath.Join(x.dir, "missing-policy.json")
	x.write("kinds.json", synthetic.Bytes(t, map[string]any{"kinds": []any{map[string]any{"name": "other", "env": own}}}))
	t.Setenv(controlledWriteKindsEnv, filepath.Join(x.dir, "kinds.json"))
	closeControlledWrite()
	err = loadControlledWrite(logrus.New(), func() time.Time { return x.w.Now })
	require.Error(t, err)
	assert.ErrorContains(t, err, controlledWritePackageDirEnv, "a policy of a kind without a package directory")
	closeControlledWrite()
}
