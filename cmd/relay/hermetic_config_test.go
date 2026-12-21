package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/m5evidence"
)

// The operator's configuration of a kind, and of what every kind shares, loads whole or the relay does not start: each document missing, not
// JSON, short of a member or with one nobody knows, and the retention settings that must go together.

func TestTheCreateTargetAndTheJudgeAreLoadedOnlyWhenTheyAreWhole(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, doc map[string]any) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, synthetic.Bytes(t, doc), 0o600))
		return p
	}
	target := vcnVariant().target
	judge := map[string]any{}
	for k, v := range vcnVariant().judge {
		judge[k] = v
	}
	judge["read_binding_digest"] = cwBind
	src := func(create, judgeP string) kindSource {
		return kindSource{name: "k", vals: map[string]string{controlledWriteCreateTargetEnv: create, controlledWriteJudgeEnv: judgeP}}
	}
	x, err := loadKindExtras(src("", ""))
	require.NoError(t, err)
	assert.Nil(t, x.ct)
	assert.Nil(t, x.judge)
	assert.Nil(t, x.del)

	x, err = loadKindExtras(src(write("target.json", target), write("judge.json", judge)))
	require.NoError(t, err)
	require.NotNil(t, x.ct)
	require.NotNil(t, x.judge)
	assert.Equal(t, "create_vcn", x.createO)
	assert.Equal(t, []string{vcnCompartment}, x.scopes)
	assert.Equal(t, "list_vcns", x.pins.operation)

	short := map[string]any{"operation": "create_vcn"}
	extra := map[string]any{"nobody_knows": 1}
	for k, v := range target {
		extra[k] = v
	}
	bad := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("nope"), 0o600))
	missing := filepath.Join(dir, "missing.json")
	jp := write("judge2.json", judge)
	tp := write("target2.json", target)
	for name, s := range map[string]kindSource{
		"a create target that is not there":   src(missing, ""),
		"a create target that is not JSON":    src(bad, ""),
		"a create target short of members":    src(write("short.json", short), ""),
		"a create target with an unknown one": src(write("extra.json", extra), ""),
		"a judge that is not there":           src(tp, missing),
		"a judge that is not JSON":            src(tp, bad),
		"a judge short of members":            src(tp, write("judge-short.json", map[string]any{"operation": "create_vcn"})),
		"a delete target without the judge":   {name: "k", vals: map[string]string{controlledWriteDeleteTargetEnv: write("del.json", deleteTargetDocument())}},
		"a delete target of another read":     {name: "k", vals: map[string]string{controlledWriteJudgeEnv: jp, controlledWriteDeleteTargetEnv: write("del2.json", func() map[string]any { d := deleteTargetDocument(); d["absence_operation"] = "other"; return d }())}},
	} {
		_, err := loadKindExtras(s)
		assert.Error(t, err, name)
	}
}

// The retention settings go together: the directory and its policy, the policy that parses, the log key that is there and a log that opens.
func TestTheRetentionSettingsAreLoadedOnlyWhenTheyGoTogether(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	dir := e.dir
	goodPolicy := filepath.Join(dir, "package-policy.json")
	goodKey := filepath.Join(dir, "log.key")
	pkg := filepath.Join(t.TempDir(), "packages")
	require.NoError(t, os.MkdirAll(pkg, 0o700))
	junk := filepath.Join(t.TempDir(), "junk")
	require.NoError(t, os.WriteFile(junk, []byte("not a policy"), 0o600))
	set := func(pkgDir, pol, k string) {
		t.Setenv(controlledWritePackageDirEnv, pkgDir)
		t.Setenv(controlledWritePackagePolicyEnv, pol)
		t.Setenv(controlledWriteLogKeyEnv, k)
	}
	now := func() time.Time { return time.Unix(0, 0) }
	load := func() (*writeFiles, error) { return loadSharedFiles(map[string][]byte{}, dir, now) }

	set("", "", "")
	wf, err := load()
	require.NoError(t, err)
	assert.Empty(t, wf.packageDir, "no retention configured")
	set(pkg, "", "")
	_, err = load()
	assert.Error(t, err, "a directory without a policy")
	set("", goodPolicy, "")
	_, err = load()
	assert.Error(t, err, "a policy without a directory")
	set(pkg, filepath.Join(dir, "missing.json"), goodKey)
	_, err = load()
	assert.Error(t, err, "a policy that is not there")
	set(pkg, junk, goodKey)
	_, err = load()
	assert.Error(t, err, "a policy that does not parse")
	set(pkg, goodPolicy, "")
	_, err = load()
	assert.ErrorContains(t, err, controlledWriteLogKeyEnv)
	set(pkg, goodPolicy, filepath.Join(dir, "missing.key"))
	_, err = load()
	assert.Error(t, err, "a log key that is not there")
	set(pkg, goodPolicy, goodKey)
	wf, err = load()
	require.NoError(t, err)
	assert.Equal(t, pkg, wf.packageDir)
	assert.NotNil(t, wf.policy)
	assert.NotNil(t, wf.hostlog)
}

// A package of any kind is verified under the operator's policy by the verifier of its kind; one with nothing in it is refused by each.
func TestEveryKindOfPackageHasAVerifierThatRefusesAnEmptyOne(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	_ = e
	wf := controlledWriteFiles
	empty := os.DirFS(t.TempDir())
	for _, kind := range []string{m5evidence.KindCreate, m5evidence.KindResolution, m5evidence.KindDelete, m5evidence.KindWriteResolution, writeClosedKind, m5evidence.KindAdoption,
		m5evidence.KindBinding, m5evidence.KindUpdate, "something-else"} {
		res := wf.verifier(kind)(empty)
		assert.False(t, res.Accepted, kind)
	}
	// the material of a package needs the admitted trust bundle
	saved := admittedApprovalTrust
	t.Cleanup(func() { admittedApprovalTrust = saved })
	admittedApprovalTrust = nil
	_, err := wf.material()
	assert.ErrorContains(t, err, "no admitted trust bundle")
}
