package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/controlledwrite/synthetic"
)

// The pins of the references of a kind, the routing of a request by its Decision and the policy of a kind, each with what is refused.

// The references document is the operator's: a complete one gives the members and their parents' kinds, and anything else gives nothing.
func TestTheReferencePinsOfAKindAreLoadedOnlyWhenTheyAreComplete(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, doc any) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, synthetic.Bytes(t, doc), 0o600))
		return p
	}
	src := func(p string) kindSource {
		return kindSource{name: "k", vals: map[string]string{controlledWriteReferencesEnv: p}}
	}
	one := func(r map[string]any) string { return write("refs.json", map[string]any{"references": []any{r}}) }

	parents, fields, rels, err := loadReferencePins(src(""))
	require.NoError(t, err)
	assert.Nil(t, parents, "a kind without references has no parents")
	assert.Nil(t, fields)
	assert.Nil(t, rels)

	parents, fields, rels, err = loadReferencePins(src(one(map[string]any{"member": "vcn_id", "parent_kind": "vcn", "listing_field": "vcnId"})))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"vcn_id": "vcn"}, parents)
	assert.Equal(t, map[string]string{"vcn_id": "vcnId"}, fields)
	assert.Empty(t, rels)
	parents, fields, _, err = loadReferencePins(src(one(map[string]any{"member": "vcn_id", "parent_kind": "vcn"})))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"vcn_id": "vcn"}, parents)
	assert.Empty(t, fields)

	for name, p := range map[string]string{
		"a file that is not there":         filepath.Join(dir, "nope.json"),
		"no reference":                     write("empty.json", map[string]any{"references": []any{}}),
		"no member":                        one(map[string]any{"parent_kind": "vcn"}),
		"a parent kind that is not a name": one(map[string]any{"member": "m", "parent_kind": "NOT A NAME!"}),
		"a member twice": write("twice.json", map[string]any{"references": []any{map[string]any{"member": "m", "parent_kind": "vcn"},
			map[string]any{"member": "m", "parent_kind": "vcn"}}}),
		"the listing and a relation":              one(map[string]any{"member": "m", "parent_kind": "vcn", "listing_field": "f", "relation": map[string]any{"profile_file": "x"}}),
		"a relation whose profile is not there":   one(map[string]any{"member": "m", "parent_kind": "vcn", "relation": map[string]any{"profile_file": filepath.Join(dir, "no-profile.json")}}),
		"a relation whose profile is no relation": one(map[string]any{"member": "m", "parent_kind": "vcn", "relation": map[string]any{"profile_file": write("p.json", map[string]any{})}}),
		"an unknown member":                       write("unknown.json", map[string]any{"references": []any{map[string]any{"member": "m", "parent_kind": "vcn"}}, "extra": 1}),
	} {
		_, _, _, err = loadReferencePins(src(p))
		assert.Error(t, err, name)
	}
	bad := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("nope"), 0o600))
	_, _, _, err = loadReferencePins(src(bad))
	assert.Error(t, err, "not JSON")
}

// A kind's parent must be another kind of the set that pins a create; a kind is not its own parent.
func TestTheParentOfAKindMustBeAnotherKindThatPinsACreate(t *testing.T) {
	e := newHermeticDeleteFlow(t)
	_ = e
	base := writeKinds.first
	require.NotNil(t, base)
	child := func(refs map[string]string) *writeKind {
		return &writeKind{name: "child", writer: base.writer, refKinds: refs}
	}
	parent := func(create string) *writeKind {
		return &writeKind{name: "parent", files: &writeFiles{createOperation: create}}
	}
	t.Cleanup(func() { base.writer.SetReferences(nil) })

	ok := &kindSet{byName: map[string]*writeKind{"child": child(map[string]string{"vcn_id": "parent"}), "parent": parent("create_vcn")}}
	assert.NoError(t, ok.pinReferences())
	assert.NoError(t, (&kindSet{byName: map[string]*writeKind{"alone": child(nil)}}).pinReferences(), "a kind without references pins nothing")
	assert.Error(t, (&kindSet{byName: map[string]*writeKind{"child": child(map[string]string{"vcn_id": "missing"})}}).pinReferences(), "a parent that is not configured")
	assert.Error(t, (&kindSet{byName: map[string]*writeKind{"child": child(map[string]string{"vcn_id": "parent"}), "parent": parent("")}}).pinReferences(), "a parent that pins no create")
	self := child(map[string]string{"vcn_id": "child"})
	self.files = &writeFiles{createOperation: "create_x"}
	assert.Error(t, (&kindSet{byName: map[string]*writeKind{"child": self}}).pinReferences(), "a kind is not its own parent")
	nofiles := &kindSet{byName: map[string]*writeKind{"child": child(map[string]string{"vcn_id": "parent"}), "parent": {name: "parent"}}}
	assert.Error(t, nofiles.pinReferences(), "a parent with no files")
}

// A request is routed by the operation its Decision names, however the Decision spells it: in a member, in the target object, in the
// target string of a closing; anything else names none.
func TestARequestIsRoutedByTheOperationItsDecisionNames(t *testing.T) {
	for name, c := range map[string]struct {
		doc  string
		want []string
	}{
		"an operation member":            {`{"operation":"create_vcn"}`, []string{"create_vcn"}},
		"a target object":                {`{"target":{"operation":"update_vcn","resource_id":"x"}}`, []string{"update_vcn"}},
		"a target string":                {`{"target":"delete_vcn|ocid1.x"}`, []string{"delete_vcn"}},
		"both":                           {`{"operation":"a","target":"b|c"}`, []string{"a", "b"}},
		"a target string without a bar":  {`{"target":"nobar"}`, nil},
		"a target that is neither":       {`{"target":7}`, nil},
		"an empty operation":             {`{"operation":""}`, nil},
		"an operation that is no string": {`{"operation":7}`, nil},
		"not JSON":                       {`nope`, nil},
	} {
		assert.Equal(t, c.want, opsOfDecision([]byte(c.doc)), name)
	}
}

// A further kind's package policy needs a package directory and a policy that parses; the default kind keeps the shared one.
func TestTheFurtherKindsPackagePolicyNeedsADirectoryAndAPolicyThatParses(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "policy.json")
	require.NoError(t, os.WriteFile(pol, []byte("not a policy"), 0o600))
	with := func(p string) kindSource {
		return kindSource{name: "other", vals: map[string]string{controlledWritePackagePolicyEnv: p}}
	}
	assert.NoError(t, (&writeFiles{packageDir: dir}).kindPolicy(kindSource{name: "default"}), "the default kind keeps the shared policy")
	assert.NoError(t, (&writeFiles{packageDir: dir}).kindPolicy(with("")), "no policy named")
	assert.ErrorContains(t, (&writeFiles{}).kindPolicy(with(pol)), controlledWritePackageDirEnv)
	assert.Error(t, (&writeFiles{packageDir: dir}).kindPolicy(with(filepath.Join(dir, "missing.json"))))
	assert.Error(t, (&writeFiles{packageDir: dir}).kindPolicy(with(pol)))
}
