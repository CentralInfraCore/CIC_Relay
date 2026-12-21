package resolutionjudge

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
)

const (
	bindMarker = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	bindTarget = "create-op|create@scope-1/vcn-main"
)

func bindJudgeFor(r *read, known bool) BindJudge {
	d, _ := hostsign.RecordDigest(r.rec)
	return BindJudge{
		Judge: Judge{Operation: "create-op", NameField: "display-name", CorrelationField: "freeformTags.cic", ReadOperation: "list-vcns", ReadPath: "/20160918/vcns",
			ScopeQueryKey: "compartmentId", NameQueryKey: "displayName", PagingHeader: "opc-next-page"},
		IDField: "id", Known: func(x string) bool { return known && x == d }, Scopes: []string{"scope-1"},
	}
}

func bindEl(id, name, marker string) string {
	return `{"id":"` + id + `","display-name":"` + name + `","freeformTags":{"cic":"` + marker + `"}}`
}

// The object of a create is the one listed element that carries the create's marker, in the host's own whole read of the create's scope. It is
// found under the name it has now: a renamed object is the same object, and an object that is not marked, or marked twice, shows no identity.
func TestTheObjectOfACreateIsTheOneElementThatCarriesItsMarker(t *testing.T) {
	good := newRead(`[` + bindEl("ocid1.other", "vcn-main", "x") + `,` + bindEl(usObj, "vcn-renamed", bindMarker) + `]`)
	id, err := bindJudgeFor(good, true).JudgeBind(bindTarget, bindMarker, good.evidence(t))
	require.NoError(t, err)
	assert.Equal(t, usObj, id, "the name the object has now is not the name it was created under")
	check := func(r *read, known bool, target, marker string) error {
		_, err := bindJudgeFor(r, known).JudgeBind(target, marker, r.evidence(t))
		return err
	}
	for name, tc := range map[string]struct {
		r      *read
		known  bool
		target string
		marker string
	}{
		"a read the host does not hold":     {good, false, bindTarget, bindMarker},
		"no element carries the marker":     {newRead(`[` + bindEl(usObj, "vcn-main", "other") + `]`), true, bindTarget, bindMarker},
		"two elements carry it":             {newRead(`[` + bindEl(usObj, "a", bindMarker) + `,` + bindEl("ocid1.b", "b", bindMarker) + `]`), true, bindTarget, bindMarker},
		"the marked element has no id":      {newRead(`[{"display-name":"x","freeformTags":{"cic":"` + bindMarker + `"}}]`), true, bindTarget, bindMarker},
		"the id is not a string":            {newRead(`[{"id":3,"freeformTags":{"cic":"` + bindMarker + `"}}]`), true, bindTarget, bindMarker},
		"the id is empty":                   {newRead(`[` + bindEl("", "x", bindMarker) + `]`), true, bindTarget, bindMarker},
		"the id holds a separator":          {newRead(`[` + bindEl("a|b", "x", bindMarker) + `]`), true, bindTarget, bindMarker},
		"an id too long":                    {newRead(`[` + bindEl(string(make([]byte, 0))+longID(), "x", bindMarker) + `]`), true, bindTarget, bindMarker},
		"another create's marker":           {good, true, bindTarget, "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		"a target of another operation":     {good, true, "other-op|create@scope-1/vcn-main", bindMarker},
		"a target that is not a create":     {good, true, "create-op|delete@scope-1/x/y", bindMarker},
		"a scope the operator did not pin":  {good, true, "create-op|create@scope-9/vcn-main", bindMarker},
		"a read of another scope":           {good, true, "create-op|create@scope-2/vcn-main", bindMarker},
		"not an array":                      {newRead(`{}`), true, bindTarget, bindMarker},
		"an element that is not an object":  {newRead(`[3]`), true, bindTarget, bindMarker},
		"a marker that is not a string":     {newRead(`[{"id":"x","freeformTags":{"cic":3}}]`), true, bindTarget, bindMarker},
		"a target without a logical target": {good, true, "create-op|create@scope-1", bindMarker},
	} {
		assert.Error(t, check(tc.r, tc.known, tc.target, tc.marker), name)
	}
	assert.Error(t, (BindJudge{}).JudgeBindAny(), "an unset judge shows nothing")
	_, err = bindJudgeFor(good, true).JudgeBind(bindTarget, bindMarker, []byte("not evidence"))
	assert.Error(t, err)
	notWhole := newRead(`[` + bindEl(usObj, "vcn-main", bindMarker) + `]`)
	notWhole.headers = map[string][]string{"Opc-Next-Page": {"p2"}}
	notWhole.seal()
	assert.Error(t, check(notWhole, true, bindTarget, bindMarker), "a listing with a next page is not whole")
}

func longID() string {
	b := make([]byte, 300)
	for i := range b {
		b[i] = 'a'
	}
	return string(b)
}

// JudgeBindAny is a test helper: an unset judge asked for anything.
func (j BindJudge) JudgeBindAny() error {
	_, err := j.JudgeBind(bindTarget, bindMarker, nil)
	return err
}
