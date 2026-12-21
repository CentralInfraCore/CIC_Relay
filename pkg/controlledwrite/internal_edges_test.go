package controlledwrite

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/realizationrel"
)

// A reference token is exactly the prefix, a scope and a logical target; nothing that would let it break a ledger key is accepted.
func TestAReferenceTokenIsPrefixScopeAndLogicalTargetAndNothingElse(t *testing.T) {
	scope, logical, ok := parseRef(RefPrefix + "tenancy:vcn-a")
	require.True(t, ok)
	require.Equal(t, "tenancy", scope)
	require.Equal(t, "vcn-a", logical)
	for _, bad := range []string{
		"", "tenancy:vcn-a", "cic-ref:", "cic-ref:tenancy", "cic-ref::vcn", "cic-ref:tenancy:", "cic-ref:ten ancy:vcn", "cic-ref:ten:vc|n",
		"cic-ref:ten:vc\nn", "cic-ref:ten:vc\"n", "cic-ref:ten:vc\\n", "cic-ref: :vcn", "cic-ref:ten:v n",
	} {
		_, _, ok := parseRef(bad)
		require.False(t, ok, "%q", bad)
	}
	// the logical target may itself hold a colon: only the first one splits the scope
	scope, logical, ok = parseRef(RefPrefix + "t:a:b")
	require.True(t, ok)
	require.Equal(t, "t", scope)
	require.Equal(t, "a:b", logical)
	require.Equal(t, "create-vcn|create@s/n", ParentTarget("create-vcn", "s", "n"))
}

// Only a confirmed provider answer ends as a success; the sender's own answer decides whether the outcome is unknown.
func TestSucceededNeedsACompletedOutcomeWithA2xxStatus(t *testing.T) {
	var nilOutcome *Outcome
	require.False(t, nilOutcome.Succeeded())
	mk := func(state string, status int) *Outcome {
		o := &Outcome{State: state}
		o.Record.Status = status
		return o
	}
	require.True(t, mk(StateCompleted, 200).Succeeded())
	require.True(t, mk(StateCompleted, 299).Succeeded())
	require.False(t, mk(StateCompleted, 199).Succeeded())
	require.False(t, mk(StateCompleted, 300).Succeeded())
	require.False(t, mk(StateCompleted, 404).Succeeded())
	require.False(t, mk(StateUncertain, 200).Succeeded())
}

func TestWhatLeavesAnOutcomeUnknownIsExactlyWhatTheProviderDidNotSettle(t *testing.T) {
	for _, c := range []struct {
		status  int
		err     error
		unknown bool
	}{
		{200, nil, false}, {204, nil, false}, {299, nil, false}, {400, nil, false}, {404, nil, false}, {412, nil, false}, {428, nil, false}, {499, nil, false},
		{100, nil, true}, {199, nil, true}, {0, nil, true}, {300, nil, true}, {302, nil, true}, {399, nil, true},
		{408, nil, true}, {429, nil, true}, {500, nil, true}, {503, nil, true}, {599, nil, true}, {600, nil, true},
		{200, errors.New("boom"), true},
	} {
		got := uncertainReason(SendResult{Status: c.status}, c.err)
		require.Equal(t, c.unknown, got != "", "status %d err %v: %q", c.status, c.err, got)
	}
	long := uncertainReason(SendResult{}, errors.New(strings.Repeat("x", 500)+"\xff"))
	require.LessOrEqual(t, len(long), len("the sender reported an error: ")+200)
	require.Equal(t, 200, len(clipReason(strings.Repeat("y", 201))))
	require.Equal(t, 200, len(clipReason(strings.Repeat("y", 200))))
	require.Equal(t, "ab", clipReason("a\xffb"))
}

// A Denial renders its stage, its primary code, the relation's code in brackets only beside a requirement code, and its detail.
func TestADenialRendersItsStageCodesAndDetail(t *testing.T) {
	d := &Denial{Stage: StageBinding, Code: "C", Realization: realizationrel.Code("R"), Detail: "why"}
	require.Equal(t, "binding: C (R): why", d.Error())
	require.Equal(t, "binding: C: why", (&Denial{Stage: StageBinding, Code: "C", Detail: "why"}).Error())
	require.Equal(t, "binding: C (R)", (&Denial{Stage: StageBinding, Code: "C", Realization: "R"}).Error())
	require.Equal(t, "binding: R: why", (&Denial{Stage: StageBinding, Realization: "R", Detail: "why"}).Error())
	require.Equal(t, "binding: R", (&Denial{Stage: StageBinding, Realization: "R"}).Error())
	require.Equal(t, "C", d.Primary())
	require.Equal(t, "R", (&Denial{Realization: "R"}).Primary())
}

// A controller is not built without what every write needs.
func TestAControllerIsNotBuiltWithoutWhatEveryWriteNeeds(t *testing.T) {
	good := Target{Operation: "op", Method: "PUT", PathTemplate: "/things/" + ResourcePlaceholder, BindingDigest: "sha256:" + strings.Repeat("7", 64)}
	view := func() (approval.View, error) { return approval.View{}, nil }
	contract := &realizationrel.Admitted{}
	ledger := struct{ Ledger }{}
	cfg := func(mut func(*Config)) Config {
		c := Config{Contract: contract, Ledger: ledger, View: view, Target: good}
		if mut != nil {
			mut(&c)
		}
		return c
	}
	_, err := New(cfg(nil))
	require.NoError(t, err)
	for name, mut := range map[string]func(*Config){
		"no contract":              func(c *Config) { c.Contract = nil },
		"no ledger":                func(c *Config) { c.Ledger = nil },
		"no view":                  func(c *Config) { c.View = nil },
		"no operation":             func(c *Config) { c.Target.Operation = "" },
		"no method":                func(c *Config) { c.Target.Method = "" },
		"a binding digest not one": func(c *Config) { c.Target.BindingDigest = "sha256:x" },
		"a relative path":          func(c *Config) { c.Target.PathTemplate = "things/" + ResourcePlaceholder },
		"no placeholder":           func(c *Config) { c.Target.PathTemplate = "/things/x" },
		"two placeholders":         func(c *Config) { c.Target.PathTemplate = "/" + ResourcePlaceholder + "/" + ResourcePlaceholder },
	} {
		_, err := New(cfg(mut))
		require.Error(t, err, name)
	}
}
