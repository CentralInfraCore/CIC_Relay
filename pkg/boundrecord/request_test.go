// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTheDerivedRequestIsTheOnlyOne(t *testing.T) {
	f := newFixture(t)
	derived, err := DeriveRequest(f.in, vcnKind, vcnID)
	require.NoError(t, err)
	assert.Equal(t, string(f.in.Request), string(derived))
}

// An answer that differs from the object gives a request that says so: the observed side comes from the answer.
func TestTheObservedSideIsTheAnswersOwn(t *testing.T) {
	f := newFixture(t)
	f.in.OracleResponse = answer(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","displayName":"drifted","dnsLabel":"prod"}`)
	derived, err := DeriveRequest(f.in, vcnKind, vcnID)
	require.NoError(t, err)
	assert.Contains(t, string(derived), `"observed":{"displayName":"drifted","dnsLabel":"prod"}`)

	// the request that claims the intended value instead is refused
	f.in.Request = []byte(strings.Replace(string(derived), `"displayName":"drifted"`, `"displayName":"prod-vcn"`, 1))
	_, err = NewInput(f.in, meta)
	assert.Equal(t, CodeObservation, code(t, err).Code)
}

func TestNoOtherBytesAreARequest(t *testing.T) {
	good := string(newFixture(t).in.Request)
	for name, c := range map[string]struct{ request, code string }{
		"a value left out":    {strings.Replace(good, `"displayName":"prod-vcn",`, "", 2), CodeMap},
		"an observed extra":   {strings.Replace(good, `"observed":{`, `"observed":{"a":1,`, 1), CodeObservation},
		"no observed side":    {strings.Replace(good, `"observed":`, `"unobserved":`, 1), CodeObservation},
		"an extra member":     {strings.Replace(good, `"protocol":2`, `"extra":1,"protocol":2`, 1), CodeRequest},
		"another profile":     {strings.Replace(good, `cic-poc-numeric/1`, `cic-other/1`, 1), CodeRequest},
		"a trailing newline":  {good + "\n", CodeRequest},
		"the list incomplete": {good[:strings.Index(good, `"observation":[`)] + `"observation":[]` + good[strings.Index(good, `],"path_scheme"`)+1:], CodeRequest},
	} {
		f := newFixture(t)
		require.NotEqual(t, good, c.request, name)
		f.in.Request = []byte(c.request)
		_, err := NewInput(f.in, meta)
		require.Error(t, err, name)
		assert.Equal(t, c.code, code(t, err).Code, name)
	}
}

func TestMaterialWithoutARequest(t *testing.T) {
	for name, c := range map[string]struct {
		do   func(m *InputMaterial)
		code string
	}{
		"an unmappable object":   {func(m *InputMaterial) { m.ObjectProjection = []byte(`{}`) }, CodeMap},
		"an inadmissible answer": {func(m *InputMaterial) { m.OracleResponse = []byte(`{}`) }, CodeObservation},
	} {
		f := newFixture(t)
		c.do(&f.in)
		_, err := DeriveRequest(f.in, vcnKind, vcnID)
		require.Error(t, err, name)
		assert.Equal(t, c.code, code(t, err).Code, name)
	}

	// a field the rules derive from another one is covered observed and has no value in the state
	f := newFixture(t)
	f.in.SchemaYAML = []byte("spec:\n  config_surface:\n    nodes:\n      - name: isIpv6Enabled\n        shape_type: scalar\n        scalar_type: boolean\n        optional: true\n")
	f.in.ObjectProjection = []byte(`{"fields":[{"key":"isIpv6Enabled","provenance":"authored","value":false}]}`)
	f.in.OracleResponse = answer(`{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `","ipv6CidrBlocks":[]}`)
	_, err := DeriveRequest(f.in, vcnKind, vcnID)
	require.Error(t, err)
	assert.Equal(t, CodeObservation, code(t, err).Code)
	assert.Contains(t, err.Error(), "no value of its own")

	// a field the rules do not know has no coverage
	f.in.SchemaYAML = []byte("spec:\n  config_surface:\n    nodes:\n      - name: ghost\n        shape_type: scalar\n        scalar_type: string\n        optional: true\n")
	f.in.ObjectProjection = []byte(`{"fields":[{"key":"ghost","provenance":"authored","value":"x"}]}`)
	_, err = DeriveRequest(f.in, vcnKind, vcnID)
	require.Error(t, err)
	assert.Equal(t, CodeCoverage, code(t, err).Code)
}
