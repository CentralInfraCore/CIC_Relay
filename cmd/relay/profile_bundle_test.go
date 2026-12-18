// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

// The profile admission with the accepted profiles READ FROM A BUNDLE, not set on the trust context by the test: the
// path the relay binary takes.

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/trustbundle"
)

func TestProfileAdmissionFromTheTrustBundle(t *testing.T) {
	const id = "cic:provider@0.1.0"
	cases := map[string]struct {
		pinned func(digest string) string // the accepted_profiles list of the bundle
		code   string
	}{
		"the pinned profile is admitted":  {func(d string) string { return `{"id":"` + id + `","digest":"` + d + `"}` }, ""},
		"another digest is refused":       {func(string) string { return `{"id":"` + id + `","digest":"` + d64("ee") + `"}` }, "PROFILE_DIGEST_MISMATCH"},
		"another profile is not this one": {func(d string) string { return `{"id":"cic:other@0.1.0","digest":"` + d + `"}` }, "PROFILE_UNKNOWN"},
		"an empty list admits nothing":    {func(string) string { return "" }, "PROFILE_UNKNOWN"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newProfFixture(t, nil, "[describe, observe]")
			raw := []byte(`{"kind":"CICTrustBundle","bundle_version":1,"issued_at":"2026-11-28T10:00:00Z","authorities":[],"accepted_profiles":[` +
				c.pinned(f.digest) + `],"accepted_evaluator_policies":[]}`)
			tbSetup(t, string(raw))
			loaded, err := tbLoad()
			require.NoError(t, err)
			f.assets.AcceptedProfiles = loaded.AcceptedProfiles
			_, err = f.load(t)
			_, bound := f.binding()
			if c.code == "" {
				require.NoError(t, err)
				assert.True(t, bound)
				return
			}
			require.ErrorContains(t, err, c.code)
			assert.False(t, bound)
			assert.False(t, f.registered())
			assert.Equal(t, []trustbundle.Profile(loaded.AcceptedProfiles), f.assets.AcceptedProfiles)
		})
	}
}
