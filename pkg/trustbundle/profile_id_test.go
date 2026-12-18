// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package trustbundle

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// accepted_profiles names profiles exactly as the ABI profile names itself: a bundle that could not name a profile
// could never admit one.
func TestAcceptedProfileIDsAreABIProfileIDs(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	admit := func(id, d string) (*Admitted, error) {
		raw := []byte(`{"kind":"CICTrustBundle","bundle_version":1,"issued_at":"2026-12-10T00:00:00Z","authorities":[],` +
			`"accepted_profiles":[{"id":"` + id + `","digest":"` + d + `"}],"accepted_evaluator_policies":[]}`)
		return Admit(raw, Policy{PinnedDigest: Digest(raw)}, State{}, time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC))
	}
	got, err := admit("cic:provider-observation@0.1.0", digest)
	if err != nil || len(got.Profiles) != 1 || got.Profiles[0] != (Profile{ID: "cic:provider-observation@0.1.0", Digest: digest}) {
		t.Fatalf("a profile id was not admitted: %v", err)
	}
	for name, c := range map[string][2]string{
		"no namespace": {"oci-1", digest}, "no version": {"cic:provider", digest}, "short version": {"cic:provider@0.1", digest},
		"upper case": {"CIC:provider@0.1.0", digest}, "trailing space": {"cic:provider@0.1.0 ", digest}, "empty": {"", digest},
		"short digest": {"cic:provider@0.1.0", "sha256:aa"}, "upper digest": {"cic:provider@0.1.0", "sha256:" + strings.Repeat("A", 64)},
		"no digest": {"cic:provider@0.1.0", ""},
	} {
		_, err := admit(c[0], c[1])
		var e *Error
		if !errors.As(err, &e) || e.Code != CodeInvalid {
			t.Errorf("%s: want %s, got %v", name, CodeInvalid, err)
		}
	}
}
