// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package abiprofile

import "testing"

func TestValidID(t *testing.T) {
	for _, id := range []string{"cic:provider@0.1.0", "cic:provider-observation@0.1.0", "a1:b2@10.20.30"} {
		if !ValidID(id) {
			t.Errorf("%q refused", id)
		}
	}
	for _, id := range []string{"", "oci-1", "cic:provider", "cic@0.1.0", "provider@0.1.0", "cic:provider@0.1", "cic:provider@0.1.0-rc1",
		"CIC:provider@0.1.0", "cic:Provider@0.1.0", "1cic:provider@0.1.0", "cic:1provider@0.1.0", "cic:pro_vider@0.1.0",
		"cic:provider@0.1.0 ", " cic:provider@0.1.0", "cic:provider@0.1.0\n", "cic::provider@0.1.0", "cic:provider@@0.1.0"} {
		if ValidID(id) {
			t.Errorf("%q accepted", id)
		}
	}
}
