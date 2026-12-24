// Reachable behaviour that no other test pinned: found by killing mutants that survived the CIR-01 full rounds
// (docs/research/cir-01/p1a-evidence/objqueue/eqrev2).
package main

import (
	"strings"
	"testing"

	"centralrelay/pkg/cidag"
)

// 79bb73c07f: a second file argument is a usage error, before any input is read.
func TestTooManyArguments(t *testing.T) {
	code, out, errs := run(t, linearInput(t), "build", "-", "-")
	if code != 2 || out != "" || !strings.Contains(errs, "too many arguments") {
		t.Fatalf("code %d out %q err %q", code, out, errs)
	}
}

// 282fab708d: an input whose template is null, or that lacks the evidence, is refused as of the wrong shape.
func TestBuildInputShape(t *testing.T) {
	for _, in := range []string{`{"template":null,"evidence":{}}`, `{"template":{},"x":{}}`} {
		code, _, errs := run(t, in, "build")
		if code != 1 || !strings.HasPrefix(errs, "REFUSED "+string(cidag.KindBundleShape)+":") {
			t.Fatalf("%s: code %d err %q", in, code, errs)
		}
	}
}
