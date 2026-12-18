package hostsign

import "testing"

// Every combination of authority, method and body: only a write step sends anything but a body-less read.
func TestStepDenial(t *testing.T) {
	step := func(effect string) StepAuthority {
		return StepAuthority{Operation: "op", Effect: effect, HostBoundary: BoundarySignSend}
	}
	override := map[string]string{"X-HTTP-Method-Override": "DELETE"}
	for name, c := range map[string]struct {
		a         StepAuthority
		operation string
		method    string
		body      bool
		headers   map[string]string
		want      string
	}{
		"no authority":           {StepAuthority{}, "op", "GET", false, nil, CodeStepNotAuthorized},
		"another boundary":       {StepAuthority{Operation: "op", Effect: EffectExternalWrite, HostBoundary: "evaluate"}, "op", "GET", false, nil, CodeStepNotAuthorized},
		"no operation":           {StepAuthority{Effect: EffectExternalWrite, HostBoundary: BoundarySignSend}, "", "GET", false, nil, CodeStepNotAuthorized},
		"another operation":      {step(EffectExternalWrite), "other", "GET", false, nil, CodeStepOperation},
		"read: get":              {step(EffectExternalRead), "op", "GET", false, nil, ""},
		"read: head":             {step(EffectExternalRead), "op", "HEAD", false, nil, ""},
		"read: get with a body":  {step(EffectExternalRead), "op", "GET", true, nil, CodeStepEffect},
		"read: post":             {step(EffectExternalRead), "op", "POST", false, nil, CodeStepEffect},
		"read: put":              {step(EffectExternalRead), "op", "PUT", false, nil, CodeStepEffect},
		"read: patch":            {step(EffectExternalRead), "op", "PATCH", false, nil, CodeStepEffect},
		"read: delete":           {step(EffectExternalRead), "op", "DELETE", false, nil, CodeStepEffect},
		"read: override":         {step(EffectExternalRead), "op", "GET", false, override, CodeStepEffect},
		"write: delete":          {step(EffectExternalWrite), "op", "DELETE", false, nil, ""},
		"write: put with a body": {step(EffectExternalWrite), "op", "PUT", true, nil, ""},
		"write: override":        {step(EffectExternalWrite), "op", "POST", true, override, CodeStepEffect},
		"local: get":             {step(EffectLocal), "op", "GET", false, nil, CodeStepEffect},
		"an unknown effect: get": {step("contract-dependent"), "op", "GET", false, nil, CodeStepEffect},
		"an empty effect: get":   {step(""), "op", "GET", false, nil, CodeStepEffect},
	} {
		if got, _ := stepDenial(c.a, c.operation, c.method, c.body, c.headers); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
