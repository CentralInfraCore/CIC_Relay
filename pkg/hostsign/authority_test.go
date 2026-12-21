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

// A companion read is inside a step of the operation it names and nowhere else: not in another operation's step, not in a step that writes
// or reads nothing external, not with a body, not with a method override, and never as a step of its own.
func TestACompanionReadBelongsToAnExternalReadStepOfItsOwnOperation(t *testing.T) {
	read := StepAuthority{Operation: "observe", Effect: EffectExternalRead, HostBoundary: BoundarySignSend}
	for name, c := range map[string]struct {
		a       StepAuthority
		reads   string
		method  string
		body    bool
		headers map[string]string
		want    string
	}{
		"inside the read step it names": {read, "observe", "GET", false, nil, ""},
		"head is a read":                {read, "observe", "HEAD", false, nil, ""},
		"another operation's step":      {read, "poll", "GET", false, nil, CodeStepOperation},
		"no step":                       {StepAuthority{}, "observe", "GET", false, nil, CodeStepOperation},
		"a step that writes":            {StepAuthority{Operation: "observe", Effect: EffectExternalWrite, HostBoundary: BoundarySignSend}, "observe", "GET", false, nil, CodeStepEffect},
		"a local step":                  {StepAuthority{Operation: "observe", Effect: EffectLocal, HostBoundary: BoundarySignSend}, "observe", "GET", false, nil, CodeStepEffect},
		"a step of another boundary":    {StepAuthority{Operation: "observe", Effect: EffectExternalRead, HostBoundary: "evaluate"}, "observe", "GET", false, nil, CodeStepOperation},
		"with a body":                   {read, "observe", "GET", true, nil, CodeStepEffect},
		"a write method":                {read, "observe", "POST", false, nil, CodeStepEffect},
		"a method override":             {read, "observe", "GET", false, map[string]string{"X-HTTP-Method-Override": "DELETE"}, CodeStepEffect},
	} {
		if got, _ := companionDenial(c.a, c.reads, c.method, c.body, c.headers); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
