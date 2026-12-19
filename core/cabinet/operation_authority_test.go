package cabinet

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeProfileModule is a module bound to the reference profile plus a static external-write and a static external-read operation.
func writeProfileModule(t *testing.T, declared []string) (*ModuleDescriptor, *ModuleProfileBinding) {
	t.Helper()
	p := refProfile()
	ref := func(id, digest string) map[string]any { return map[string]any{"id": id, "digest": digest} }
	p["operations"] = append(p["operations"].([]any),
		map[string]any{"name": "create_synthetic", "host_boundary": "sign+send", "effect": "external-write",
			"request_schema": ref("cic:provider:operation-request", tdOpReq), "response_schema": ref("cic:provider:operation-result", tdOpResult)},
		map[string]any{"name": "list_things", "host_boundary": "sign+send", "effect": "external-read",
			"request_schema": ref("cic:provider:observe-request", tdObserveReq), "response_schema": ref("cic:provider:observation", tdObservation)})
	reg := registryPinning(t, MockProfileSignatureVerifier{}, p)
	pr, digest, err := admit(t, reg, p)
	require.NoError(t, err)
	mod := plainModule(t, "prov.wasm")
	b, err := NewModuleProfileBinding(mod, tdEnvelope, pr, digest, PinnedProfile{ID: pr.ProfileID, Digest: digest}, declared)
	require.NoError(t, err)
	return mod, b
}

func authSvc(t *testing.T, generic bool, policy []string, declared []string) (*cabinetService, *ModuleDescriptor, *ModuleProfileBinding) {
	t.Helper()
	mod, b := writeProfileModule(t, declared)
	svc := dispatchSvc(generic, mod, new(MockCicWasmHost), b)
	if policy != nil {
		WithEffectPolicy(policy...)(svc)
	}
	return svc, mod, b
}

func TestAnOperationIsAuthorizedOnlyByAdmissionProfileAndPolicyTogether(t *testing.T) {
	all := []string{"describe", "observe", "invoke", "create_synthetic", "list_things"}
	svc, mod, b := authSvc(t, true, []string{EffectLocal, EffectExternalRead, EffectExternalWrite}, all)
	g, err := AuthorizeOperation(svc, mod.ID(), "create_synthetic", EffectExternalWrite)
	require.NoError(t, err)
	assert.Equal(t, &OperationGrant{ModuleID: mod.ID(), EnvelopeDigest: tdEnvelope, ProfileID: b.ProfileID, ProfileDigest: b.ProfileDigest,
		Operation: "create_synthetic", HostBoundary: "sign+send", Effect: EffectExternalWrite}, g)
	g, err = AuthorizeOperation(svc, mod.ID(), "list_things", EffectExternalRead)
	require.NoError(t, err)
	assert.Equal(t, EffectExternalRead, g.Effect)

	refused := map[string]func() error{
		"an unknown module": func() error {
			_, e := AuthorizeOperation(svc, "nobody", "create_synthetic", EffectExternalWrite)
			return e
		},
		"an operation the profile lacks":      func() error { _, e := AuthorizeOperation(svc, mod.ID(), "destroy", EffectExternalWrite); return e },
		"a local operation":                   func() error { _, e := AuthorizeOperation(svc, mod.ID(), "describe", EffectLocal); return e },
		"the wrong effect: a read as a write": func() error { _, e := AuthorizeOperation(svc, mod.ID(), "list_things", EffectExternalWrite); return e },
		"the wrong effect: a write as a read": func() error {
			_, e := AuthorizeOperation(svc, mod.ID(), "create_synthetic", EffectExternalRead)
			return e
		},
		"a contract-dependent default (write)": func() error { _, e := AuthorizeOperation(svc, mod.ID(), "invoke", EffectExternalRead); return e },
	}
	for name, f := range refused {
		assert.Error(t, f(), name)
	}
	assert.NoError(t, func() error { _, e := AuthorizeOperation(svc, mod.ID(), "invoke", EffectExternalWrite); return e }(), "the default of the resolution is a write")

	// the manifest does not declare it
	svc2, mod2, _ := authSvc(t, true, []string{EffectLocal, EffectExternalWrite}, []string{"describe", "observe"})
	_, err = AuthorizeOperation(svc2, mod2.ID(), "create_synthetic", EffectExternalWrite)
	requireGateError(t, err, RejectionPhasePolicy, CodeBindingModuleUnauthorized)
	// the operator allows reads only
	svc3, mod3, _ := authSvc(t, true, []string{EffectLocal, EffectExternalRead}, all)
	_, err = AuthorizeOperation(svc3, mod3.ID(), "create_synthetic", EffectExternalWrite)
	requireGateError(t, err, RejectionPhasePolicy, CodeEffectNotAuthorized)
	// no effect policy at all
	svc4, mod4, _ := authSvc(t, true, nil, all)
	_, err = AuthorizeOperation(svc4, mod4.ID(), "create_synthetic", EffectExternalWrite)
	requireGateError(t, err, RejectionPhasePolicy, CodeEffectNotAuthorized)
	// generic dispatch off: no binding is consulted, so there is no admitted profile
	svc5, mod5, _ := authSvc(t, false, []string{EffectExternalWrite}, all)
	_, err = AuthorizeOperation(svc5, mod5.ID(), "create_synthetic", EffectExternalWrite)
	requireGateError(t, err, RejectionPhasePolicy, CodeBindingModuleUnauthorized)
	// a native module has no admitted profile either
	assert.Error(t, func() error { _, e := AuthorizeOperation(noAuthorizer{}, "m", "o", EffectExternalWrite); return e }(), "a cabinet that cannot answer authorises nothing")
}

// noAuthorizer is a Cabinet that does not implement OperationAuthorizer.
type noAuthorizer struct{ Cabinet }
