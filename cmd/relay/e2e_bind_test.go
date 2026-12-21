package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"centralrelay/pkg/canonicaljson"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/bindmodule"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/o1verify"
)

// The vertical slice with nothing scripted: the compiled binding module in the production runtime, the production evaluator
// host configured by the operator's variables with the REAL evaluator binary, the signed chain and the verifier. Runs only
// when CIC_ENGINE_BIN names the evaluator; a missing binary is a SKIP, stated as one.

const (
	bindVCN    = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaexample"
	bindScope  = "ocid1.compartment.oc1..bbbbbbbbexample"
	bindSchema = `spec:
  config_surface:
    nodes:
      - name: displayName
        shape_type: scalar
        scalar_type: string
        mandatory: true
      - name: dnsLabel
        shape_type: scalar
        scalar_type: string
        optional: true
`
	bindObject = `{"fields":[{"key":"dnsLabel","provenance":"authored","value":"prod"},{"key":"displayName","provenance":"authored","value":"prod-vcn"}]}`
)

// buildBindModule compiles the binding module as its documentation says.
func buildBindModule(t *testing.T) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "bind.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-buildmode=c-shared", "-o", out, "../cic-bind-module")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	log, err := cmd.CombinedOutput()
	require.NoError(t, err, string(log))
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	exportModule(t, boundrecord.Digest(raw))
	return raw
}

// bindInput is the step input of a binding whose provider answer reports displayName.
func bindInput(displayName string) map[string]any {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	object := "sha256:" + strings.Repeat("1", 64)
	receipt := `{"materialization":{"input_digest":"sha256:2222","output_digest":"` + object + `"}}`
	evidence := `{"element_evidence":{"applied_defaults":[],"evidence_schema_version":1,"output_digest":"` + object + `","receipt_digest":"` + boundrecord.Digest([]byte(receipt)) + `"}}`
	verifiers := map[string]any{}
	for _, link := range []string{"schema", "object", "receipt", "evidence", "map", "request", "observation"} {
		verifiers[link] = map[string]any{"id": "test", "version": "1", "source_pin": "test@1"}
	}
	return map[string]any{"schema_b64": b64(bindSchema), "object_projection_b64": b64(bindObject), "receipt_b64": b64(receipt), "evidence_b64": b64(evidence),
		"observation_b64": b64(`{"state":{"id":"` + bindVCN + `","compartmentId":"` + bindScope + `","displayName":"` + displayName + `","dnsLabel":"prod"},"effective_config":{},"provider_metadata":{"resource_id":"` + bindVCN + `"}}`),
		"scope_id":        bindScope, "observed_kind": "cic:network:vcn", "requested_resource_id": bindVCN, "registry_commit": "6db77d4", "verifiers": verifiers}
}

// realEvaluator is the production evaluator host over the real binary.
func realEvaluator(t *testing.T) (*evalhost.Host, string) {
	t.Helper()
	bin := os.Getenv("CIC_ENGINE_BIN")
	if bin == "" {
		t.Skip("SKIPPED: CIC_ENGINE_BIN is not set")
	}
	raw, err := os.ReadFile(bin)
	require.NoError(t, err)
	pin := boundrecord.Digest(raw)
	t.Setenv(evaluatorPathEnv, bin)
	t.Setenv(evaluatorPinEnv, pin)
	host, err := evalHostFromEnv()
	require.NoError(t, err)
	return host, pin
}

func TestWP4E2E_RealEngineBindingModule(t *testing.T) {
	host, pin := realEvaluator(t)
	wasm := buildBindModule(t)
	outputs := map[string]string{}
	for name, want := range map[string]string{"prod-vcn": "CONFORMANT", "drifted": "DRIFT"} {
		t.Run(want, func(t *testing.T) {
			input := bindInput(name)
			run, err := runBinding(t, bindingRun{host: host, pin: pin, granted: true, guest: wasm, operation: "bind", payload: input, mutate: reactorProfile})
			require.NoError(t, err)
			step := run.art.Steps[0]
			assert.Equal(t, cabinet.ExecutionSucceeded, step.Outcome.Execution)
			in := run.load(t)
			assert.Empty(t, in.verify().Problems)
			rec := onlyEvaluation(t, in, run)
			requireResolvable(t, run)
			exportRun(t, strings.ToLower(want), run, o1verify.AcceptanceAccepted)
			assert.Equal(t, "allowed", rec.Decision)
			require.NotNil(t, rec.VerdictDigest)

			// the module is deterministic: run natively over the same input and the same evaluator it gives the same record
			raw, err := json.Marshal(input)
			require.NoError(t, err)
			native, berr := bindmodule.Bind(raw, evaluateNatively(t, pin), func(o []byte) ([]byte, error) {
				return json.Marshal(keepAnswer{OK: true, Digest: boundrecord.Digest(o)})
			}, nil)
			require.Nil(t, berr)
			assert.Equal(t, want, native.Output.VerdictObject)
			assert.Equal(t, *rec.BindingDigest, recordOf(t, native).Input.Digest())
			require.NotNil(t, step.OutputDigest)
			// the store holds every object the module made, the record and each of its links among them
			for _, o := range native.Objects {
				got, err := storeOf(t, run).Get(boundrecord.Digest(o))
				require.NoError(t, err)
				assert.Equal(t, o, got)
			}
			outputs[want] = *step.OutputDigest
			wantOutput, err := json.Marshal(native.Output)
			require.NoError(t, err)
			assert.Equal(t, outputDigestOf(t, wantOutput), *step.OutputDigest, "the step's output is the one the native run makes")
		})
	}
	assert.NotEqual(t, outputs["CONFORMANT"], outputs["DRIFT"])
}

// Without the grant the real module is refused before the evaluator starts, and the refusal verifies.
func TestWP4E2E_RealEngineUngrantedModule(t *testing.T) {
	host, pin := realEvaluator(t)
	run, err := runBinding(t, bindingRun{host: host, pin: pin, granted: false, guest: buildBindModule(t), operation: "bind", payload: bindInput("prod-vcn"), mutate: reactorProfile})
	require.ErrorContains(t, err, evalhost.CodeUnauthorized)
	assert.Equal(t, cabinet.ExecutionRejected, run.art.Steps[0].Outcome.Execution)
	assert.Empty(t, run.load(t).verify().Problems, "the refusal verifies")
	exportRun(t, "ungranted-module", run, o1verify.AcceptanceNotAccepted)
}

// Two executions over the same input give the same output under different identities and chains, and both claims stand
// (WP4-EXEC-3).
func TestWP4E2E_RealEngineTwoExecutionsOfOneInput(t *testing.T) {
	host, pin := realEvaluator(t)
	wasm := buildBindModule(t)
	var claims []o1verify.ExecutionClaim
	var outputs []string
	for i := range 2 {
		run, err := runBinding(t, bindingRun{host: host, pin: pin, granted: true, guest: wasm, operation: "bind", payload: bindInput("prod-vcn"), mutate: reactorProfile})
		require.NoError(t, err)
		in := run.load(t)
		require.Empty(t, in.verify().Problems)
		exportRun(t, fmt.Sprintf("same-input-%d", i), run, o1verify.AcceptanceAccepted)
		claim, ok := o1verify.ClaimOf(in.doc, in.contexts)
		require.True(t, ok)
		claims, outputs = append(claims, claim), append(outputs, *run.art.Steps[0].OutputDigest)
	}
	assert.Equal(t, outputs[0], outputs[1])
	assert.NotEqual(t, claims[0].ExecutionID, claims[1].ExecutionID)
	assert.NotEqual(t, claims[0].ChainHash, claims[1].ChainHash)
	assert.NoError(t, o1verify.CheckExecutionClaims(claims))
}

// Inputs that differ in their bytes and not in what the evaluator sees give one verdict and two bindings.
func TestWP4E2E_RealEngineAnotherInputWithTheSameVerdict(t *testing.T) {
	_, pin := realEvaluator(t)
	keep := func(o []byte) ([]byte, error) {
		return json.Marshal(keepAnswer{OK: true, Digest: boundrecord.Digest(o)})
	}
	var records []boundrecord.Record
	for _, spaced := range []string{"", "\n"} {
		input := bindInput("prod-vcn")
		observation, err := base64.StdEncoding.DecodeString(input["observation_b64"].(string))
		require.NoError(t, err)
		input["observation_b64"] = base64.StdEncoding.EncodeToString(append(observation, spaced...))
		raw, err := json.Marshal(input)
		require.NoError(t, err)
		bound, berr := bindmodule.Bind(raw, evaluateNatively(t, pin), keep, nil)
		require.Nil(t, berr)
		records = append(records, recordOf(t, bound))
	}
	assert.Equal(t, records[0].Result.VerdictDigest, records[1].Result.VerdictDigest)
	assert.NotEqual(t, records[0].Input.Observation.Digest, records[1].Input.Observation.Digest)
	assert.NotEqual(t, records[0].Input.Digest(), records[1].Input.Digest())
	assert.NotEqual(t, records[0].BindingDigest, records[1].BindingDigest)
}

// A second evaluator with other bytes is accepted by a policy entry alone and refused without one: here the same engine
// with a byte appended, which a static executable ignores.
func TestWP4E2E_RealEngineSecondBinaryNeedsAPolicyEntry(t *testing.T) {
	_, first := realEvaluator(t)
	raw, err := os.ReadFile(os.Getenv("CIC_ENGINE_BIN"))
	require.NoError(t, err)
	raw = append(raw, 0)
	bin := filepath.Join(t.TempDir(), "evaluator")
	require.NoError(t, os.WriteFile(bin, raw, 0o700))
	second := boundrecord.Digest(raw)
	require.NotEqual(t, first, second)
	t.Setenv(evaluatorPathEnv, bin)
	t.Setenv(evaluatorPinEnv, second)
	host, err := evalHostFromEnv()
	require.NoError(t, err)
	wasm := buildBindModule(t)

	run, err := runBinding(t, bindingRun{host: host, pin: second, granted: true, guest: wasm, operation: "bind", payload: bindInput("prod-vcn"), mutate: reactorProfile})
	require.NoError(t, err)
	assert.Empty(t, run.load(t).verify().Problems)
	exportRun(t, "second-evaluator", run, o1verify.AcceptanceAccepted)

	run, err = runBinding(t, bindingRun{host: host, pin: first, granted: true, guest: wasm, operation: "bind", payload: bindInput("prod-vcn"), mutate: reactorProfile})
	require.ErrorContains(t, err, "EVALUATOR_UNAUTHORIZED")
	assert.NotEqual(t, cabinet.ExecutionSucceeded, run.art.Steps[0].Outcome.Execution)
	assert.Empty(t, run.load(t).verify().Problems, "the refusal is a verified unsuccessful execution")
	exportRun(t, "second-evaluator-refused", run, o1verify.AcceptanceNotAccepted)
}

// evaluateNatively answers the module's call from the same binary, outside the Relay.
func evaluateNatively(t *testing.T, pin string) bindmodule.Evaluate {
	t.Helper()
	client, err := enginecli.New(enginecli.Config{Path: os.Getenv("CIC_ENGINE_BIN"), PinnedSHA256: pin, Protocol: enginecli.ProtocolV2,
		Profile: enginecli.ProfilePoC, RequireSelfContained: true, Timeout: evaluatorTimeout, MaxRequestBytes: evaluatorMaxRequest, MaxResponseBytes: evaluatorMaxResponse})
	require.NoError(t, err)
	return func(call []byte) ([]byte, error) {
		var c struct {
			Request []byte `json:"request_b64"`
		}
		if err := json.Unmarshal(call, &c); err != nil {
			return nil, err
		}
		res, err := client.Evaluate(context.Background(), c.Request)
		if err != nil {
			return nil, err
		}
		return json.Marshal(evalhost.Answer{OK: true, Response: res.Response, Verdict: res.Verdict, RequestSHA256: res.RequestDigest,
			ResponseSHA256: boundrecord.Digest(res.Response), VerdictDigest: res.VerdictDigest, BinarySHA256: res.BinaryDigest,
			EngineName: res.Engine.Name, EngineVersion: res.Engine.Version, EngineSource: res.Engine.Source})
	}
}

// recordOf is the bound record among a native run's objects.
func recordOf(t *testing.T, b *bindmodule.Bound) boundrecord.Record {
	t.Helper()
	var r boundrecord.Record
	require.NoError(t, json.Unmarshal(b.Objects[len(b.Objects)-1], &r))
	require.Equal(t, b.Output.RecordDigest, boundrecord.Digest(b.Objects[len(b.Objects)-1]))
	return r
}

// outputDigestOf is the step output digest the recorder computes over a JSON result.
func outputDigestOf(t *testing.T, result []byte) string {
	t.Helper()
	var v any
	require.NoError(t, json.Unmarshal(result, &v))
	canonical, err := canonicaljson.ToJSON(v)
	require.NoError(t, err)
	return boundrecord.Digest(canonical)
}
