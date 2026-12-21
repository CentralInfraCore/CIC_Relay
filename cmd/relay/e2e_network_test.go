// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/bindmodule"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const networkDir = "../../pkg/boundrecord/testdata/network-space/"

// networkIntent is a hand-written object projection of the published NetworkSpace schema.
func networkIntent(secondary, tags string) string {
	return `{"fields":[{"key":"cidr_block","value":"10.0.0.0/16"},{"key":"dns_label","value":"prod"},` +
		`{"key":"secondary_cidr_blocks","value":` + secondary + `},{"key":"tags","value":` + tags + `}]}`
}

// The published network schema, mapped under a synthetic correspondence and judged by the pinned evaluator over
// synthetic provider answers.
func TestWP4E2E_RealEngineNetworkLists(t *testing.T) {
	_, pin := realEvaluator(t)
	evaluate := evaluateNatively(t, pin)
	read := func(name string) []byte {
		raw, err := os.ReadFile(networkDir + name)
		require.NoError(t, err)
		return raw
	}
	schema, correspondence := read("schema.yaml"), read("correspondence.yaml")
	require.Equal(t, "sha256:11745f42488f93a3a4cb1d4dbc300919b7c11f6fcd8f53e8523f3ea5cf2468a8", boundrecord.Digest(schema))
	rawRules, err := os.ReadFile("../../pkg/observation/testdata/coverage-rules.json")
	require.NoError(t, err)
	rules, err := observation.ParseRules(rawRules, boundrecord.Digest(rawRules))
	require.NoError(t, err)

	const (
		two      = `[{"cidr":"10.1.0.0/16"},{"cidr":"10.2.0.0/16"}]`
		twoTags  = `[{"key":"env","value":"prod"},{"key":"team","value":"net"}]`
		blocks   = `"cidrBlocks":["10.0.0.0/16","10.1.0.0/16","10.2.0.0/16"]`
		free     = `"freeformTags":{"env":"prod","team":"net"}`
		defined  = `"definedTags":{}`
		oneBlock = `"cidrBlocks":["10.0.0.0/16"]`
		noTags   = `"freeformTags":{}`
	)
	for name, c := range map[string]struct {
		secondary, tags string
		attributes      []string
		want            string // the object verdict, or the text of the refusal to derive a request
	}{
		"same elements":                    {two, twoTags, []string{blocks, free, defined}, "CONFORMANT"},
		"another order":                    {two, twoTags, []string{`"cidrBlocks":["10.0.0.0/16","10.2.0.0/16","10.1.0.0/16"]`, `"freeformTags":{"team":"net","env":"prod"}`, defined}, "CONFORMANT"},
		"an extra block":                   {two, twoTags, []string{`"cidrBlocks":["10.0.0.0/16","10.1.0.0/16","10.2.0.0/16","10.3.0.0/16"]`, free, defined}, "DRIFT"},
		"a missing block":                  {two, twoTags, []string{`"cidrBlocks":["10.0.0.0/16","10.1.0.0/16"]`, free, defined}, "DRIFT"},
		"the primary swapped":              {two, twoTags, []string{`"cidrBlocks":["10.1.0.0/16","10.0.0.0/16","10.2.0.0/16"]`, free, defined}, "DRIFT"},
		"an extra tag":                     {two, twoTags, []string{blocks, `"freeformTags":{"env":"prod","team":"net","x":"y"}`, defined}, "DRIFT"},
		"a missing tag":                    {two, twoTags, []string{blocks, `"freeformTags":{"env":"prod"}`, defined}, "DRIFT"},
		"another tag value":                {two, twoTags, []string{blocks, `"freeformTags":{"env":"test","team":"net"}`, defined}, "DRIFT"},
		"empty, observed empty":            {`[]`, `[]`, []string{oneBlock, noTags, defined}, "CONFORMANT"},
		"empty intent, extra elements":     {`[]`, `[]`, []string{blocks, free, defined}, "DRIFT"},
		"blocks not observed":              {`[]`, `[]`, []string{noTags, defined}, "the attribute cidrBlocks is"},
		"tags not observed":                {`[]`, `[]`, []string{oneBlock, defined}, "the attribute freeformTags is"},
		"tags null":                        {`[]`, `[]`, []string{oneBlock, `"freeformTags":null`, defined}, "the attribute freeformTags is"},
		"a block repeated":                 {two, twoTags, []string{`"cidrBlocks":["10.0.0.0/16","10.1.0.0/16","10.1.0.0/16"]`, free, defined}, "is repeated"},
		"the primary repeated":             {two, twoTags, []string{`"cidrBlocks":["10.0.0.0/16","10.1.0.0/16","10.0.0.0/16"]`, free, defined}, "is repeated"},
		"an intended block repeated":       {`[{"cidr":"10.1.0.0/16"},{"cidr":"10.1.0.0/16"}]`, twoTags, []string{blocks, free, defined}, "is repeated"},
		"the intended primary repeated":    {`[{"cidr":"10.0.0.0/16"}]`, twoTags, []string{blocks, free, defined}, "is repeated"},
		"an intended tag repeated":         {two, `[{"key":"env","value":"prod"},{"key":"env","value":"test"}]`, []string{blocks, free, defined}, "is repeated"},
		"no block at all":                  {`[]`, `[]`, []string{`"cidrBlocks":[]`, noTags, defined}, "first-element: the attribute is not a non-empty list"},
		"defined tags held":                {two, twoTags, []string{blocks, free, `"definedTags":{"ns":{"k":"v"}}`}, "OBJREQ_ATTRIBUTE_NOT_EMPTY"},
		"defined tags not observed":        {two, twoTags, []string{blocks, free}, "the attribute definedTags is"},
		"defined tags of another type":     {two, twoTags, []string{blocks, free, `"definedTags":[]`}, "definedTags"},
		"a tag value that is not a string": {two, twoTags, []string{blocks, `"freeformTags":{"env":1,"team":"net"}`, defined}, "map-records: the attribute is not an object of strings"},
	} {
		t.Run(name, func(t *testing.T) {
			state := `{"id":"` + bindVCN + `","compartmentId":"` + bindScope + `","dnsLabel":"prod",` + strings.Join(c.attributes, ",") + `}`
			m := boundrecord.InputMaterial{SchemaYAML: schema, Correspondence: correspondence, ObjectProjection: []byte(networkIntent(c.secondary, c.tags)),
				Rules: rules, Scope: realization.Context{ScopeID: bindScope},
				OracleResponse: []byte(`{"state":` + state + `,"effective_config":{},"provider_metadata":{"resource_id":"` + bindVCN + `"}}`)}
			request, err := boundrecord.DeriveRequest(m, "cic:network:vcn", bindVCN)
			if c.want != "CONFORMANT" && c.want != "DRIFT" {
				require.ErrorContains(t, err, c.want, "derived %s", request)
				return
			}
			require.NoError(t, err)
			call, err := json.Marshal(map[string][]byte{"request_b64": request})
			require.NoError(t, err)
			answer, err := evaluate(call)
			require.NoError(t, err)
			var a struct {
				Verdict []byte `json:"verdict_b64"`
			}
			require.NoError(t, json.Unmarshal(answer, &a))
			var v struct {
				Object string            `json:"object"`
				Fields map[string]string `json:"fields"`
			}
			require.NoError(t, json.Unmarshal(a.Verdict, &v))
			assert.Equal(t, c.want, v.Object, "request %s, fields %v", request, v.Fields)
			assert.NotEmpty(t, v.Fields)
		})
	}
}

// The same object goes through the binding module in the runtime, and the run with its record verifies.
func TestWP4E2E_RealEngineNetworkBindingModule(t *testing.T) {
	host, pin := realEvaluator(t)
	read := func(name string) []byte {
		raw, err := os.ReadFile(networkDir + name)
		require.NoError(t, err)
		return raw
	}
	input := bindInput("unused")
	b64 := base64.StdEncoding.EncodeToString
	input["schema_b64"], input["correspondence_b64"] = b64(read("schema.yaml")), b64(read("correspondence.yaml"))
	input["object_projection_b64"] = b64([]byte(networkIntent(`[{"cidr":"10.1.0.0/16"}]`, `[{"key":"env","value":"prod"}]`)))
	input["observation_b64"] = b64([]byte(`{"state":{"id":"` + bindVCN + `","compartmentId":"` + bindScope + `","dnsLabel":"prod","cidrBlocks":["10.0.0.0/16","10.1.0.0/16"],` +
		`"freeformTags":{"env":"prod"},"definedTags":{}},"effective_config":{},"provider_metadata":{"resource_id":"` + bindVCN + `"}}`))
	run, err := runBinding(t, bindingRun{host: host, pin: pin, granted: true, guest: buildBindModule(t), operation: "bind", payload: input, mutate: reactorProfile})
	require.NoError(t, err)
	assert.Equal(t, cabinet.ExecutionSucceeded, run.art.Steps[0].Outcome.Execution)
	in := run.load(t)
	assert.Empty(t, in.verify().Problems)
	assert.Equal(t, "allowed", onlyEvaluation(t, in, run).Decision)
	requireResolvable(t, run)
	raw, err := json.Marshal(input)
	require.NoError(t, err)
	native, berr := bindmodule.Bind(raw, evaluateNatively(t, pin), func(o []byte) ([]byte, error) {
		return json.Marshal(keepAnswer{OK: true, Digest: boundrecord.Digest(o)})
	}, nil)
	require.Nil(t, berr)
	assert.Equal(t, "CONFORMANT", native.Output.VerdictObject)
}
