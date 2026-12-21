// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/grammarrelease"
	"centralrelay/pkg/materialization"
	"centralrelay/pkg/o1verify"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"
)

// The combined acceptance measurement: a published network schema, its materialisation recomputed by the linked Forms,
// the authenticated manifest, the mapping, the grammar release, the pinned Oracle module, the real evaluator and the
// verifier, in one run. The content of the schema releases, the primitive release's members and the grammar files are the
// published bytes; every signature is synthetic, the provider is a stub, and no real release is admitted by any of this.

const grammarName = "cic-primitives-73ae469-6a188078"

// m1VectorsEnv names vectors signed for another provider object than the committed placeholders.
const m1VectorsEnv = "CIC_M1_VECTORS"

// acceptanceCase is one network schema of the measurement with everything signed for it.
type acceptanceCase struct {
	schema, correspondence []byte
	material               *e2eMaterial
	policy, record         []byte
	approved               []byte // the whole workflow input the manifest approves
}

// acceptanceHas reports whether the vectors hold a case of this name.
func acceptanceHas(t *testing.T, name string) bool {
	t.Helper()
	path := os.Getenv(m1VectorsEnv)
	if path == "" {
		path = "../../pkg/materialization/testdata/acceptance_vectors.json"
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var v struct {
		Cases map[string]json.RawMessage
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	_, ok := v.Cases[name]
	return ok
}

// loadAcceptance reads the case of the vectors that were written without Forms and without this repository's Go code.
func loadAcceptance(t *testing.T, name string) acceptanceCase {
	t.Helper()
	path := os.Getenv(m1VectorsEnv)
	if path == "" {
		path = "../../pkg/materialization/testdata/acceptance_vectors.json"
	}
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var v struct {
		Forms          materialization.Implementation
		Bundle, Policy string
		Record         string `json:"primitive_record"`
		Cases          map[string]struct {
			Schema, Correspondence, Manifest, Signature, Document, Projection, Receipt, Evidence string
			Approved                                                                             string `json:"workflow_input"`
		}
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	c, ok := v.Cases[name]
	require.True(t, ok, name)
	return acceptanceCase{schema: []byte(c.Schema), correspondence: []byte(c.Correspondence), policy: []byte(v.Policy), record: []byte(v.Record), approved: []byte(c.Approved),
		material: &e2eMaterial{supplied: o1verify.Materialization{Manifest: []byte(c.Manifest), Signature: []byte(c.Signature), Document: []byte(c.Document)},
			bundle: []byte(v.Bundle), forms: v.Forms,
			products: map[string]string{"object_projection_b64": c.Projection, "receipt_b64": c.Receipt, "evidence_b64": c.Evidence}}}
}

// input is the workflow input of the case as its author approved it.
func (c acceptanceCase) input(t *testing.T) map[string]any {
	t.Helper()
	input := composedInput(t, c.schema)
	for member, text := range c.material.products {
		input[member] = base64.StdEncoding.EncodeToString([]byte(text))
	}
	input["correspondence_b64"] = base64.StdEncoding.EncodeToString(c.correspondence)
	return input
}

// grammarFiles are the twelve published grammar files, from their unchanged fixtures.
func grammarFiles(t *testing.T) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	for path := range grammarrelease.Pins()[grammarName].Files {
		raw, err := os.ReadFile(filepath.Join("../../pkg/grammarrelease/testdata/cic-primitives-73ae469/files", path+".fixture"))
		require.NoError(t, err)
		files[path] = raw
	}
	require.Len(t, files, 12)
	return files
}

// supply gives the verifier's inputs of a run everything the operator of the case pins and the caller supplies.
func (c acceptanceCase) supply(t *testing.T, in *inputs, pins []string) *inputs {
	t.Helper()
	in.stepTexts, in.releasePolicy, in.authored = pins, c.policy, c.material
	in.grammar, in.primitivePolicy = &o1verify.PrimitiveRelease{Record: c.record, Files: grammarFiles(t)}, c.policy
	return in
}

// networkState is the stub provider's answer for the network object.
func networkState(blocks, free, defined string) string {
	return `{"id":"` + bindVCN + `","compartmentId":"` + bindScope + `","dnsLabel":"prod","cidrBlocks":` + blocks +
		`,"freeformTags":` + free + defined + `,"lifecycleState":"AVAILABLE"}`
}

const (
	heldBlocks  = `["10.0.0.0/16","10.1.0.0/16"]`
	heldTags    = `{"env":"prod","team":"net"}`
	noDefined   = `,"definedTags":{}`
	someDefined = `,"definedTags":{"ns":{"k":"v"}}`
)

// mandatoryClaims are the identifiers a full acceptance needs.
func mandatoryClaims(res o1verify.Result) []string {
	var ids []string
	for _, c := range res.Claims {
		if c.Mandatory {
			ids = append(ids, c.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

func fullAcceptanceOf(t *testing.T, name string) {
	root := os.Getenv(oracleModuleEnv)
	if root == "" || os.Getenv("CIC_ENGINE_BIN") == "" {
		t.Skip("SKIPPED: " + oracleModuleEnv + " and CIC_ENGINE_BIN are needed")
	}
	host, pin := realEvaluator(t)
	wasm := buildBindModule(t)
	c := loadAcceptance(t, name)
	pins := []string{}
	for _, s := range []string{composedRead, composedObserve, mappedBind} {
		pins = append(pins, evidencestore.Digest([]byte(s)))
	}
	for _, verdict := range []struct{ name, blocks, free, want string }{
		{"conformant", heldBlocks, heldTags, "CONFORMANT"},
		{"drift", `["10.0.0.0/16","10.1.0.0/16","10.2.0.0/16"]`, heldTags, "DRIFT"},
	} {
		t.Run(verdict.want, func(t *testing.T) {
			run, resp, err := runSteps(t, root, host, pin, wasm, networkState(verdict.blocks, verdict.free, noDefined), mappedBind, c.input(t))
			require.NoError(t, err)
			out, err := json.Marshal(resp.Results["result"])
			require.NoError(t, err)
			assert.Contains(t, string(out), `"`+verdict.want+`"`)

			res := c.supply(t, run.load(t), pins).verify()
			require.Empty(t, res.Problems, problems(res))
			require.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, res.UnresolvedReferences)
			for _, claim := range res.Claims {
				if claim.Mandatory {
					assert.Equal(t, o1verify.ClaimEstablished, claim.Status, "%s %s", claim.ID, claim.Reason)
				}
			}
			assert.Equal(t, o1verify.AcceptanceAccepted, res.Acceptance)
			require.Equal(t, o1verify.AcceptanceAccepted, res.FullAcceptance)
			assert.Contains(t, claimOf(t, res, o1verify.ClaimCorrespondence).Basis, sha256Of(c.correspondence))
			assert.Equal(t, sha256Of(c.schema), claimOf(t, res, o1verify.ClaimSchemaAdmission).Releases[0].SchemaDigest)

			run.stepTexts, run.releasePolicy, run.authored = pins, c.policy, c.material
			run.grammar, run.primitivePolicy = &o1verify.PrimitiveRelease{Record: c.record, Files: grammarFiles(t)}, c.policy
			exportRun(t, "full-"+name+"-"+strings.ToLower(verdict.want), run, res.FullAcceptance)
			if verdict.want == "CONFORMANT" {
				refusedAcceptance(t, c, run, pins, mandatoryClaims(res))
			}
		})
	}
	// the run itself refuses what the correspondence requires to be observed empty and is not: no evaluation happens, and
	// the derivation of the request from the same answer says why
	rawRules, err := os.ReadFile("../../pkg/observation/testdata/coverage-rules.json")
	require.NoError(t, err)
	rules, err := observation.ParseRules(rawRules, boundrecord.Digest(rawRules))
	require.NoError(t, err)
	for what, refused := range map[string]struct{ defined, code string }{
		"defined tags held":         {someDefined, "OBJREQ_ATTRIBUTE_NOT_EMPTY"},
		"defined tags not observed": {"", "the attribute definedTags is"},
	} {
		t.Run(what, func(t *testing.T) {
			body := networkState(heldBlocks, heldTags, refused.defined)
			_, resp, err := runSteps(t, root, host, pin, wasm, body, mappedBind, c.input(t))
			assert.Nil(t, resp)
			require.ErrorContains(t, err, "EVALUATION_MISSING")
			request, err := boundrecord.DeriveRequest(boundrecord.InputMaterial{SchemaYAML: c.schema, Correspondence: c.correspondence,
				ObjectProjection: []byte(c.material.products["object_projection_b64"]), Rules: rules, Scope: realization.Context{ScopeID: bindScope},
				OracleResponse: []byte(`{"state":` + body + `,"effective_config":{},"provider_metadata":{"resource_id":"` + bindVCN + `"}}`)},
				"cic:network:vcn", bindVCN)
			require.ErrorContains(t, err, refused.code, "derived %s", request)
		})
	}
	refusedRuns(t, c, name, root, host, pin, wasm, pins)
}

// refusedAcceptance takes one thing at a time away from, or changes it in, the verification of an accepted run. Each time
// the full acceptance is refused and the claim concerned says why. Together the cases open every mandatory claim.
func refusedAcceptance(t *testing.T, c acceptanceCase, run *e2eRun, pins, mandatory []string) {
	t.Helper()
	opened := map[string]bool{}
	for _, n := range []struct {
		name          string
		change        func(in *inputs)
		claim, reason string
	}{
		{"no primitive release", func(in *inputs) { in.grammar = nil }, o1verify.ClaimGrammarRelease, o1verify.ReasonNoPrimitiveRelease},
		{"no primitive release policy", func(in *inputs) { in.primitivePolicy = nil }, o1verify.ClaimGrammarRelease, o1verify.ReasonNoPrimitivePolicy},
		{"a grammar file changed by one byte", func(in *inputs) {
			path := "schemas/atomic/role.yaml"
			in.grammar.Files[path] = append(slices.Clone(in.grammar.Files[path]), '\n')
		}, o1verify.ClaimGrammarRelease, grammarrelease.CodeFiles},
		{"a grammar file missing", func(in *inputs) { delete(in.grammar.Files, "LICENSE.md") }, o1verify.ClaimGrammarRelease, grammarrelease.CodeFiles},
		{"the published record under the synthetic trust", func(in *inputs) {
			raw, err := os.ReadFile("../../pkg/grammarrelease/testdata/cic-primitives-73ae469/primitives-v0.2.1.yaml.fixture")
			require.NoError(t, err)
			in.grammar.Record = raw
		}, o1verify.ClaimGrammarRelease, grammarrelease.CodeRefused},
		{"no materialisation trust", func(in *inputs) { in.authored = nil }, o1verify.ClaimIntentOrigin, o1verify.ReasonNoMaterializationTrust},
		{"another authored document", func(in *inputs) {
			m := *in.authored
			m.supplied.Document = append(slices.Clone(m.supplied.Document), "# changed\n"...)
			in.authored = &m
		}, o1verify.ClaimMaterialization, materialization.CodeDocument},
		{"no release policy", func(in *inputs) { in.releasePolicy = nil }, o1verify.ClaimSchemaAdmission, o1verify.ReasonNoReleasePolicy},
		{"no pinned step text", func(in *inputs) { in.stepTexts = nil }, o1verify.ClaimInputComposition, o1verify.ReasonStepTextNotPinned},
		{"no accepted send policy", func(in *inputs) { in.sendPolicies = nil }, o1verify.ClaimObservationResponse, ""},
		{"no accepted evaluator policy", func(in *inputs) { in.accepted = nil }, o1verify.ClaimEvaluator, ""},
		{"no evidence", func(in *inputs) { in.evidence = nil }, o1verify.ClaimProofChain, ""},
	} {
		t.Run(n.name, func(t *testing.T) {
			in := c.supply(t, run.load(t), pins)
			n.change(in)
			res := in.verify()
			claim := claimOf(t, res, n.claim)
			assert.Equal(t, o1verify.ClaimNotEstablished, claim.Status)
			if n.reason != "" {
				assert.Equal(t, n.reason, claim.Reason)
			}
			t.Logf("%s: %s %s, acceptance %s, full %s", n.name, n.claim, claim.Reason, res.Acceptance, res.FullAcceptance)
			assert.NotEqual(t, o1verify.AcceptanceAccepted, res.FullAcceptance)
			for _, other := range res.Claims {
				if other.Mandatory && other.Status != o1verify.ClaimEstablished {
					opened[other.ID] = true
				}
			}
		})
	}
	var covered []string
	for id := range opened {
		covered = append(covered, id)
	}
	slices.Sort(covered)
	assert.Equal(t, mandatory, covered, "every mandatory claim is opened by some case")
}

// refusedRuns are runs that complete and verify as evidence, over inputs the author did not name.
func refusedRuns(t *testing.T, c acceptanceCase, name, root string, host *evalhost.Host, pin string, wasm []byte, pins []string) {
	t.Helper()
	published, err := os.ReadFile(networkDir + map[string]string{"general": "schema.yaml", "oracle": "oracle-cloud.schema.yaml"}[name])
	require.NoError(t, err)
	for _, n := range []struct {
		name    string
		change  func(input map[string]any)
		reasons map[string]string
	}{
		{"the published schema release, which the synthetic trust does not admit", func(input map[string]any) {
			input["schema_b64"] = base64.StdEncoding.EncodeToString(published)
		}, map[string]string{o1verify.ClaimSchemaAdmission: o1verify.ReasonSchemaRefused,
			o1verify.ClaimExpectedSchema: materialization.CodeSchemaNotExpected, o1verify.ClaimWorkflowInput: materialization.CodeWorkflowInput}},
		{"a correspondence the manifest does not name", func(input map[string]any) {
			input["correspondence_b64"] = base64.StdEncoding.EncodeToString(append([]byte("# changed after signing\n"), c.correspondence...))
		}, map[string]string{o1verify.ClaimCorrespondence: materialization.CodeCorrespondenceNotExpected,
			o1verify.ClaimWorkflowInput: materialization.CodeWorkflowInput}},
		{"a workflow input member the author did not approve", func(input map[string]any) { input["registry_commit"] = "0000000" },
			map[string]string{o1verify.ClaimWorkflowInput: materialization.CodeWorkflowInput}},
	} {
		t.Run(n.name, func(t *testing.T) {
			input := c.input(t)
			n.change(input)
			run, _, err := runSteps(t, root, host, pin, wasm, networkState(heldBlocks, heldTags, noDefined), mappedBind, input)
			require.NoError(t, err)
			res := c.supply(t, run.load(t), pins).verify()
			require.Empty(t, res.Problems, problems(res))
			for id, reason := range n.reasons {
				assert.Equal(t, reason, claimOf(t, res, id).Reason, id)
			}
			assert.Equal(t, o1verify.AcceptanceNotAccepted, res.FullAcceptance)
		})
	}
}

// The provider-independent network schema.
func TestComposedE2E_FullAcceptanceNetworkSpace(t *testing.T) { fullAcceptanceOf(t, "general") }

// The Oracle Cloud specialisation, measured on its own: its schema, its correspondence and its manifest.
func TestComposedE2E_FullAcceptanceNetworkSpaceOracleCloud(t *testing.T) {
	fullAcceptanceOf(t, "oracle")
}
