// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"
	"centralrelay/pkg/refresolve"
)

const (
	subnetKind = "cic:network:subnet"
	subnetID   = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexample"
	parentVCN  = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaparent"
	otherVCN   = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaother"
	parentKind = "cic:network:NetworkSpaceOracleCloud"
	sha64      = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	subnetSch  = "spec:\n  identity: {namespace: \"cic:network\", kind: SubnetOracleCloud, version: v0.1.0}\n  config_surface:\n    nodes:\n" +
		"      - {name: network_space_ref, shape_type: scalar, scalar_type: string, semantic_type: cic-reference, reference_target: \"cic:network:NetworkSpace\"}\n" +
		"      - {name: cidr_block, shape_type: scalar, scalar_type: string}\n" +
		"      - {name: public_access, shape_type: scalar, scalar_type: boolean}\n"
	subnetCorr = "spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/3\n  source: {schema: \"cic:network:SubnetOracleCloud\", version: v0.1.0}\n" +
		"  target: {representation: \"oci:core:Subnet\", observed_kind: \"cic:network:subnet\"}\n  fields:\n" +
		"    - {source: network_space_ref, target: vcnId, operation: reference, parent: \"cic:network:NetworkSpace\"}\n" +
		"    - {source: cidr_block, target: cidrBlock, operation: direct}\n" +
		"    - {source: public_access, target: prohibitPublicIpOnVnic, operation: invert}\n"
	subnetProj = `{"fields":[{"key":"network_space_ref","provenance":"authored","value":"prod-vcn"},{"key":"cidr_block","provenance":"authored","value":"10.0.1.0/24"},` +
		`{"key":"public_access","provenance":"authored","value":false}]}`
)

// subnetRules are the pinned coverage rules with the omission of the two members the subnet's mappings read declared to mean "not set"
// (the provider's own statement, as a rule of the operator's coverage file): the only way a member is covered absent.
func subnetRules(t *testing.T) *observation.Rules {
	t.Helper()
	raw, err := os.ReadFile("../observation/testdata/coverage-rules.json")
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	for _, k := range doc["kinds"].([]any) {
		kind := k.(map[string]any)
		if kind["kind"] != subnetKind {
			continue
		}
		for _, f := range kind["fields"].([]any) {
			field := f.(map[string]any)
			if field["name"] == "prohibitPublicIpOnVnic" || field["name"] == "vcnId" {
				field["unset_when_omitted"] = true
			}
		}
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	r, err := observation.ParseRules(out, Digest(out))
	require.NoError(t, err)
	return r
}

// subnetRulesFn are the rules the next requests are made under.
var subnetRulesFn = subnetRules

// subnetRequest derives the request of a subnet whose provider state is the given members, under the given reference resolution.
func subnetRequest(t *testing.T, members string, refs []byte, mut func(string) string) (map[string]json.RawMessage, []objreqmap.Coverage, *Error) {
	t.Helper()
	corr := subnetCorr
	if mut != nil {
		corr = mut(corr)
	}
	c, err := objreqmap.ParseCorrespondence([]byte(corr))
	require.NoError(t, err)
	mapped, err := objreqmap.Map3([]byte(subnetSch), []byte(subnetProj), c)
	require.NoError(t, err)
	state := `{"id":"` + subnetID + `","compartmentId":"` + vcnScope + `"` + members + `}`
	acc, err := observation.Accept(subnetRulesFn(t), subnetKind, subnetID, realization.Context{ScopeID: vcnScope},
		observation.Outcome{Result: []byte(`{"state":` + state + `,"effective_config":{},"provider_metadata":{"resource_id":"` + subnetID + `"}}`)})
	require.NoError(t, err)
	doc, perr := parseReferences(refs)
	require.Nil(t, perr)
	observed, request, derr := derivedRequest(mapped, c, acc, doc, vcnScope)
	if derr != nil {
		return nil, nil, derr
	}
	var req struct {
		Observation []objreqmap.Coverage `json:"observation"`
	}
	require.NoError(t, json.Unmarshal(request, &req))
	var side map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(observed, &side))
	return side, req.Observation, nil
}

func resolution(scope string, entries ...refresolve.Entry) []byte {
	raw, _ := json.Marshal(map[string]any{"kind": refresolve.Kind, "contract": refresolve.Contract, "scope_id": scope, "ledger_seq": 3, "ledger_head": "sha256:" + strings.Repeat("a", 64), "entries": entries})
	return raw
}

func held(id, ref, state string) refresolve.Entry {
	return refresolve.Entry{ProviderID: id, ParentSchema: "cic:network:NetworkSpace", SemanticRef: ref, BindingDigest: sha64, BindingOrigin: refresolve.OriginAdopted, BindingState: state, EvidenceDigest: sha64}
}

func coverageOf(cov []objreqmap.Coverage, path string) string {
	for _, c := range cov {
		if c.Path == path {
			return c.Coverage
		}
	}
	return "none"
}

// A boolean read inverted is the negation of an explicit boolean and nothing else: true and false are negated, an absent member is
// absent, a null, a string and a number are unknown, and none of them is ever a boolean value on the observed side.
func TestAnInvertNegatesOnlyAnExplicitBoolean(t *testing.T) {
	good := resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld))
	base := `,"vcnId":"` + parentVCN + `","cidrBlock":"10.0.1.0/24"`
	for name, c := range map[string]struct{ member, value, coverage string }{
		"true":   {`,"prohibitPublicIpOnVnic":true`, "false", "observed"},
		"false":  {`,"prohibitPublicIpOnVnic":false`, "true", "observed"},
		"absent": {``, "", "absent"},
		"null":   {`,"prohibitPublicIpOnVnic":null`, "", "absent"},
		"string": {`,"prohibitPublicIpOnVnic":"true"`, "", "unknown"},
		"number": {`,"prohibitPublicIpOnVnic":1`, "", "unknown"},
		"object": {`,"prohibitPublicIpOnVnic":{}`, "", "unknown"},
	} {
		side, cov, err := subnetRequest(t, base+c.member, good, nil)
		require.Nil(t, err, name)
		got, has := side["public_access"]
		if c.value == "" {
			assert.False(t, has, "%s: no value is made of what the provider did not say as a boolean", name)
		} else {
			assert.Equal(t, c.value, string(got), name)
		}
		assert.Equal(t, c.coverage, coverageOf(cov, "$.public_access"), name)
	}
}

// A reference is the semantic reference the held binding of the identifier the provider returned gives, and nothing the intent says.
func TestAReferenceIsTakenFromTheProvidersIdentifierThroughAHeldBindingOfThisRealization(t *testing.T) {
	rest := `,"cidrBlock":"10.0.1.0/24","prohibitPublicIpOnVnic":true`
	at := func(id string) string { return `,"vcnId":"` + id + `"` + rest }
	for name, c := range map[string]struct {
		members string
		refs    []byte
		value   string
		cov     string
	}{
		"the same parent":      {at(parentVCN), resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld)), `"prod-vcn"`, "observed"},
		"another parent":       {at(otherVCN), resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld), held(otherVCN, "other-vcn", refresolve.StateHeld)), `"other-vcn"`, "observed"},
		"no binding":           {at(otherVCN), resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld)), "", "unknown"},
		"an ended binding":     {at(parentVCN), resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateEnded)), "", "unknown"},
		"no resolution at all": {at(parentVCN), nil, "", "unknown"},
		"the member is absent": {rest, resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld)), "", "absent"},
		"not an identifier":    {`,"vcnId":7` + rest, resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld)), "", "unknown"},
		"an empty identifier":  {`,"vcnId":""` + rest, resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld)), "", "unknown"},
	} {
		side, cov, err := subnetRequest(t, c.members, c.refs, nil)
		require.Nil(t, err, name)
		got, has := side["network_space_ref"]
		if c.value == "" {
			assert.False(t, has, name)
		} else {
			assert.Equal(t, c.value, string(got), name)
		}
		assert.Equal(t, c.cov, coverageOf(cov, "$.network_space_ref"), name)
	}
	// the intent's own value is never the observed one: an intent that names another parent changes nothing about what was observed
	_, _, err := subnetRequest(t, at(parentVCN), resolution("ocid1.compartment.oc1..other", held(parentVCN, "prod-vcn", refresolve.StateHeld)), nil)
	require.NotNil(t, err, "a resolution of another realization is refused")
	assert.Equal(t, CodeReferences, err.Code)
	// a parent of another schema is no parent of this reference
	other := held(parentVCN, "prod-vcn", refresolve.StateHeld)
	other.ParentSchema = "cic:network:SubnetOracleCloud"
	side, cov, err2 := subnetRequest(t, at(parentVCN), resolution(vcnScope, other), nil)
	require.Nil(t, err2)
	assert.NotContains(t, side, "network_space_ref")
	assert.Equal(t, "unknown", coverageOf(cov, "$.network_space_ref"))
}

// The new operations exist only in version 3: the same documents under version 1 and 2 are refused, a reference needs its parent, an
// invert needs a boolean field and a reference a reference field of that parent.
func TestTheNewOperationsBelongToVersionThreeAndFitOnlyTheirFields(t *testing.T) {
	for name, mut := range map[string]func(string) string{
		"version 2":                  func(s string) string { return strings.Replace(s, "correspondence/3", "correspondence/2", 1) },
		"version 1":                  func(s string) string { return strings.Replace(s, "correspondence/3", "correspondence/1", 1) },
		"a reference without parent": func(s string) string { return strings.Replace(s, `, parent: "cic:network:NetworkSpace"`, "", 1) },
		"a parent on a direct": func(s string) string {
			return strings.Replace(s, "operation: direct}", `operation: direct, parent: "x:y"}`, 1)
		},
	} {
		_, err := objreqmap.ParseCorrespondence([]byte(mut(subnetCorr)))
		require.Error(t, err, name)
	}
	for name, mut := range map[string]func(string) string{
		"an invert of a string field": func(s string) string {
			return strings.Replace(s, "source: cidr_block, target: cidrBlock, operation: direct", "source: cidr_block, target: cidrBlock, operation: invert", 1)
		},
		"a reference of another parent": func(s string) string {
			return strings.Replace(s, "parent: \"cic:network:NetworkSpace\"", "parent: \"cic:network:Other\"", 1)
		},
		"a reference of a field that is none": func(s string) string {
			return strings.Replace(s, "source: cidr_block, target: cidrBlock, operation: direct", "source: cidr_block, target: cidrBlock, operation: reference, parent: \"cic:network:NetworkSpace\"", 1)
		},
	} {
		c, err := objreqmap.ParseCorrespondence([]byte(mut(subnetCorr)))
		require.NoError(t, err, name)
		_, err = objreqmap.Map3([]byte(subnetSch), []byte(subnetProj), c)
		require.Error(t, err, name)
	}
}

// Where the coverage rules do not say that an omission means "not set", an omitted member is unknown, never absent and never a value: the
// polarity of an omitted boolean is not decided by the mapping.
func TestAnOmittedMemberIsUnknownUnderRulesThatDoNotDeclareItUnset(t *testing.T) {
	subnetRulesFn = rules
	defer func() { subnetRulesFn = subnetRules }()
	side, cov, err := subnetRequest(t, `,"cidrBlock":"10.0.1.0/24"`, resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld)), nil)
	require.Nil(t, err)
	assert.NotContains(t, side, "public_access")
	assert.NotContains(t, side, "network_space_ref")
	assert.Equal(t, "unknown", coverageOf(cov, "$.public_access"))
	assert.Equal(t, "unknown", coverageOf(cov, "$.network_space_ref"))
}

// A record of a map that reads no references cannot carry a resolution, and the record of a resolution that was changed afterwards is not
// the record: the links of an old record are unchanged by the new member.
func TestAReferenceResolutionIsLinkedOnlyWhereTheMapReadsReferences(t *testing.T) {
	m, _ := mappedMaterial(t, "")
	request, err := DeriveRequest(m, vcnKind, vcnID)
	require.NoError(t, err)
	m.Request = request
	before, err := NewInput(m, meta)
	require.NoError(t, err)
	assert.Nil(t, before.References, "an input without a resolution has no references link")
	assert.NotContains(t, string(before.Bytes()), "references", "its canonical bytes, and so its digest, are what they were")

	withRefs := m
	withRefs.References = resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld))
	_, err = NewInput(withRefs, meta)
	assert.Equal(t, CodeReferences, code(t, err).Code, "a version 2 map reads no references")
	assert.Equal(t, CodeReferences, code(t, VerifyInput(before, withRefs)).Code)
	broken := m
	broken.References = []byte(`{"kind":"nope"}`)
	assert.Equal(t, CodeReferences, code(t, VerifyInput(before, broken)).Code)
}

const (
	instKind   = "cic:compute:instance"
	instID     = "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaaexample"
	parentSub  = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaparent"
	instSchema = "spec:\n  identity: {namespace: \"cic:compute\", kind: InstanceOracleCloud, version: v0.1.0}\n  config_surface:\n    nodes:\n" +
		"      - {name: subnet_ref, shape_type: scalar, scalar_type: string, semantic_type: cic-reference, reference_target: \"cic:network:Subnet\"}\n" +
		"      - {name: shape, shape_type: scalar, scalar_type: string}\n"
	instCorr = "spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/3\n  source: {schema: \"cic:compute:InstanceOracleCloud\", version: v0.1.0}\n" +
		"  target: {representation: \"oci:core:Instance\", observed_kind: \"cic:compute:instance\"}\n  fields:\n" +
		"    - {source: subnet_ref, target: subnetId, operation: reference, parent: \"cic:network:Subnet\", read: effective_config}\n" +
		"    - {source: shape, target: shape, operation: direct}\n"
	instProj = `{"fields":[{"key":"subnet_ref","provenance":"authored","value":"prod-subnet"},{"key":"shape","provenance":"authored","value":"VM.Standard.E4.Flex"}]}`
)

// A relation the state does not hold is read from the effective configuration the module derived, when the mapping says so and nowhere
// else: a member the module left out is unobserved, one that is not an identifier is unknown, one the resolution holds is the semantic
// reference, and the state's own member of that name is never taken for it.
func TestARelationIsReadFromTheEffectiveConfigurationOnlyWhereTheMappingSaysSo(t *testing.T) {
	c, err := objreqmap.ParseCorrespondence([]byte(instCorr))
	require.NoError(t, err)
	mapped, err := objreqmap.Map3([]byte(instSchema), []byte(instProj), c)
	require.NoError(t, err)
	doc := resolution(vcnScope, refresolve.Entry{ProviderID: parentSub, ParentSchema: "cic:network:Subnet", SemanticRef: "prod-subnet", BindingDigest: sha64,
		BindingOrigin: refresolve.OriginCreated, BindingState: refresolve.StateHeld, EvidenceDigest: sha64})
	refs, perr := parseReferences(doc)
	require.Nil(t, perr)
	for name, c2 := range map[string]struct {
		state, eff string
		coverage   string
		value      string
	}{
		"derived and held":             {``, `"subnetId":"` + parentSub + `"`, "observed", `"prod-subnet"`},
		"derived and not held":         {``, `"subnetId":"ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaanobody"`, "unknown", ""},
		"not derived":                  {``, ``, "unobserved", ""},
		"not an identifier":            {``, `"subnetId":7`, "unknown", ""},
		"the state's member is not it": {`,"subnetId":"` + parentSub + `"`, ``, "unobserved", ""},
	} {
		raw := `{"state":{"id":"` + instID + `","compartmentId":"` + vcnScope + `","shape":"VM.Standard.E4.Flex"` + c2.state + `},"effective_config":{` + c2.eff + `},"provider_metadata":{"resource_id":"` + instID + `"}}`
		acc, aerr := observation.Accept(subnetRulesFn(t), instKind, instID, realization.Context{ScopeID: vcnScope}, observation.Outcome{Result: []byte(raw)})
		require.NoError(t, aerr, name)
		observed, request, derr := derivedRequest(mapped, c, acc, refs, vcnScope)
		require.Nil(t, derr, name)
		var side map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(observed, &side))
		var req struct {
			Observation []objreqmap.Coverage `json:"observation"`
		}
		require.NoError(t, json.Unmarshal(request, &req))
		assert.Equal(t, c2.coverage, coverageOf(req.Observation, "$.subnet_ref"), name)
		if c2.value == "" {
			assert.NotContains(t, side, "subnet_ref", name)
		} else {
			assert.JSONEq(t, c2.value, string(side["subnet_ref"]), name)
		}
	}
}

// A list is mapped under a correspondence of version 3 (and 4) as under version 2: the derived request has the list on the observed side,
// each element covered by itself, and the observed tags the intent does not name are an element of the request, too. Before this, a plan
// with a list had a request under version 2 only, so a subnet with its tags was refused with "a list has no coverage".
func TestAListIsMappedUnderVersionThreeAsUnderVersionTwo(t *testing.T) {
	for _, version := range []string{"3", "4"} {
		t.Run("version "+version, func(t *testing.T) { aListIsMappedUnder(t, version) })
	}
}

// aListIsMappedUnder is the check of that test for one version of the correspondence contract.
func aListIsMappedUnder(t *testing.T, version string) {
	schema := subnetSch + "      - name: tags\n        shape_type: collection\n        collection_variant: list\n        item_fields:\n" +
		"          - {name: key, shape_type: scalar, scalar_type: string, role: key}\n          - {name: value, shape_type: scalar, scalar_type: string}\n"
	corr := strings.Replace(subnetCorr, "cic-provider-correspondence/3", "cic-provider-correspondence/"+version, 1) + "    - {source: tags, target: freeformTags, operation: map-records, require_empty: [definedTags]}\n"
	proj := strings.Replace(subnetProj, `]}`, `,{"key":"tags","provenance":"authored","value":[{"key":"env","value":"prod"}]}]}`, 1)
	c, err := objreqmap.ParseCorrespondence([]byte(corr))
	require.NoError(t, err)
	mapped, err := objreqmap.Map3([]byte(schema), []byte(proj), c)
	require.NoError(t, err)
	refs, perr := parseReferences(resolution(vcnScope, held(parentVCN, "prod-vcn", refresolve.StateHeld)))
	require.Nil(t, perr)
	derive := func(tags, defined string) ([]byte, []objreqmap.Coverage, *Error) {
		state := `{"id":"` + subnetID + `","compartmentId":"` + vcnScope + `","vcnId":"` + parentVCN + `","cidrBlock":"10.0.1.0/24","prohibitPublicIpOnVnic":true,"freeformTags":` + tags + `,"definedTags":` + defined + `}`
		acc, aerr := observation.Accept(subnetRulesFn(t), subnetKind, subnetID, realization.Context{ScopeID: vcnScope},
			observation.Outcome{Result: []byte(`{"state":` + state + `,"effective_config":{},"provider_metadata":{"resource_id":"` + subnetID + `"}}`)})
		require.NoError(t, aerr)
		observed, request, derr := derivedRequest(mapped, c, acc, refs, vcnScope)
		if derr != nil {
			return nil, nil, derr
		}
		var req struct {
			Observation []objreqmap.Coverage `json:"observation"`
		}
		require.NoError(t, json.Unmarshal(request, &req))
		return observed, req.Observation, nil
	}
	observed, cov, derr := derive(`{"env":"prod"}`, `{}`)
	require.Nil(t, derr)
	assert.Contains(t, string(observed), `"tags":[{"key":"env","value":"prod"}]`)
	assert.Equal(t, "observed", coverageOf(cov, `$.tags[{key="env"}].value`))
	assert.Equal(t, "observed", coverageOf(cov, "$.public_access"))
	observed, cov, derr = derive(`{"env":"prod","team":"x"}`, `{}`)
	require.Nil(t, derr)
	assert.Contains(t, string(observed), `"team"`, "a tag the intent does not name is on the observed side")
	assert.Equal(t, "observed", coverageOf(cov, `$.tags[{key="team"}].value`))
	_, _, derr = derive(`{"env":"prod"}`, `{"ns":{"k":"v"}}`)
	require.NotNil(t, derr, "defined tags that are not empty are not silently dropped")
}
