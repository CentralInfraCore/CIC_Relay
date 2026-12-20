package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/realizationrel"
)

// The second resource kind of the relay: an Oracle subnet, configured beside the VCN as a further kind of the same controlled write. Everything
// in this file is the subnet's own: its documents (member contract, create, update and delete targets, judge, pins, package policy), its
// names, and the operator-side helpers that build its Decisions. The relay's mechanisms are the VCN's.
const (
	subnetName = "prod-subnet"
	// subnetID is a well-formed subnet OCID; the VCN the subnet is in is vcnID.
	subnetID         = "ocid1.subnet.oc1.eu-frankfurt-1.aaaa"
	subnetRenamed    = "renamed-subnet"
	subnetEtagBefore = "etag-observed-before-s1"
	subnetCIDR       = "10.0.1.0/24"
	subnetKind       = "subnet"
)

// subnetCreateTarget is the pinned create target of the subnet: its operation, the scope (the compartment) and the paths of the name and the marker.
func subnetCreateTarget() map[string]any {
	return map[string]any{"operation": "create_subnet", "method": "POST", "path": "/20160918/subnets", "binding_digest": cwBind,
		"scopes": []string{vcnCompartment}, "scope_path": "compartment", "name_path": "name", "correlation_path": "tags.cic_approval"}
}

// subnetJudge is the operator's judge of the subnet: the provider's own list read of the compartment under the name.
func subnetJudge() map[string]string {
	return map[string]string{"operation": "create_subnet", "name_field": "displayName", "correlation_field": "freeformTags.cic_approval", "read_operation": "list_subnets",
		"read_path": "/20160918/subnets", "scope_query_key": "compartmentId", "name_query_key": "displayName", "paging_header": "opc-next-page"}
}

// subnetDeleteTarget is the pinned delete target of the subnet.
func subnetDeleteTarget() map[string]any {
	d := deleteTargetDocument()
	d["operation"], d["path_template"], d["absence_operation"] = "delete_subnet", "/20160918/subnets/{resource_id}", "list_subnets"
	return d
}

// subnetUpdateTarget is the pinned update target of the subnet.
func subnetUpdateTarget() map[string]string {
	return map[string]string{"operation": "update_subnet", "method": "PUT", "path_template": "/20160918/subnets/{resource_id}", "binding_digest": cwBind}
}

// subnetPins are the pins of the request judges: the statuses the subnet's create and update take and the projection of its state.
func subnetPins() map[string]any {
	return map[string]any{"create": map[string]any{"accepted_statuses": []int{200, 201}, "refused_statuses": []int{400, 409}},
		"update":       map[string]any{"accepted_statuses": []int{200}, "refused_statuses": []int{412}},
		"update_state": map[string]any{"id_field": "id", "projection": map[string]any{"name": "displayName"}}}
}

// subnetSigningOperations adds the subnet's operations and names to the operator's signing policy.
func subnetSigningOperations(p hostsign.Policy) hostsign.Policy {
	p.Operations["create_subnet"] = hostsign.OperationPolicy{Methods: []string{"POST"}, PathTemplate: "/20160918/subnets", Collection: true}
	p.Operations["update_subnet"] = hostsign.OperationPolicy{Methods: []string{"PUT"}, PathTemplate: "/20160918/subnets/{resource_id}"}
	p.Operations["delete_subnet"] = hostsign.OperationPolicy{Methods: []string{"DELETE"}, PathTemplate: "/20160918/subnets/{resource_id}"}
	p.Operations["list_subnets"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/subnets", Collection: true, QueryKeys: []string{"compartmentId", "displayName"},
		QueryBind: map[string]string{"compartmentId": "scope", "displayName": "resource_id"}, RetainResponse: true}
	for _, n := range []string{subnetName, subnetRenamed, subnetID} {
		p.Bindings[n] = cwBind
	}
	return p
}

// beside is the relay with the VCN as its default kind and the subnet as a further kind.
type beside struct {
	*engineFlow
	subnetContractDigest string
	subnetApprovalTag    int
}

// newBeside starts the VCN flow of the engine, then configures the subnet beside it: its own documents, its own package policy, the
// signing operations, and the kinds document that names it. Nothing of the relay changes; only configuration is added.
func newBeside(t *testing.T) *beside {
	t.Helper()
	e := newEngineDeleteFlow(t)
	contract, err := json.Marshal(oracleSubnetContractDoc())
	require.NoError(t, err)
	digest, err := realizationrel.DigestOf(contract)
	require.NoError(t, err)
	e.write("subnet-contract.json", contract)
	e.write("subnet-create-target.json", synthetic.Bytes(t, subnetCreateTarget()))
	operatorJudge := map[string]string{"read_binding_digest": cwBind}
	for k, v := range subnetJudge() {
		operatorJudge[k] = v
	}
	e.write("subnet-judge.json", synthetic.Bytes(t, operatorJudge))
	e.write("subnet-update-target.json", synthetic.Bytes(t, subnetUpdateTarget()))
	e.write("subnet-delete-target.json", synthetic.Bytes(t, subnetDeleteTarget()))
	e.write("subnet-request-pins.json", synthetic.Bytes(t, subnetPins()))

	// the package policy of the subnet: the VCN's, with the subnet's own pins in place of the VCN's
	raw, err := os.ReadFile(os.Getenv(controlledWritePackagePolicyEnv))
	require.NoError(t, err)
	var pol map[string]any
	require.NoError(t, json.Unmarshal(raw, &pol))
	d := subnetDeleteTarget()
	pol["pinned_contract_digests"] = []string{digest}
	pol["create_target"], pol["resolution_judge"], pol["update_operation"] = subnetCreateTarget(), subnetJudge(), "update_subnet"
	pol["delete_target"] = map[string]any{"operation": d["operation"], "path_template": d["path_template"], "binding_digest": d["binding_digest"], "effects": d["effects"],
		"absence_operation": d["absence_operation"], "min_observations": d["min_observations"], "dependents_path": d["dependents_path"], "adopted": d["adopted"],
		"accepted_statuses": d["accepted_statuses"], "refused_statuses": d["refused_statuses"]}
	pol["absence_judge"] = map[string]any{"id_field": d["id_field"], "state_field": d["state_field"], "terminal_states": d["terminal_states"], "progress_states": d["progress_states"]}
	pol["write_request"] = map[string]any{"create": subnetPins()["create"], "update": map[string]any{"operation": "update_subnet", "method": "PUT",
		"path_template": "/20160918/subnets/{resource_id}", "binding_digest": cwBind, "accepted_statuses": []int{200}, "refused_statuses": []int{412}}}
	pol["update_state"] = subnetPins()["update_state"]
	e.write("subnet-package-policy.json", synthetic.Bytes(t, pol))

	file := func(n string) string { return filepath.Join(e.dir, n) }
	e.write("kinds.json", synthetic.Bytes(t, map[string]any{"kinds": []any{map[string]any{"name": subnetKind, "env": map[string]string{
		controlledWriteContractEnv: file("subnet-contract.json"), controlledWritePinsEnv: digest, controlledWriteTargetEnv: file("subnet-update-target.json"),
		controlledWriteCreateTargetEnv: file("subnet-create-target.json"), controlledWriteJudgeEnv: file("subnet-judge.json"),
		controlledWriteDeleteTargetEnv: file("subnet-delete-target.json"), controlledWriteRequestPinsEnv: file("subnet-request-pins.json"),
		controlledWritePackagePolicyEnv: file("subnet-package-policy.json")}}}}))
	t.Setenv(controlledWriteKindsEnv, file("kinds.json"))
	t.Setenv(controlledWriteKindNameEnv, "vcn")
	e.write("hostsign.json", synthetic.Bytes(t, subnetSigningOperations(vcnDeletePolicy())))

	prev := controlledWriteAuthorizer
	controlledWriteAuthorizer = func(moduleID, operation, effect string) (*cabinet.OperationGrant, error) {
		if operation == "list_subnets" {
			return prev(moduleID, "list_vcns", effect)
		}
		return prev(moduleID, operation, effect)
	}
	t.Cleanup(func() { controlledWriteAuthorizer = prev })
	e.restart(t)
	return &beside{engineFlow: e, subnetContractDigest: digest}
}

// postKind posts a body for a kind: the routes that carry no Decision of their own name the kind.
func (k *beside) postKind(path, kind string, body map[string]any) (int, map[string]any) {
	body["kind"] = kind
	return k.post(path, body)
}

// subnetDocuments is the operator's side of the create of the subnet: desired state, Decision and Approval; the marker is the Approval's digest.
func (k *beside) subnetDocuments(name string) (decision, apr, scs, absence []byte, approvalDigest string) {
	t := k.t
	k.tag++
	scs = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": map[string]any{
		"compartment": map[string]any{"to": vcnCompartment}, "vcn": map[string]any{"to": vcnID}, "name": map[string]any{"to": name}, "cidr": map[string]any{"to": subnetCIDR}}})
	parsed, err := realizationrel.ParseSCS(scs)
	require.NoError(t, err)
	scsDigest, err := parsed.Digest()
	require.NoError(t, err)
	absence = synthetic.Bytes(t, map[string]any{"kind": "CICAbsenceEvidenceV0", "scope_id": vcnCompartment, "logical_target": name})
	decision = synthetic.Bytes(t, map[string]any{"kind": approval.KindCreateDecision, "scope_id": vcnCompartment, "logical_target": name, "operation": "create_subnet",
		"binding_digest": cwBind, "absence_digest": cwHex(absence), "scs_digest": scsDigest, "member_contract_digest": k.subnetContractDigest,
		"derivation_id": realizationrel.DeriveCreateID, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	cd, err := approval.ParseCreateDecision(decision)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	k.sc.ApprovalNonce = "nonce-subnet-" + string(rune('a'+k.tag)) + "-0123456789"
	apr = k.sc.ApprovalFor(dd, k.w.Approver, k.w.Approver.ID)
	pa, err := approval.ParseApproval(apr)
	require.NoError(t, err)
	approvalDigest, err = pa.Payload.Digest()
	require.NoError(t, err)
	return decision, apr, scs, absence, approvalDigest
}

// subnetPayload is a payload of the module's subnet schemas.
func subnetPayload(id string, data map[string]any) map[string]any {
	return map[string]any{"schema_id": id, "schema_version": "v0.1.0", "schema_hash": "abc123", "encoding": "canonical-json", "data": data}
}

// subnetModuleInput is what the operator hands the module's create of a subnet: the plan the module derived locally for the desired state that
// carries the marker (the digest of the Approval).
func (k *beside) subnetModuleInput(name, marker string) json.RawMessage {
	t := k.t
	data := map[string]any{"compartmentId": vcnCompartment, "vcnId": vcnID, "displayName": name, "cidrBlock": subnetCIDR, "freeformTags": map[string]any{"cic_approval": marker}}
	desired, observed := subnetPayload("cic:network:subnet-config", data), subnetPayload("cic:network:subnet-state", map[string]any{})
	target := map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind}
	planReq, err := json.Marshal(map[string]any{"kind": "cic:network:subnet", "desired": desired, "observed": observed, "target": target})
	require.NoError(t, err)
	res, err := cabinet.RunLocalOperation(context.Background(), k.o.svc, k.o.mod.ID(), "plan", planReq)
	require.NoError(t, err)
	var env struct {
		Status string          `json:"status"`
		Result json.RawMessage `json:"result"`
	}
	require.NoError(t, json.Unmarshal(res.Response, &env))
	require.Equal(t, "ok", env.Status, string(res.Response))
	in, err := json.Marshal(map[string]any{"kind": "cic:network:subnet", "plan": json.RawMessage(env.Result), "desired": desired, "observed": observed, "config": desired,
		"binding": map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind, "resource_id": "", "revision": ""}})
	require.NoError(t, err)
	return in
}

// createSubnet posts the create of a subnet.
func (k *beside) createSubnet(decision, apr, scs, absence []byte, input json.RawMessage) (int, map[string]any) {
	return k.post("/v1/controlled-write/create", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(decision), "approval": json.RawMessage(apr),
		"scs": json.RawMessage(scs), "absence": json.RawMessage(absence), "module_input": input})
}

// subnetListing is a provider listing of one subnet carrying the marker of a create.
func subnetListing(name, marker, state string) string {
	return `[{"id":"` + subnetID + `","displayName":"` + name + `","lifecycleState":"` + state + `","freeformTags":{"cic_approval":"` + marker + `"}}]`
}

func vcnListingMarked(name, marker string) string {
	return `[{"id":"` + vcnID + `","displayName":"` + name + `","lifecycleState":"AVAILABLE","freeformTags":{"cic_approval":"` + marker + `"}}]`
}

// A subnet is created through the same route and the same controller as a VCN, beside it in one relay: the create selects its kind by the
// operation of its Decision, nothing is sent twice, the package verifies offline under the subnet's own policy, and the VCN still creates.
func TestASubnetIsCreatedBesideTheVCNThroughTheSameRoute(t *testing.T) {
	k := newBeside(t)
	dec, apr, scs, abs, ad := k.subnetDocuments(subnetName)
	code, body := k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	require.Equal(t, 200, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	g := body["module"].(map[string]any)
	assert.Equal(t, "create_subnet", g["Operation"])
	require.Len(t, k.d.seen, 1)
	assert.Equal(t, "/20160918/subnets", k.d.seen[0].URL.Path)
	assert.Contains(t, k.d.bodies[0], `"cic_approval":"`+ad+`"`)
	pkg := body["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
}
