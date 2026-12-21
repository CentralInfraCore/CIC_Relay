package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/approval"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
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
	// instanceContractDigest is the digest of the compute instance contract when newWithInstance configured it.
	instanceContractDigest string
	// vcnRef and subnetRef, when set, are what the desired state of a subnet and of an instance carries in place of the parent's provider
	// identifier: a reference to the parent's logical target, which the host resolves from the ledger.
	vcnRef, subnetRef string
	// vcnIn and subnetIn are the identifiers the operator builds the module's plan on, as the host's references route answered them.
	vcnIn, subnetIn string
	// subnetMut, when set, changes the desired state of the next subnet documents before they are signed.
	subnetMut func(changes map[string]any)
	// lastAdoptionPkg is the directory of the package of the latest adoption.
	lastAdoptionPkg string
}

// parentOr is the value the desired state carries for a parent: its reference when one is set, else the identifier.
func parentOr(ref, id string) string {
	if ref != "" {
		return ref
	}
	return id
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
	changes := map[string]any{
		"compartment": map[string]any{"to": vcnCompartment}, "vcn": map[string]any{"to": parentOr(k.vcnRef, vcnID)}, "name": map[string]any{"to": name}, "cidr": map[string]any{"to": subnetCIDR}}
	if k.subnetMut != nil {
		k.subnetMut(changes)
	}
	scs = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "preserve": map[string]any{}, "changes": changes})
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
	data := map[string]any{"compartmentId": vcnCompartment, "vcnId": parentOr(k.vcnIn, vcnID), "displayName": name, "cidrBlock": subnetCIDR, "freeformTags": map[string]any{"cic_approval": marker}}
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

// subnetPolicy is the policy the subnet's packages verify under: its own, not the VCN's.
func subnetPolicy() *m5evidence.Policy { return writeKinds.byName[subnetKind].files.policy }

// subnetBefore is the observed projection of the subnet before a write: the state the operator observed and the Decision binds.
func subnetBefore(name, marker string) map[string]any {
	return map[string]any{"compartment": vcnCompartment, "vcn": vcnID, "name": name, "cidr": subnetCIDR, "tags.cic_approval": marker}
}

// subnetDeleteDocs builds the delete Decision of the subnet bound by an origin ("create" with the create's Approval as its evidence, or
// "adopted" with the adoption's), its Approval, and the observed state.
func (k *beside) subnetDeleteDocs(origin, evidence, name string) deleteDocs {
	t := k.t
	k.tag++
	obs := subnetBefore(name, evidence)
	obs["dependents"] = []any{}
	d := deleteDocs{observed: synthetic.Bytes(t, obs)}
	po, err := realizationrel.ParseObserved(d.observed)
	require.NoError(t, err)
	od, err := realizationrel.ObservedDigest(po)
	require.NoError(t, err)
	d.decision = synthetic.Bytes(t, map[string]any{"kind": approval.KindDeleteDecision, "scope_id": vcnCompartment, "logical_target": name, "operation": "delete_subnet",
		"resource_id": subnetID, "binding_digest": cwBind, "observe_digest": od, "etag": subnetEtagBefore, "member_contract_digest": k.subnetContractDigest,
		"derivation_id": realizationrel.DeriveDeleteID, "binding_origin": origin, "binding_evidence": evidence, "declared_effects": []any{},
		"absence_operation": "list_subnets", "min_observations": 1, "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	pd, err := approval.ParseDeleteDecision(d.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	k.sc.ApprovalNonce = "nonce-subnet-del-" + string(rune('a'+k.tag)) + "-0123456789"
	d.approval = k.sc.ApprovalFor(dd, k.w.Approver, k.w.Approver.ID)
	pa, err := approval.ParseApproval(d.approval)
	require.NoError(t, err)
	d.approvalDigest, err = pa.Payload.Digest()
	require.NoError(t, err)
	return d
}

// subnetDeleteInput is what the operator hands the module's delete of the subnet.
func subnetDeleteInput(t *testing.T) json.RawMessage {
	in, err := json.Marshal(map[string]any{"kind": "cic:network:subnet", "binding": map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID,
		"binding_digest": sendBind, "resource_id": subnetID, "revision": subnetEtagBefore}})
	require.NoError(t, err)
	return in
}

// deleteSubnet posts the delete of a subnet.
func (k *beside) deleteSubnet(d deleteDocs) (int, map[string]any) {
	return k.post("/v1/controlled-write/delete", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "module_input": subnetDeleteInput(k.t)})
}

// closeSubnet observes the absence of the deleted subnet and closes the delete on it, and returns the package of the closing.
func (k *beside) closeSubnet(d deleteDocs) map[string]any {
	t := k.t
	k.d.list = `[]`
	code, o := k.postKind("/v1/controlled-write/absence", subnetKind, map[string]any{"module_id": k.o.mod.ID(), "approval_digest": d.approvalDigest, "previous": []string{}})
	require.Equal(t, 200, code, "%v", o)
	ev, err := base64.StdEncoding.DecodeString(o["evidence_base64"].(string))
	require.NoError(t, err)
	body := k.closing(t, d, ev, o["evidence_base64"].(string), nil)
	body["kind"] = subnetKind
	code, out := k.post("/v1/controlled-write/close", body)
	require.Equal(t, 200, code, "%v", out)
	return out["package"].(map[string]any)
}

// observeSubnet reads the listing under a name through the host and returns the evidence.
func (k *beside) observeSubnet(name string) (string, []byte) {
	code, obs := k.postKind("/v1/controlled-write/observe", subnetKind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": name})
	require.Equal(k.t, 200, code, "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(k.t, err)
	return b64, ev
}

// A subnet goes through the whole life the VCN does, on the same route and controller: created, its object identity bound from the host's
// own read (after the provider renamed it), the same object refused to another binding, the delete that names the create, the closing on the
// verified absence, the name and the object free again, and the offline verification of every package under the subnet's own policy.
func TestASubnetRunsItsWholeLifeBesideTheVCN(t *testing.T) {
	k := newBeside(t)
	dec, apr, scs, abs, ad := k.subnetDocuments(subnetName)
	code, body := k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	require.Equal(t, 200, code, "%v", body)
	createPkg := body["package"].(map[string]any)["path"].(string)
	res, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(createPkg), *subnetPolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, m5evidence.VerifyCreate(os.DirFS(createPkg), *writeKinds.byName["vcn"].files.policy).Accepted, "a subnet package is not a VCN package: the VCN's pins refuse it")

	// the provider renamed it; the host's read of the new name shows the object by the marker, and only that binds it
	k.d.list = subnetListing(subnetRenamed, ad, "AVAILABLE")
	b64, ev := k.observeSubnet(subnetRenamed)
	code, out := k.postKind("/v1/controlled-write/bind-created", subnetKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, 200, code, "%v", out)
	assert.Equal(t, controlledwrite.ObjectKey(subnetID), out["object"])
	bindPkg := out["package"].(map[string]any)["path"].(string)
	bres, _ := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(bindPkg), *subnetPolicy())
	require.True(t, bres.Accepted, "%s: %s (after %v)", bres.Code, bres.Detail, bres.Checks)

	// held across a restart: the same object is not bound twice, nor adopted under either name
	k.restart(t)
	code, out = k.postKind("/v1/controlled-write/bind-created", subnetKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	assert.NotEqual(t, 200, code, "%v", out)
	for _, name := range []string{subnetName, subnetRenamed} {
		adopt, _ := k.subnetAdoptBody(subnetID, ev, b64, name)
		code, out = k.post("/v1/controlled-write/adopt", adopt)
		assert.NotEqual(t, 200, code, "the bound object is not adopted as %s: %v", name, out)
	}

	// the delete that names the create, closed on the host's own read of the absence
	k.d.writeStatus = 202
	d := k.subnetDeleteDocs(approval.OriginCreate, ad, subnetName)
	code, out = k.deleteSubnet(d)
	require.Equal(t, 200, code, "%v", out)
	assert.Equal(t, "REQUESTED", out["state"])
	assert.Equal(t, "DELETE", k.d.seen[len(k.d.seen)-1].Method)
	assert.Equal(t, "/20160918/subnets/"+subnetID, k.d.seen[len(k.d.seen)-1].URL.Path)
	pk := k.closeSubnet(d)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk["path"].(string)), *subnetPolicy())
	require.True(t, dres.Accepted, "%s: %s (after %v)", dres.Code, dres.Detail, dres.Checks)

	// the name and the object are free: the same subnet is created again under the same name and bound again
	dec, apr, scs, abs, ad2 := k.subnetDocuments(subnetName)
	k.d.writeStatus = 0
	code, body = k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad2))
	require.Equal(t, 200, code, "%v", body)
	k.d.list = subnetListing(subnetName, ad2, "AVAILABLE")
	b64, _ = k.observeSubnet(subnetName)
	code, out = k.postKind("/v1/controlled-write/bind-created", subnetKind, map[string]any{"create_approval_digest": ad2, "evidence_base64": b64})
	assert.Equal(t, 200, code, "the object the delete released is bound again: %v", out)
}

// subnetAdoptBody builds the adoption of a subnet object on the evidence it names.
func (k *beside) subnetAdoptBody(resource string, ev []byte, evB64, name string) (map[string]any, string) {
	t := k.t
	raw := synthetic.Bytes(t, map[string]any{"kind": approval.KindAdoptDecision, "operation": "create_subnet", "binding_digest": cwBind, "scope_id": vcnCompartment, "logical_target": name,
		"resource_id": resource, "evidence_digest": "sha256:" + sha(ev), "not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	d, err := approval.ParseAdopt(raw)
	require.NoError(t, err)
	dg, err := d.Digest()
	require.NoError(t, err)
	k.tag++
	k.sc.ApprovalNonce = "nonce-subnet-adopt-" + string(rune('a'+k.tag)) + "-0123456789"
	ap := k.sc.ApprovalFor(dg, k.w.Approver, k.w.Approver.ID)
	pa, err := approval.ParseApproval(ap)
	require.NoError(t, err)
	ad, err := pa.Payload.Digest()
	require.NoError(t, err)
	return map[string]any{"decision": json.RawMessage(raw), "approval": json.RawMessage(ap), "evidence_base64": evB64}, ad
}

// A subnet create whose answer the controller lost is UNCERTAIN; it is resolved from the host's own listing by the marker (and not from the
// request's record), after a restart; the same object binding then holds, and the subnet's resolution package verifies offline.
func TestAnUncertainSubnetCreateIsResolvedBoundAndDeleted(t *testing.T) {
	k := newBeside(t)
	dec, apr, scs, abs, ad := k.subnetDocuments(subnetName)
	k.d.writeStatus = 201
	losingTheAnswers(t)
	k.restart(t)
	code, body := k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	require.Equal(t, 202, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	cd, err := approval.ParseCreateDecision(dec)
	require.NoError(t, err)
	dd, err := cd.Digest()
	require.NoError(t, err)
	target := cd.TargetString()
	controlledWriteSenderTap = nil
	k.restart(t)
	assert.Equal(t, string(approvalledger.StateUncertain), k.ledgerState(ad))

	// not bound while unresolved; the name stays closed to another create
	k.d.list = subnetListing(subnetName, ad, "AVAILABLE")
	b64, ev := k.observeSubnet(subnetName)
	code, out := k.postKind("/v1/controlled-write/bind-created", subnetKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	assert.NotEqual(t, 200, code, "%v", out)
	dec2, apr2, scs2, abs2, ad2 := k.subnetDocuments(subnetName)
	code, _ = k.createSubnet(dec2, apr2, scs2, abs2, k.subnetModuleInput(subnetName, ad2))
	assert.NotEqual(t, 200, code, "an UNCERTAIN create closes its name")

	code, out = k.post("/v1/controlled-write/resolve", k.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "s"))
	require.Equal(t, 200, code, "%v", out)
	rpkg := out["package"].(map[string]any)
	require.Equal(t, true, rpkg["written"], "%v", rpkg)
	rres, _ := m5evidence.VerifyFacts(m5evidence.KindResolution, os.DirFS(rpkg["path"].(string)), *subnetPolicy())
	assert.True(t, rres.Accepted, "%s: %s (after %v)", rres.Code, rres.Detail, rres.Checks)

	code, out = k.postKind("/v1/controlled-write/bind-created", subnetKind, map[string]any{"create_approval_digest": ad, "evidence_base64": b64})
	require.Equal(t, 200, code, "%v", out)
	bres, _ := m5evidence.VerifyFacts(m5evidence.KindBinding, os.DirFS(out["package"].(map[string]any)["path"].(string)), *subnetPolicy())
	require.True(t, bres.Accepted, "%s: %s (after %v)", bres.Code, bres.Detail, bres.Checks)
	k.restart(t)
	adopt, _ := k.subnetAdoptBody(subnetID, ev, b64, subnetRenamed)
	code, _ = k.post("/v1/controlled-write/adopt", adopt)
	assert.NotEqual(t, 200, code, "the resolved create's object is not adopted under another name")

	k.d.writeStatus = 202
	d := k.subnetDeleteDocs(approval.OriginCreate, ad, subnetName)
	code, out = k.deleteSubnet(d)
	require.Equal(t, 200, code, "%v", out)
	pk := k.closeSubnet(d)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk["path"].(string)), *subnetPolicy())
	assert.True(t, dres.Accepted, "%s: %s (after %v)", dres.Code, dres.Detail, dres.Checks)
}

// An object that already exists is taken into management by an authorised adoption, not by a write; the delete that ends it names the adoption,
// and after it the object is free to be adopted again. The adoption's package verifies offline under the subnet's policy.
func TestAnExistingSubnetIsAdoptedAndDeletedBesideTheVCN(t *testing.T) {
	k := newBeside(t)
	k.d.list = subnetListing(subnetName, "sha256:"+strings.Repeat("9", 64), "AVAILABLE")
	code, obs := k.postKind("/v1/controlled-write/adopt-observe", subnetKind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": subnetName, "resource_id": subnetID})
	require.Equal(t, 200, code, "%v", obs)
	require.Equal(t, true, obs["shown"], "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	body, ad := k.subnetAdoptBody(subnetID, ev, b64, subnetName)
	sent := len(k.d.seen)
	code, out := k.post("/v1/controlled-write/adopt", body)
	require.Equal(t, 200, code, "%v", out)
	assert.Len(t, k.d.seen, sent, "an adoption sends nothing")
	apkg := out["package"].(map[string]any)
	ares, _ := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(apkg["path"].(string)), *subnetPolicy())
	require.True(t, ares.Accepted, "%s: %s (after %v)", ares.Code, ares.Detail, ares.Checks)
	// held: the same object again, a create of the name
	again, _ := k.subnetAdoptBody(subnetID, ev, b64, subnetName)
	code, _ = k.post("/v1/controlled-write/adopt", again)
	assert.NotEqual(t, 200, code)
	dec, apr, scs, abs, ad2 := k.subnetDocuments(subnetName)
	code, _ = k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad2))
	assert.NotEqual(t, 200, code, "an adopted name is not created")

	k.d.writeStatus = 202
	d := k.subnetDeleteDocs(approval.OriginAdopted, ad, subnetName)
	code, out = k.deleteSubnet(d)
	require.Equal(t, 200, code, "%v", out)
	pk := k.closeSubnet(d)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk["path"].(string)), *subnetPolicy())
	require.True(t, dres.Accepted, "%s: %s (after %v)", dres.Code, dres.Detail, dres.Checks)
	k.d.list = subnetListing(subnetName, "sha256:"+strings.Repeat("9", 64), "AVAILABLE")
	_, obs = k.postKind("/v1/controlled-write/adopt-observe", subnetKind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": subnetName, "resource_id": subnetID})
	b64 = obs["evidence_base64"].(string)
	ev, _ = base64.StdEncoding.DecodeString(b64)
	body, _ = k.subnetAdoptBody(subnetID, ev, b64, subnetName)
	code, out = k.post("/v1/controlled-write/adopt", body)
	assert.Equal(t, 200, code, "the delete released the object: %v", out)
}

// subnetUpdate builds the update of the subnet's name against the state the operator observed, and the module's input for it.
func (k *beside) subnetUpdate(to string) (docs updateDocs, input json.RawMessage) {
	t := k.t
	k.tag++
	docs.observed = synthetic.Bytes(t, subnetBefore(subnetName, "sha256:"+strings.Repeat("c", 64)))
	docs.scs = synthetic.Bytes(t, map[string]any{"kind": realizationrel.KindSCS, "changes": map[string]any{"name": map[string]any{"from": subnetName, "to": to}},
		"preserve": map[string]any{"compartment": vcnCompartment, "vcn": vcnID, "cidr": subnetCIDR}})
	scs, err := realizationrel.ParseSCS(docs.scs)
	require.NoError(t, err)
	scsDigest, err := scs.Digest()
	require.NoError(t, err)
	obs, err := realizationrel.ParseObserved(docs.observed)
	require.NoError(t, err)
	obsDigest, err := realizationrel.ObservedDigest(obs)
	require.NoError(t, err)
	docs.decision = synthetic.Bytes(t, map[string]any{"kind": approval.KindDecision, "scs_digest": scsDigest, "observe_digest": obsDigest, "etag": subnetEtagBefore,
		"target":                 map[string]any{"operation": "update_subnet", "resource_id": subnetID, "binding_digest": cwBind},
		"member_contract_digest": k.subnetContractDigest, "derivation_id": realizationrel.DerivationID,
		"not_before": "2026-12-12T10:00:00Z", "not_after": "2026-12-12T12:00:00Z", "bundle_version": k.w.Current.Version})
	pd, err := approval.ParseDecision(docs.decision)
	require.NoError(t, err)
	dd, err := pd.Digest()
	require.NoError(t, err)
	k.sc.ApprovalNonce = "nonce-subnet-upd-" + string(rune('a'+k.tag)) + "-0123456789"
	docs.approval = k.sc.ApprovalFor(dd, k.w.Approver, k.w.Approver.ID)

	desired := subnetPayload("cic:network:subnet-config", map[string]any{"displayName": to})
	observed := subnetPayload("cic:network:subnet-state", map[string]any{"displayName": subnetName})
	target := map[string]any{"host": sendHost, "base_path": "/20160918", "key_id": vcnKeyID, "binding_digest": sendBind, "resource_id": subnetID, "revision": subnetEtagBefore}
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
	input, err = json.Marshal(map[string]any{"kind": "cic:network:subnet", "plan": json.RawMessage(env.Result), "desired": desired, "observed": observed, "config": desired, "binding": target})
	require.NoError(t, err)
	return docs, input
}

// An update of a subnet goes through the same execute route: the request is the module's, conditional on the etag the Decision names, a
// body of the changed field only; the state after it, read by the operator, closes the evidence, and the package verifies under the subnet's policy.
func TestASubnetIsUpdatedBesideTheVCN(t *testing.T) {
	k := newBeside(t)
	docs, input := k.subnetUpdate(subnetRenamed)
	code, body := k.post("/v1/controlled-write/execute", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(docs.decision), "approval": json.RawMessage(docs.approval),
		"scs": json.RawMessage(docs.scs), "observed": json.RawMessage(docs.observed), "module_input": input})
	require.Equal(t, 200, code, "%v", body)
	assert.Equal(t, "COMPLETED", body["state"])
	rec := body["record"].(map[string]any)
	assert.Equal(t, subnetEtagBefore, rec["if_match"])
	assert.Equal(t, "/20160918/subnets/"+subnetID, rec["path"])
	assert.Equal(t, "update_subnet", body["module"].(map[string]any)["Operation"])
	assert.JSONEq(t, `{"displayName":"renamed-subnet"}`, k.d.bodies[len(k.d.bodies)-1])
	// the state after the write is the host's own read of the object, not the operator's word that it looks as asked. This synthetic relay's
	// observe policy names the VCN's path only, so the host has no read to stand on here: the package is refused. The positive path of this kind's
	// update package is measured on the live relay (measure/kind-recovery.sh, three-objects.sh), whose observe operation covers every kind.
	after := subnetBefore(subnetRenamed, "sha256:"+strings.Repeat("c", 64))
	code, ev := k.postKind("/v1/controlled-write/update-evidence", subnetKind, map[string]any{"approval_digest": rec["approval_digest"], "observed_after": after, "etag_after": "etag-after-1"})
	assert.Equal(t, 422, code, "%v", ev)
	assert.Equal(t, "OBSERVED_AFTER_NOT_HOST_READ", errCodeOf(ev))
	// a VCN update Decision offered with the subnet's module input is refused before anything is sent
	sent := len(k.d.seen)
	code, _ = k.post("/v1/controlled-write/execute", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(docs.decision), "approval": json.RawMessage(docs.approval),
		"scs": json.RawMessage(docs.scs), "observed": json.RawMessage(docs.observed), "module_input": k.vcnUpdateInput(t)})
	assert.NotEqual(t, 200, code)
	assert.Len(t, k.d.seen, sent)
}

// vcnUpdateInput is the module input of a VCN update, for the cross-kind refusal.
func (k *beside) vcnUpdateInput(t *testing.T) json.RawMessage {
	return k.vcnFlow.updateInput(t, vcnRenamed)
}

// errCodeOf is the code of an error answer of a route.
func errCodeOf(body map[string]any) string {
	e, _ := body["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// The VCN and the subnet run in one relay, interleaved, and the relay keeps them apart: each takes the target of its own operation, a name or
// a module input of the other kind is refused in every pairing before anything is sent, a route that carries no Decision must name its kind,
// and a package of one kind does not verify under the pins of the other. The two kinds may use the same logical name.
func TestTheVCNAndTheSubnetRunTogetherAndAreNotMixedUp(t *testing.T) {
	k := newBeside(t)
	// both created in turn, under one logical name: the realization namespace is the scope and the kind's operation, not the name alone
	k.documents()
	code, body := k.create(t, k.moduleInput(t, k.approval))
	require.Equal(t, 200, code, "%v", body)
	vcnAd, vcnPkg := k.approval, body["package"].(map[string]any)["path"].(string)
	dec, apr, scs, abs, subAd := k.subnetDocuments(subnetName)
	code, body = k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, subAd))
	require.Equal(t, 200, code, "%v", body)
	subPkg := body["package"].(map[string]any)["path"].(string)
	assert.Equal(t, "/20160918/vcns", k.d.seen[0].URL.Path)
	assert.Equal(t, "/20160918/subnets", k.d.seen[1].URL.Path)

	// each package verifies under its own kind's pins and under no other's
	vcnPol, subPol := writeKinds.byName["vcn"].files.policy, writeKinds.byName[subnetKind].files.policy
	assert.True(t, m5evidence.VerifyCreate(os.DirFS(vcnPkg), *vcnPol).Accepted)
	assert.True(t, m5evidence.VerifyCreate(os.DirFS(subPkg), *subPol).Accepted)
	assert.False(t, m5evidence.VerifyCreate(os.DirFS(vcnPkg), *subPol).Accepted)
	assert.False(t, m5evidence.VerifyCreate(os.DirFS(subPkg), *vcnPol).Accepted)

	// a name of the other kind, or an operation the kind does not pin, is refused with a closed code and nothing is sent
	sent := len(k.d.seen)
	refused := func(what, route string, body map[string]any, want string) {
		t.Helper()
		code, out := k.post("/v1/controlled-write/"+route, body)
		assert.Equal(t, 422, code, "%s: %v", what, out)
		assert.Equal(t, want, errCodeOf(out), what)
		assert.Len(t, k.d.seen, sent, what)
	}
	refused("a subnet Decision named for the VCN", "create", map[string]any{"kind": "vcn", "decision": json.RawMessage(dec)}, "KIND_MISMATCH")
	k.documents()
	refused("a VCN Decision named for the subnet", "create", map[string]any{"kind": subnetKind, "decision": json.RawMessage(k.decRaw)}, "KIND_MISMATCH")
	refused("an unknown kind", "create", map[string]any{"kind": "volume", "decision": json.RawMessage(dec)}, "UNKNOWN_KIND")
	refused("no kind on a digest-only route", "absence", map[string]any{"approval_digest": subAd}, "KIND_REQUIRED")
	// the binding of an object takes its kind from the create's own operation on the ledger: no name is needed, and the name that is given must agree
	code, out := k.post("/v1/controlled-write/bind-created", map[string]any{"create_approval_digest": subAd})
	assert.Equal(t, 400, code, "the kind is found; only the evidence is missing: %v", out)
	refused("the VCN named for the subnet's create on the binding of its object", "bind-created", map[string]any{"kind": "vcn", "create_approval_digest": subAd}, "KIND_MISMATCH")
	refused("the subnet named for the VCN's create on the binding of its object", "bind-created", map[string]any{"kind": subnetKind, "create_approval_digest": vcnAd}, "KIND_MISMATCH")

	// a module input of the other kind is no request the host derived: nothing is sent, the Approval is not consumed
	code, out = k.createSubnet(dec, apr, scs, abs, k.moduleInput(t, subAd))
	assert.NotEqual(t, 200, code, "the VCN's module input under the subnet's Decision: %v", out)
	_, _, _, _, ad2 := k.subnetDocuments("another-subnet")
	k.documents()
	code, out = k.create(t, k.subnetModuleInput("another-subnet", ad2))
	assert.NotEqual(t, 200, code, "the subnet's module input under the VCN's Decision: %v", out)
	assert.Len(t, k.d.seen, sent)

	// a delete: each kind's Decision with the other kind's module input
	k.d.writeStatus = 202
	d := k.subnetDeleteDocs(approval.OriginCreate, subAd, subnetName)
	code, out = k.post("/v1/controlled-write/delete", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(d.decision), "approval": json.RawMessage(d.approval),
		"observed": json.RawMessage(d.observed), "module_input": k.deleteInput(t, vcnEtagBefore)})
	assert.NotEqual(t, 200, code, "a subnet delete with a VCN's module input: %v", out)
	vd := k.deleteDocuments(t, vcnAd, nil)
	code, out = k.post("/v1/controlled-write/delete", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(vd.decision), "approval": json.RawMessage(vd.approval),
		"observed": json.RawMessage(vd.observed), "module_input": subnetDeleteInput(t)})
	assert.NotEqual(t, 200, code, "a VCN delete with a subnet's module input: %v", out)
	assert.Len(t, k.d.seen, sent, "no refused pairing reached the provider")

	// the right pairings go through, both kinds deleted in turn, each on its own absence
	code, out = k.deleteSubnet(d)
	require.Equal(t, 200, code, "%v", out)
	code, out = k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	require.Equal(t, 200, code, "%v", out)
	pk := k.closeSubnet(d)
	dres, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(pk["path"].(string)), *subPol)
	assert.True(t, dres.Accepted, "%s: %s", dres.Code, dres.Detail)
	assert.False(t, m5evidence.VerifyDelete(os.DirFS(pk["path"].(string)), *vcnPol).Accepted, "the subnet's delete is not the VCN's")
}

// The host's own list reads (the observation, the absence, the adoption read) are authorised by the same gate as every operation: the real
// module's profile must declare them as reads, or the production relay refuses them. This asks the real gate, not the harness's grant.
func TestTheHostsListReadsAreAuthorisedByTheRealModulesProfile(t *testing.T) {
	o := newOracleProposer(t, cabinet.EffectLocal, cabinet.EffectExternalRead, cabinet.EffectExternalWrite)
	for _, op := range []string{"list_vcns", "list_subnets", "list_instances"} {
		g, err := cabinet.AuthorizeOperation(o.svc, o.mod.ID(), op, cabinet.EffectExternalRead)
		require.NoError(t, err, "%s", op)
		assert.Equal(t, op, g.Operation)
		assert.Equal(t, cabinet.EffectExternalRead, g.Effect)
		_, err = cabinet.AuthorizeOperation(o.svc, o.mod.ID(), op, cabinet.EffectExternalWrite)
		assert.Error(t, err, "%s is a read, not a write", op)
	}
}

// subnetUncertainUpdate makes an update of the subnet the provider answered with status, whose answer the controller lost, restarts the
// relay, and returns what a resolution names. The subnet is observed under its name; the update is the module's.
func (k *beside) subnetUncertainUpdate(status int) (ad, dd, target string) {
	t := k.t
	k.d.writeStatus = status
	losingTheAnswers(t)
	k.restart(t)
	docs, input := k.subnetUpdate(subnetRenamed)
	code, body := k.post("/v1/controlled-write/execute", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(docs.decision), "approval": json.RawMessage(docs.approval),
		"scs": json.RawMessage(docs.scs), "observed": json.RawMessage(docs.observed), "module_input": input})
	require.Equal(t, http.StatusAccepted, code, "%v", body)
	require.Equal(t, "UNCERTAIN", body["state"])
	pd, err := approval.ParseDecision(docs.decision)
	require.NoError(t, err)
	d, err := pd.Digest()
	require.NoError(t, err)
	controlledWriteSenderTap = nil
	k.restart(t)
	return body["record"].(map[string]any)["approval_digest"].(string), d, pd.TargetString()
}

// subnetKept is the evidence document of the record the host kept of the write an Approval authorised.
func (k *beside) subnetKept(ad string) []byte {
	code, ev := k.postKind("/v1/controlled-write/request-evidence", subnetKind, map[string]any{"approval_digest": ad})
	require.Equal(k.t, http.StatusOK, code, "%v", ev)
	b, err := base64.StdEncoding.DecodeString(ev["write_request_evidence_base64"].(string))
	require.NoError(k.t, err)
	return b
}

// subnetUpdateState asks the host to read the updated subnet after the request.
func (k *beside) subnetUpdateState(ad string) (int, map[string]any) {
	return k.postKind("/v1/controlled-write/update-state", subnetKind, map[string]any{"module_id": k.o.mod.ID(), "approval_digest": ad, "scope_id": vcnCompartment, "logical_target": subnetName})
}

// An update of a subnet the provider accepted, whose answer was lost, is resolved from the kept record (HELD, the package says so); only the
// host's own read after the request, showing the changed field, and a closing Approval of its own release the object; then the closed
// package verifies offline under the subnet's policy.
func TestAnAcceptedSubnetUpdateIsResolvedHeldAndClosedOnTheStateAfterIt(t *testing.T) {
	k := newBeside(t)
	ad, dd, target := k.subnetUncertainUpdate(200)
	assert.Equal(t, string(approvalledger.StateUncertain), k.ledgerState(ad))
	ev := k.subnetKept(ad)
	code, out := k.post("/v1/controlled-write/resolve", k.resolveWriteBody(t, ad, dd, target, "EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	held := out["package"].(map[string]any)
	require.Equal(t, true, held["written"], "%v", held)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(held["path"].(string)), *subnetPolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.True(t, facts.Held, "the package of an accepted, unclosed update says HELD")
	assert.Equal(t, "EFFECTED", facts.Outcome)
	assert.False(t, m5evidence.Verify(os.DirFS(held["path"].(string)), *writeKinds.byName["vcn"].files.policy).Accepted, "not under the VCN pins")

	// the listing still shows the old name: the state asked for is not shown, and nothing is closed
	k.d.list = subnetListing(subnetName, "sha256:"+strings.Repeat("c", 64), "AVAILABLE")
	code, st := k.subnetUpdateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, false, st["shown"], "%v", st)
	stEv, err := base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)
	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), k.ledgerState(ad), "the object stays held")

	// the listing shows the new name
	k.d.list = subnetListing(subnetRenamed, "sha256:"+strings.Repeat("c", 64), "AVAILABLE")
	code, st = k.subnetUpdateState(ad)
	require.Equal(t, http.StatusOK, code, "%v", st)
	assert.Equal(t, true, st["shown"], "%v", st)
	stEv, err = base64.StdEncoding.DecodeString(st["evidence_base64"].(string))
	require.NoError(t, err)

	// evidence the closing does not name, and the update's own Approval reused as the closing: refused, still held
	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, []byte("something else"), st["evidence_base64"].(string), nil))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), func(m map[string]any) { m["target"] = "close-update|" + ad }))
	assert.NotEqual(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, string(approvalledger.StateResolved), k.ledgerState(ad))

	code, out = k.post("/v1/controlled-write/update-close", k.updateCloseBody(t, ad, dd, target, stEv, st["evidence_base64"].(string), nil))
	require.Equal(t, http.StatusOK, code, "%v", out)
	assert.Equal(t, "RELEASED", out["state"])
	assert.Equal(t, string(approvalledger.StateReleased), k.ledgerState(ad))
	closed := out["package"].(map[string]any)
	require.Equal(t, true, closed["written"], "%v", closed)
	res, facts = m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(closed["path"].(string)), *subnetPolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, facts.Held)
	assert.NotEmpty(t, facts.StateInteractionDigest)
	assert.NotEmpty(t, facts.ReleaseApproval)

	// the object is free again: the next update of it goes through
	k.d.writeStatus = 200
	docs, input := k.subnetUpdate("another-subnet")
	code, body := k.post("/v1/controlled-write/execute", map[string]any{"module_id": k.o.mod.ID(), "decision": json.RawMessage(docs.decision), "approval": json.RawMessage(docs.approval),
		"scs": json.RawMessage(docs.scs), "observed": json.RawMessage(docs.observed), "module_input": input})
	assert.Equal(t, http.StatusOK, code, "%v", body)
}

// A subnet update the provider refused is resolved NOT_EFFECTED from the kept record, its package carries no closing, and there is no
// state to close.
func TestARefusedSubnetUpdateHasAPackageAndNoClosing(t *testing.T) {
	k := newBeside(t)
	ad, dd, target := k.subnetUncertainUpdate(412)
	ev := k.subnetKept(ad)
	code, out := k.post("/v1/controlled-write/resolve", k.resolveWriteBody(t, ad, dd, target, "NOT_EFFECTED", ev, "a"))
	require.Equal(t, http.StatusOK, code, "%v", out)
	pkg := out["package"].(map[string]any)
	require.Equal(t, true, pkg["written"], "%v", pkg)
	res, facts := m5evidence.VerifyFacts(m5evidence.KindWriteResolution, os.DirFS(pkg["path"].(string)), *subnetPolicy())
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	assert.False(t, facts.Held)
	assert.Equal(t, "NOT_EFFECTED", facts.Outcome)
	k.d.list = subnetListing(subnetRenamed, "sha256:"+strings.Repeat("c", 64), "AVAILABLE")
	code, st := k.subnetUpdateState(ad)
	assert.NotEqual(t, http.StatusOK, code, "%v", st)
}
