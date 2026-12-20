package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approval"
	"centralrelay/pkg/controlledwrite"
	"centralrelay/pkg/controlledwrite/synthetic"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
)

// The objects of one kind that another kind depends on: a subnet is in a VCN, an instance is in a subnet. The desired state the approver signs
// names the parent by its logical target; the provider identifier comes from the ledger's own binding of that target, which rests on the host's
// own read. These tests run the three kinds as a chain, through the real module, controller, ledger, sender and offline verifier.

// the identifiers of the second life of the chain: the same intents, other provider objects
const (
	vcnID2      = "ocid1.vcn.oc1.eu-frankfurt-1.bbbb"
	subnetID2   = "ocid1.subnet.oc1.eu-frankfurt-1.bbbb"
	instanceID2 = "ocid1.instance.oc1.eu-frankfurt-1.bbbb"
)

// newChain is the relay with the three kinds, the subnet's vcn member and the instance's subnet member pinned as references to their parents.
func newChain(t *testing.T) *beside {
	t.Helper()
	k := newWithInstance(t)
	e := k.engineFlow
	file := func(n string) string { return filepath.Join(e.dir, n) }
	e.write("subnet-references.json", synthetic.Bytes(t, map[string]any{"references": []any{map[string]string{"member": "vcn", "parent_kind": "vcn", "listing_field": "vcnId"}}}))
	// the subnet of an instance is not a member of its listing: OCI keeps it in the VNIC attachment, and the operator's effective-configuration
	// profile of the instance says how it is derived from the host's own read of the attachments
	root := os.Getenv(oracleModuleEnv)
	require.NotEmpty(t, root)
	profile, err := os.ReadFile(filepath.Join(root, "module", "correspondence", "instance.json"))
	require.NoError(t, err)
	e.write("instance-profile.json", profile)
	relation := map[string]any{"profile_file": file("instance-profile.json"), "field": "subnetId", "read_path": "/20160918/vnicAttachments",
		"scope_query_key": "compartmentId", "name_query_key": "instanceId", "grant_operation": "list_vnic_attachments"}
	e.write("instance-references.json", synthetic.Bytes(t, map[string]any{"references": []any{map[string]any{"member": "subnet", "parent_kind": subnetKind, "relation": relation}}}))
	raw, err := os.ReadFile(os.Getenv(controlledWriteKindsEnv))
	require.NoError(t, err)
	var doc struct {
		Kinds []struct {
			Name string            `json:"name"`
			Env  map[string]string `json:"env"`
		} `json:"kinds"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	for i := range doc.Kinds {
		switch doc.Kinds[i].Name {
		case subnetKind:
			doc.Kinds[i].Env[controlledWriteReferencesEnv] = file("subnet-references.json")
		case instanceKind:
			doc.Kinds[i].Env[controlledWriteReferencesEnv] = file("instance-references.json")
		}
	}
	e.write("kinds.json", synthetic.Bytes(t, doc))
	// the host's send policy admits the read of the attachments of an instance under the name the profile gives it
	hs, err := os.ReadFile(file("hostsign.json"))
	require.NoError(t, err)
	var hp hostsign.Policy
	require.NoError(t, json.Unmarshal(hs, &hp))
	hp.Operations["list_vnic_attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vnicAttachments", Collection: true, RetainResponse: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}}
	hp.Bindings["ocid1.instance.oc1.eu-frankfurt-1.other"] = cwBind
	e.write("hostsign.json", synthetic.Bytes(t, hp))
	for name, parent := range map[string][3]string{"subnet-package-policy.json": {"vcn", "create_vcn", "vcnId"}, "instance-package-policy.json": {"subnet", "create_subnet", ""}} {
		raw, err := os.ReadFile(file(name))
		require.NoError(t, err)
		var pol map[string]any
		require.NoError(t, json.Unmarshal(raw, &pol))
		ct := pol["create_target"].(map[string]any)
		ct["references"] = map[string]string{parent[0]: parent[1]}
		if parent[2] != "" {
			ct["parent_fields"] = map[string]string{parent[0]: parent[2]}
		} else {
			var prof map[string]any
			require.NoError(t, json.Unmarshal(profile, &prof))
			ct["parent_relations"] = map[string]any{parent[0]: map[string]any{"profile": prof, "field": "subnetId", "read_path": "/20160918/vnicAttachments",
				"scope_query_key": "compartmentId", "name_query_key": "instanceId", "grant_operation": "list_vnic_attachments"}}
		}
		e.write(name, synthetic.Bytes(t, pol))
	}
	e.restart(t)
	k.vcnRef = controlledwrite.RefPrefix + vcnCompartment + ":" + vcnName
	k.subnetRef = controlledwrite.RefPrefix + vcnCompartment + ":" + subnetName
	return k
}

// idListing is a provider listing of one object under an identifier, carrying the marker of a create.
func idListing(id, name, marker, state string) string {
	return `[{"id":"` + id + `","displayName":"` + name + `","lifecycleState":"` + state + `","freeformTags":{"cic_approval":"` + marker + `"}}]`
}

// bound creates the VCN and binds it from the host's read, or fails the test.
func (k *beside) chainVCN(id string) (ad, pkg string) {
	t := k.t
	k.documents()
	code, body := k.create(t, k.moduleInput(t, k.approval))
	require.Equal(t, 200, code, "%v", body)
	ad, pkg = k.approval, body["package"].(map[string]any)["path"].(string)
	k.bindKindObject("vcn", vcnName, ad, idListing(id, vcnName, ad, "AVAILABLE"))
	return ad, pkg
}

// bindKindObject reads the listing under a name through the host and binds the create's object from that read.
func (k *beside) bindKindObject(kind, name, ad, listing string) map[string]any {
	t := k.t
	k.d.list = listing
	code, obs := k.postKind("/v1/controlled-write/observe", kind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": name})
	require.Equal(t, 200, code, "%v", obs)
	code, out := k.postKind("/v1/controlled-write/bind-created", kind, map[string]any{"create_approval_digest": ad, "evidence_base64": obs["evidence_base64"].(string)})
	require.Equal(t, 200, code, "%v", out)
	return out
}

// chainSubnet creates the subnet in the VCN and binds it.
func (k *beside) chainSubnet(id string) (ad, pkg string) {
	t := k.t
	dec, apr, scs, abs, ad := k.subnetDocuments(subnetName)
	k.vcnIn = k.resolved(subnetKind, scs, "vcn")
	code, body := k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	require.Equal(t, 200, code, "%v", body)
	pkg = body["package"].(map[string]any)["path"].(string)
	k.bindKindObject(subnetKind, subnetName, ad, idListing(id, subnetName, ad, "AVAILABLE"))
	return ad, pkg
}

// chainInstance creates the instance in the subnet and binds it.
func (k *beside) chainInstance(id string) (ad, pkg string) {
	t := k.t
	dec, apr, scs, abs, ad := k.instanceDocuments(instanceName)
	k.subnetIn = k.resolved(instanceKind, scs, "subnet")
	code, body := k.createInstance(dec, apr, scs, abs, k.instanceModuleInput(instanceName, ad))
	require.Equal(t, 200, code, "%v", body)
	pkg = body["package"].(map[string]any)["path"].(string)
	k.bindKindObject(instanceKind, instanceName, ad, idListing(id, instanceName, ad, "RUNNING"))
	return ad, pkg
}

// resolved asks the host for the identifier the ledger's binding gives for the reference at a member of a desired state.
func (k *beside) resolved(kind string, scs []byte, member string) string {
	code, out := k.post("/v1/controlled-write/references", map[string]any{"kind": kind, "scs": json.RawMessage(scs)})
	require.Equal(k.t, 200, code, "%v", out)
	for _, r := range out["references"].([]any) {
		if m := r.(map[string]any); m["member"] == member {
			return m["resource_id"].(string)
		}
	}
	k.t.Fatalf("the host resolved no reference at %q: %v", member, out)
	return ""
}

// lastBody is the body of the latest request the provider received.
func (k *beside) lastBody() string { return k.d.bodies[len(k.d.bodies)-1] }

// closeVCN observes the absence of the deleted VCN and closes the delete on it.
func (k *beside) closeVCN(d deleteDocs) map[string]any {
	t := k.t
	k.d.list = `[]`
	code, o := k.postKind("/v1/controlled-write/absence", "vcn", map[string]any{"module_id": k.o.mod.ID(), "approval_digest": d.approvalDigest, "previous": []string{}})
	require.Equal(t, 200, code, "%v", o)
	ev, err := base64.StdEncoding.DecodeString(o["evidence_base64"].(string))
	require.NoError(t, err)
	body := k.closing(t, d, ev, o["evidence_base64"].(string), nil)
	body["kind"] = "vcn"
	code, out := k.post("/v1/controlled-write/close", body)
	require.Equal(t, 200, code, "%v", out)
	return out["package"].(map[string]any)
}

// The acceptance: a VCN, a subnet in it and an instance in that, created from intents that name their parents and no provider identifier; the
// provider identifiers in what the host sends come from the ledger's bindings; every package verifies offline; the parents cannot be deleted
// while a dependent holds them; the three are deleted in the reverse order, each closed on the host's own read of the absence; and the same
// intents create the chain again, with the provider's new identifiers.
func TestAVCNASubnetAndAnInstanceAreCreatedDeletedInReverseAndCreatedAgainFromTheSameIntents(t *testing.T) {
	k := newChain(t)
	vcnAd, vcnPkg := k.chainVCN(vcnID)

	subAd, subPkg := k.chainSubnet(subnetID)
	var subnetBody string
	for _, b := range k.d.bodies {
		if strings.Contains(b, `"cic_approval":"`+subAd+`"`) {
			subnetBody = b
		}
	}
	require.NotEmpty(t, subnetBody)
	assert.Contains(t, subnetBody, `"vcnId":"`+vcnID+`"`, "the identifier the host sent is the one the ledger bound")
	assert.NotContains(t, subnetBody, controlledwrite.RefPrefix, "no reference reaches the provider")

	instAd, instPkg := k.chainInstance(instanceID)
	var instBody string
	for _, b := range k.d.bodies {
		if strings.Contains(b, `"cic_approval":"`+instAd+`"`) {
			instBody = b
		}
	}
	require.NotEmpty(t, instBody)
	assert.Contains(t, instBody, `"subnetId":"`+subnetID+`"`)

	// every package verifies offline under its own kind's policy, with the references resolved from the ledger alone
	for pkg, pol := range map[string]*m5evidence.Policy{vcnPkg: writeKinds.byName["vcn"].files.policy, subPkg: subnetPolicy(), instPkg: instancePolicy()} {
		res, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg), *pol)
		require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	}

	// a parent cannot be deleted while a dependent holds it: no implicit cascade, nothing is sent
	sent := len(k.d.seen)
	k.d.writeStatus = 202
	vd := k.deleteDocuments(t, vcnAd, nil)
	code, out := k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, 200, code, "%v", out)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out))
	sd := k.subnetDeleteDocs(approval.OriginCreate, subAd, subnetName)
	code, out = k.deleteSubnet(sd)
	assert.NotEqual(t, 200, code, "%v", out)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out))
	assert.Len(t, k.d.seen, sent, "no refused delete reached the provider")

	// the reverse order: the instance, then the subnet, then the VCN; an accepted delete that is not closed still holds its parent
	k.d.writeStatus = 204
	id := k.instanceDeleteDocs(approval.OriginCreate, instAd, instanceName)
	code, out = k.deleteInstance(id)
	require.Equal(t, 200, code, "%v", out)
	k.d.writeStatus = 202
	code, out = k.deleteSubnet(sd)
	assert.NotEqual(t, 200, code, "the instance is accepted for termination, not gone: %v", out)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out))
	ip := k.closeInstance(id)
	res, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(ip["path"].(string)), *instancePolicy())
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)

	code, out = k.deleteSubnet(sd)
	require.Equal(t, 200, code, "%v", out)
	code, out = k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, 200, code, "the subnet is accepted for deletion, not gone: %v", out)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out))
	sp := k.closeSubnet(sd)
	res, _ = m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(sp["path"].(string)), *subnetPolicy())
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	code, out = k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	require.Equal(t, 200, code, "%v", out)
	vp := k.closeVCN(vd)
	res, _ = m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(vp["path"].(string)), *writeKinds.byName["vcn"].files.policy)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)

	// the same intents again (same logical names, same references), the provider's new identifiers
	k.d.writeStatus = 0
	k.chainVCN(vcnID2)
	subAd2, subPkg2 := k.chainSubnet(subnetID2)
	instAd2, instPkg2 := k.chainInstance(instanceID2)
	subnetBody2, instBody2 := "", ""
	for _, b := range k.d.bodies {
		if strings.Contains(b, `"cic_approval":"`+subAd2+`"`) {
			subnetBody2 = b
		}
		if strings.Contains(b, `"cic_approval":"`+instAd2+`"`) {
			instBody2 = b
		}
	}
	assert.Contains(t, subnetBody2, `"vcnId":"`+vcnID2+`"`, "the new subnet is in the new VCN")
	assert.NotContains(t, subnetBody2, vcnID+`"`)
	assert.Contains(t, instBody2, `"subnetId":"`+subnetID2+`"`, "the new instance is in the new subnet")
	assert.NotContains(t, instBody2, subnetID+`"`)
	// the first life's packages still verify: the parent a create is resolved against is the one bound before it, not the latest of that name
	for pkg, pol := range map[string]*m5evidence.Policy{subPkg: subnetPolicy(), instPkg: instancePolicy()} {
		r, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg), *pol)
		require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
	}
	for pkg, pol := range map[string]*m5evidence.Policy{subPkg2: subnetPolicy(), instPkg2: instancePolicy()} {
		r, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg), *pol)
		require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
	}
}

// refuseSubnetCreate posts the subnet create of docs the chain built and answers its code; nothing may reach the provider.
func (k *beside) subnetCreateRefused(dec, apr, scs, abs []byte, input json.RawMessage) (int, string) {
	sent := len(k.d.seen)
	code, out := k.createSubnet(dec, apr, scs, abs, input)
	require.NotEqual(k.t, 200, code, "%v", out)
	assert.Len(k.t, k.d.seen, sent, "a refused create reaches no provider")
	return code, errCodeOf(out)
}

// A parent the ledger holds no binding of — never bound, never created, ended, being deleted, bound under another realization — is refused with
// its own cause before anything is reserved or sent, and the Approval of the refused create is not consumed.
func TestAReferenceToAParentThatIsNotBoundSettledAndOfThisRealizationIsRefused(t *testing.T) {
	k := newChain(t)
	// the VCN is created but its identity is not shown: nothing says which object it is
	k.documents()
	code, body := k.create(t, k.moduleInput(t, k.approval))
	require.Equal(t, 200, code, "%v", body)
	vcnAd := k.approval
	dec, apr, scs, abs, subAd := k.subnetDocuments(subnetName)
	in := k.subnetModuleInput(subnetName, subAd)
	_, c := k.subnetCreateRefused(dec, apr, scs, abs, in)
	assert.Equal(t, "REFERENCE_NOT_BOUND", c, "an object whose identity is not shown is no parent")
	code, out := k.post("/v1/controlled-write/references", map[string]any{"kind": subnetKind, "scs": json.RawMessage(scs)})
	assert.Equal(t, "REFERENCE_NOT_BOUND", errCodeOf(out), "%d %v", code, out)

	// bound: the very same Approval, which the refusal did not consume, now creates
	k.bindKindObject("vcn", vcnName, vcnAd, idListing(vcnID, vcnName, vcnAd, "AVAILABLE"))
	k.vcnIn = k.resolved(subnetKind, scs, "vcn")
	in = k.subnetModuleInput(subnetName, subAd)
	code, out = k.createSubnet(dec, apr, scs, abs, in)
	require.Equal(t, 200, code, "the refusal did not consume the Approval: %v", out)

	// a parent that does not exist at all
	k.vcnRef = controlledwrite.RefPrefix + vcnCompartment + ":no-such-vcn"
	dec, apr, scs, abs, ad := k.subnetDocuments("orphan")
	_, c = k.subnetCreateRefused(dec, apr, scs, abs, k.subnetModuleInput("orphan", ad))
	assert.Equal(t, "REFERENCE_NOT_BOUND", c, "a parent that was never created")
}

// A reference is never a provider identifier and never at a member the operator did not pin: a caller that states an identifier, or a reference
// where none is expected, is refused before anything is reserved.
func TestAnIdentifierFromTheCallerIsNeverTakenForAParent(t *testing.T) {
	k := newChain(t)
	k.chainVCN(vcnID)
	sent := len(k.d.seen)

	k.vcnRef = vcnID // the caller states the identifier
	dec, apr, scs, abs, ad := k.subnetDocuments(subnetName)
	_, c := k.subnetCreateRefused(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	assert.Equal(t, "REFERENCE_LITERAL", c)

	k.vcnRef = controlledwrite.RefPrefix + vcnCompartment + ":" + vcnName
	k.vcnRef = controlledwrite.RefPrefix + "malformed"
	dec, apr, scs, abs, ad = k.subnetDocuments(subnetName)
	_, c = k.subnetCreateRefused(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	assert.Equal(t, "REFERENCE_MALFORMED", c)

	// the right reference, and a module input that carries another identifier than the ledger's: the host's derivation is the only body
	k.vcnRef = controlledwrite.RefPrefix + vcnCompartment + ":" + vcnName
	dec, apr, scs, abs, ad = k.subnetDocuments(subnetName)
	k.vcnIn = "ocid1.vcn.oc1.eu-frankfurt-1.zzzz"
	code, out := k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	assert.NotEqual(t, 200, code, "%v", out)
	assert.Len(t, k.d.seen, sent, "a body the host did not derive is not sent")
	k.vcnIn = vcnID
	code, out = k.createSubnet(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	require.Equal(t, 200, code, "the refused attempt did not consume the Approval: %v", out)
	assert.Contains(t, k.lastBody(), `"vcnId":"`+vcnID+`"`)
}

// A parent that was deleted and released, or whose delete is accepted and not closed, or that was bound under another realization, is no parent.
func TestAnEndedHeldOrForeignParentIsRefused(t *testing.T) {
	k := newChain(t)
	vcnAd, _ := k.chainVCN(vcnID)

	// the delete of the VCN is accepted, not closed: the object is held
	k.d.writeStatus = 202
	vd := k.deleteDocuments(t, vcnAd, nil)
	code, out := k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	require.Equal(t, 200, code, "%v", out)
	dec, apr, scs, abs, ad := k.subnetDocuments(subnetName)
	k.vcnIn = vcnID
	_, c := k.subnetCreateRefused(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	assert.Equal(t, "REFERENCE_NOT_BOUND", c, "a parent that is being deleted")

	// closed: the binding ended with the object
	k.closeVCN(vd)
	_, c = k.subnetCreateRefused(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	assert.Equal(t, "REFERENCE_NOT_BOUND", c, "a parent whose binding ended")

	// a new VCN under the same name, bound; then the relay runs under another realization: the binding is not of it
	k.d.writeStatus = 0
	k.chainVCN(vcnID2)
	admitRealization(t, sendHost, "/20160919")
	k.restart(t)
	_, c = k.subnetCreateRefused(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	assert.Equal(t, "REFERENCE_NOT_BOUND", c, "a binding of another realization")
}

// A parent keeps being held by its dependent across a restart.
func TestADependentHoldsItsParentAcrossARestart(t *testing.T) {
	k := newChain(t)
	vcnAd, _ := k.chainVCN(vcnID)
	k.chainSubnet(subnetID)
	k.restart(t)
	vd := k.deleteDocuments(t, vcnAd, nil)
	code, out := k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, 200, code, "%v", out)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out))
}

// The offline verifier resolves the references from the ledger alone, and refuses what the ledger does not back: a policy that does not pin the
// reference, pins another parent kind, or pins another member leaves the create unverified.
func TestTheVerifierRefusesACreateWhoseReferencesTheLedgerDoesNotBack(t *testing.T) {
	k := newChain(t)
	k.chainVCN(vcnID)
	_, subPkg := k.chainSubnet(subnetID)
	good := subnetPolicy()
	res, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(subPkg), *good)
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	for name, mut := range map[string]func(c *m5evidence.CreatePins){
		"the reference is not pinned":   func(c *m5evidence.CreatePins) { c.References = nil },
		"another parent's operation":    func(c *m5evidence.CreatePins) { c.References = map[string]string{"vcn": "create_subnet"} },
		"another member":                func(c *m5evidence.CreatePins) { c.References = map[string]string{"cidr": "create_vcn"} },
		"an operation nothing is bound": func(c *m5evidence.CreatePins) { c.References = map[string]string{"vcn": "create_nothing"} },
	} {
		pol := *good
		cp := *good.Create
		mut(&cp)
		pol.Create = &cp
		r, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(subPkg), pol)
		assert.False(t, r.Accepted, "%s must not verify", name)
	}
}

// A reference carries only what the approver signed: a "from" on a reference member, or a reference at a member the operator did not pin,
// is refused with its own code, and nothing is sent.
func TestAReferenceThatIsNotPinnedOrIsConditionalIsRefusedWithItsOwnCause(t *testing.T) {
	k := newChain(t)
	k.chainVCN(vcnID)
	k.vcnIn = vcnID
	build := func(mut func(ch map[string]any)) (int, string) {
		k.subnetMut = mut
		defer func() { k.subnetMut = nil }()
		dec, apr, scs, abs, ad := k.subnetDocuments(subnetName)
		return k.subnetCreateRefused(dec, apr, scs, abs, k.subnetModuleInput(subnetName, ad))
	}
	code, c := build(func(ch map[string]any) {
		ch["vcn"] = map[string]any{"from": vcnID, "to": controlledwrite.RefPrefix + vcnCompartment + ":" + vcnName}
	})
	assert.NotEqual(t, 200, code)
	assert.Equal(t, "REFERENCE_LITERAL", c, "a reference with a from is no plain reference")
	_, c = build(func(ch map[string]any) {
		ch["cidr"] = map[string]any{"to": controlledwrite.RefPrefix + vcnCompartment + ":" + vcnName}
	})
	assert.Equal(t, "REFERENCE_NOT_PINNED", c, "a reference at a member the operator did not pin")
}

// existingListing is a provider listing of one existing object that was not made by the relay: it shows no marker, and shows its parent at a member.
func existingListing(id, name, state, parentMember, parentID string) string {
	if parentMember == "" {
		return `[{"id":"` + id + `","displayName":"` + name + `","lifecycleState":"` + state + `"}]`
	}
	return `[{"id":"` + id + `","displayName":"` + name + `","lifecycleState":"` + state + `","` + parentMember + `":"` + parentID + `"}]`
}

// adoptionOf has the host read the object under its name and adopts it: the evidence is the host's own read. It answers the status of the
// adoption, the body of the answer, the Approval digest and the package.
func (k *beside) adoptionOf(kind, name, id, listing string) (int, map[string]any, string) {
	t := k.t
	k.d.list = listing
	code, obs := k.postKind("/v1/controlled-write/adopt-observe", kind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": name, "resource_id": id})
	require.Equal(t, 200, code, "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	var body map[string]any
	var ad string
	switch kind {
	case "vcn":
		body, ad = k.adoptBody(t, id, ev, b64, "", nil)
	case subnetKind:
		body, ad = k.subnetAdoptBody(id, ev, b64, name)
	default:
		body, ad = k.instanceAdoptBody(id, ev, b64, name)
	}
	body["kind"] = kind
	code, out := k.post("/v1/controlled-write/adopt", body)
	if pk, ok := out["package"].(map[string]any); ok {
		k.lastAdoptionPkg, _ = pk["path"].(string)
	}
	return code, out, ad
}

// attachmentsOf is the provider's list of the VNIC attachments of an instance whose primary VNIC is in the subnet.
func attachmentsOf(instance, subnet string) string {
	return `[{"id":"ocid1.vnicattachment.oc1.eu-frankfurt-1.a1","instanceId":"` + instance + `","lifecycleState":"ATTACHED","nicIndex":0,"subnetId":"` + subnet + `"}]`
}

// adoptedChain adopts the three objects that were made outside the relay.
func (k *beside) adoptedChain() (vcnAd, subAd, instAd string) {
	t := k.t
	code, out, vcnAd := k.adoptionOf("vcn", vcnName, vcnID, existingListing(vcnID, vcnName, "AVAILABLE", "", ""))
	require.Equal(t, 200, code, "%v", out)
	code, out, subAd = k.adoptionOf(subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "vcnId", vcnID))
	require.Equal(t, 200, code, "%v", out)
	k.d.attachments = attachmentsOf(instanceID, subnetID)
	code, out, instAd = k.adoptionOf(instanceKind, instanceName, instanceID, existingListing(instanceID, instanceName, "RUNNING", "", ""))
	require.Equal(t, 200, code, "%v", out)
	return
}

// The acceptance of the objects that already existed: three objects made outside the relay are adopted, each shown by the host's own list read
// to be in its parent; the parents cannot be deleted while an adopted dependent stands, whichever order is tried; the delete in the right order
// releases each; and the same chain is then created from the signed intents, with other identifiers. Every package verifies offline.
func TestThreeObjectsMadeOutsideAreAdoptedWithTheirRelationAndEndedInOrder(t *testing.T) {
	k := newChain(t)
	vcnAd, subAd, instAd := k.adoptedChain()

	// the relation is on the ledger: a parent is held by an adopted dependent exactly as by a created one
	sent := len(k.d.seen)
	vd := k.deleteDocuments(t, vcnAd, func(m map[string]any) { m["binding_origin"] = approval.OriginAdopted })
	code, out := k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	assert.NotEqual(t, 200, code, "%v", out)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out))
	sd := k.subnetDeleteDocs(approval.OriginAdopted, subAd, subnetName)
	code, out = k.deleteSubnet(sd)
	assert.NotEqual(t, 200, code, "%v", out)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out))
	assert.Len(t, k.d.seen, sent, "no refused delete reached the provider")
	k.restart(t)
	code, out = k.deleteSubnet(sd)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out), "the relation survives a restart: %d %v", code, out)

	// the right order; an accepted delete that is not closed still holds the parent
	k.d.writeStatus = 204
	id := k.instanceDeleteDocs(approval.OriginAdopted, instAd, instanceName)
	code, out = k.deleteInstance(id)
	require.Equal(t, 200, code, "%v", out)
	k.d.writeStatus = 202
	code, out = k.deleteSubnet(sd)
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out), "the instance is not gone yet: %d %v", code, out)
	ip := k.closeInstance(id)
	res, _ := m5evidence.VerifyFacts(m5evidence.KindDelete, os.DirFS(ip["path"].(string)), *instancePolicy())
	require.True(t, res.Accepted, "%s: %s", res.Code, res.Detail)
	code, out = k.deleteSubnet(sd)
	require.Equal(t, 200, code, "%v", out)
	code, out = k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out), "the subnet is not gone yet: %d %v", code, out)
	k.closeSubnet(sd)
	code, out = k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	require.Equal(t, 200, code, "%v", out)
	k.closeVCN(vd)

	// the chain is made again from the signed intents, the provider's new identifiers; the adopted names are free
	k.d.writeStatus = 0
	k.chainVCN(vcnID2)
	subAd2, subPkg2 := k.chainSubnet(subnetID2)
	_, instPkg2 := k.chainInstance(instanceID2)
	_ = subAd2
	for pkg, pol := range map[string]*m5evidence.Policy{subPkg2: subnetPolicy(), instPkg2: instancePolicy()} {
		r, _ := m5evidence.VerifyFacts(m5evidence.KindCreate, os.DirFS(pkg), *pol)
		require.True(t, r.Accepted, "%s: %s (after %v)", r.Code, r.Detail, r.Checks)
	}
}

// The adoption packages carry the relation and verify offline; what the ledger recorded must be what the read shows, and a policy that does not
// pin where the parent is shown cannot verify an adoption into a kind with references.
func TestTheAdoptionPackagesVerifyOfflineAndTheVerifierRefusesWhatTheLedgerDoesNotBack(t *testing.T) {
	k := newChain(t)
	k.d.list = existingListing(vcnID, vcnName, "AVAILABLE", "", "")
	code, out, _ := k.adoptionOf("vcn", vcnName, vcnID, k.d.list)
	require.Equal(t, 200, code, "%v", out)
	code, out, _ = k.adoptionOf(subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "vcnId", vcnID))
	require.Equal(t, 200, code, "%v", out)
	pkg := out["package"].(map[string]any)["path"].(string)
	good := subnetPolicy()
	res, _ := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(pkg), *good)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	for name, mut := range map[string]func(c *m5evidence.CreatePins){
		"the parent member is not pinned":    func(c *m5evidence.CreatePins) { c.ParentFields = nil },
		"another member shows the parent":    func(c *m5evidence.CreatePins) { c.ParentFields = map[string]string{"vcn": "displayName"} },
		"a member the read does not have":    func(c *m5evidence.CreatePins) { c.ParentFields = map[string]string{"vcn": "nothing"} },
		"another parent kind":                func(c *m5evidence.CreatePins) { c.References = map[string]string{"vcn": "create_instance"} },
		"no references: the ledger has some": func(c *m5evidence.CreatePins) { c.References, c.ParentFields = nil, nil },
	} {
		pol := *good
		cp := *good.Create
		mut(&cp)
		pol.Create = &cp
		r, _ := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(pkg), pol)
		assert.False(t, r.Accepted, "%s must not verify", name)
	}
}

// An adoption into a kind with references is refused unless the host's own read shows the parent, and the parent is held, in the ledger, by a
// create or an adoption of the parent's kind and settled: a name, a caller's claim or a parent of another kind is no relation.
func TestAnAdoptionWhoseParentIsNotShownOrNotHeldIsRefused(t *testing.T) {
	k := newChain(t)
	code, out, _ := k.adoptionOf("vcn", vcnName, vcnID, existingListing(vcnID, vcnName, "AVAILABLE", "", ""))
	require.Equal(t, 200, code, "%v", out)
	writes := func() (n int) {
		for _, r := range k.d.seen {
			if r.Method != "GET" {
				n++
			}
		}
		return n
	}
	sent := writes()
	refused := func(what string, kind, name, id, listing, want string) {
		t.Helper()
		code, out, _ := k.adoptionOf(kind, name, id, listing)
		assert.NotEqual(t, 200, code, "%s: %v", what, out)
		assert.Equal(t, want, errCodeOf(out), what)
		assert.Equal(t, sent, writes(), what)
	}
	refused("no parent shown", subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "", ""), "ADOPT_NOT_SHOWN")
	refused("a parent the ledger does not hold", subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "vcnId", "ocid1.vcn.oc1.eu-frankfurt-1.nobody"), "REFERENCE_NOT_BOUND")
	k.d.attachments = attachmentsOf(instanceID, "ocid1.subnet.oc1.eu-frankfurt-1.nobody")
	refused("a subnet the ledger does not hold", instanceKind, instanceName, instanceID, existingListing(instanceID, instanceName, "RUNNING", "", ""), "REFERENCE_NOT_BOUND")
	// the same object shown correctly is adopted: nothing was consumed by the refusals
	code, out, _ = k.adoptionOf(subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "vcnId", vcnID))
	require.Equal(t, 200, code, "%v", out)
}

// An adopted parent holds a created child, and a created parent holds an adopted child.
func TestAnAdoptedParentHoldsACreatedChildAndACreatedParentAnAdoptedOne(t *testing.T) {
	k := newChain(t)
	vcnAd, _, _ := func() (string, string, string) {
		code, out, ad := k.adoptionOf("vcn", vcnName, vcnID, existingListing(vcnID, vcnName, "AVAILABLE", "", ""))
		require.Equal(t, 200, code, "%v", out)
		return ad, "", ""
	}()
	_, _ = k.chainSubnet(subnetID) // the child is created under the adopted parent
	vd := k.deleteDocuments(t, vcnAd, func(m map[string]any) { m["binding_origin"] = approval.OriginAdopted })
	code, out := k.deleteVCN(vd, k.deleteInput(t, vcnEtagBefore))
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out), "%d %v", code, out)

	k2 := newChain(t)
	k2.chainVCN(vcnID)
	code, out, _ = k2.adoptionOf(subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "vcnId", vcnID))
	require.Equal(t, 200, code, "%v", out)
	k2.d.writeStatus = 202
	vd2 := k2.deleteDocuments(t, k2.approval, nil)
	code, out = k2.deleteVCN(vd2, k2.deleteInput(t, vcnEtagBefore))
	assert.Equal(t, "HAS_DEPENDENTS", errCodeOf(out), "%d %v", code, out)
}

// The subnet of an instance is the one of its primary VNIC attachment, as the operator's profile derives it from the host's own read of the
// attachments; a paged, incomplete, ambiguous, foreign, detaching or non-primary answer shows no relation, and nothing is adopted for it.
func TestTheSubnetOfAnAdoptedInstanceIsTheProvenPrimaryAttachmentAndNothingLess(t *testing.T) {
	k := newChain(t)
	code, out, _ := k.adoptionOf("vcn", vcnName, vcnID, existingListing(vcnID, vcnName, "AVAILABLE", "", ""))
	require.Equal(t, 200, code, "%v", out)
	code, out, _ = k.adoptionOf(subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "vcnId", vcnID))
	require.Equal(t, 200, code, "%v", out)
	att := func(id, state string, nic int, subnet string) string {
		return `{"id":"` + id + `","instanceId":"` + instanceID + `","lifecycleState":"` + state + `","nicIndex":` + strings.TrimSpace(string(rune('0'+nic))) + `,"subnetId":"` + subnet + `"}`
	}
	list := func(items ...string) string { return "[" + strings.Join(items, ",") + "]" }
	listing := existingListing(instanceID, instanceName, "RUNNING", "", "")
	refused := func(what, attachments, next string) {
		t.Helper()
		k.d.attachments, k.d.attachmentsNext = attachments, next
		code, out, _ := k.adoptionOf(instanceKind, instanceName, instanceID, listing)
		assert.NotEqual(t, 200, code, "%s: %v", what, out)
		assert.Equal(t, "ADOPT_NOT_SHOWN", errCodeOf(out), what)
	}
	refused("a paged answer", list(att("a1", "ATTACHED", 0, subnetID)), "page-2")
	refused("no attachment", list(), "")
	refused("two live attachments of the instance", list(att("a1", "ATTACHED", 0, subnetID), att("a2", "ATTACHED", 1, subnetID)), "")
	refused("the only live attachment is not the primary one", list(att("a1", "ATTACHED", 1, subnetID)), "")
	refused("the attachment is detaching", list(att("a1", "DETACHING", 0, subnetID)), "")
	refused("not a subnet identifier", list(att("a1", "ATTACHED", 0, vcnID)), "")
	refused("an attachment of another instance", strings.ReplaceAll(list(att("a1", "ATTACHED", 0, subnetID)), instanceID, "ocid1.instance.oc1.eu-frankfurt-1.other"), "")
	refused("an answer that is not a list", `{"items":[]}`, "")

	// a changing attachment beside the live primary one does not block the relation: the live one's subnet is the relation
	k.d.attachments, k.d.attachmentsNext = list(att("a0", "DETACHING", 1, "ocid1.subnet.oc1.eu-frankfurt-1.gone"), att("a1", "ATTACHED", 0, subnetID)), ""
	code, out, _ = k.adoptionOf(instanceKind, instanceName, instanceID, listing)
	require.Equal(t, 200, code, "the refusals consumed nothing: %v", out)
}

// Both observations are of the same instance: a relation read made for another instance, offered with the read of this one, shows nothing.
func TestARelationReadOfAnotherInstanceIsNotTheRelationOfThisOne(t *testing.T) {
	k := newChain(t)
	code, out, _ := k.adoptionOf("vcn", vcnName, vcnID, existingListing(vcnID, vcnName, "AVAILABLE", "", ""))
	require.Equal(t, 200, code, "%v", out)
	code, out, _ = k.adoptionOf(subnetKind, subnetName, subnetID, existingListing(subnetID, subnetName, "AVAILABLE", "vcnId", vcnID))
	require.Equal(t, 200, code, "%v", out)
	other := "ocid1.instance.oc1.eu-frankfurt-1.other"
	// the host reads the attachments of the other instance, in the listing of which this one is shown
	k.d.list = existingListing(instanceID, instanceName, "RUNNING", "", "")
	k.d.attachments = strings.ReplaceAll(attachmentsOf(instanceID, subnetID), instanceID, other)
	code, obs := k.postKind("/v1/controlled-write/adopt-observe", instanceKind, map[string]any{"module_id": k.o.mod.ID(), "scope_id": vcnCompartment, "logical_target": instanceName, "resource_id": other})
	require.Equal(t, 200, code, "%v", obs)
	b64 := obs["evidence_base64"].(string)
	ev, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)
	body, _ := k.instanceAdoptBody(instanceID, ev, b64, instanceName)
	body["kind"] = instanceKind
	code, out = k.post("/v1/controlled-write/adopt", body)
	assert.NotEqual(t, 200, code, "%v", out)
	assert.Equal(t, "ADOPT_NOT_SHOWN", errCodeOf(out))
}

// The offline verifier derives the dependency of an adopted instance from the retained evidence alone, under the pinned profile and read; a
// policy that pins another rule, another read or no relation, or a package whose evidence lacks the relation read, does not verify.
func TestTheVerifierDerivesTheInstanceDependencyFromTheRetainedReads(t *testing.T) {
	k := newChain(t)
	k.adoptedChain()
	good := instancePolicy()
	pkg := k.lastAdoptionPkg // the adoption package of the instance, the last one adopted
	res, _ := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(pkg), *good)
	require.True(t, res.Accepted, "%s: %s (after %v)", res.Code, res.Detail, res.Checks)
	rel := good.Create.ParentRelations["subnet"]
	with := func(mut func(p *resolutionjudge.RelationPin, c *m5evidence.CreatePins)) m5evidence.Policy {
		pol := *good
		cp := *good.Create
		pin := rel
		cp.ParentRelations = map[string]resolutionjudge.RelationPin{"subnet": pin}
		mut(&pin, &cp)
		if cp.ParentRelations != nil {
			cp.ParentRelations = map[string]resolutionjudge.RelationPin{"subnet": pin}
		}
		pol.Create = &cp
		return pol
	}
	for name, pol := range map[string]m5evidence.Policy{
		"another path":            with(func(p *resolutionjudge.RelationPin, c *m5evidence.CreatePins) { p.ReadPath = "/20160918/other" }),
		"another query key":       with(func(p *resolutionjudge.RelationPin, c *m5evidence.CreatePins) { p.NameQueryKey = "vnicId" }),
		"another grant operation": with(func(p *resolutionjudge.RelationPin, c *m5evidence.CreatePins) { p.GrantOperation = "list_instances" }),
		"another field":           with(func(p *resolutionjudge.RelationPin, c *m5evidence.CreatePins) { p.Field = "displayName" }),
		"no relation":             with(func(p *resolutionjudge.RelationPin, c *m5evidence.CreatePins) { c.ParentRelations = nil }),
	} {
		r, _ := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(pkg), pol)
		assert.False(t, r.Accepted, "%s must not verify", name)
	}
	// a pin with no relation at all
	pol := *good
	cp := *good.Create
	cp.ParentRelations = nil
	pol.Create = &cp
	r, _ := m5evidence.VerifyFacts(m5evidence.KindAdoption, os.DirFS(pkg), pol)
	assert.False(t, r.Accepted, "a policy without the relation cannot verify an adoption whose parent is shown by one")
}
