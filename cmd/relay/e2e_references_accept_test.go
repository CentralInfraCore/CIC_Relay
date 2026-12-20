package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/approvalledger"
	"centralrelay/pkg/bindmodule"
	"centralrelay/pkg/boundrecord"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/ledgerpos"
	"centralrelay/pkg/realization"
	"centralrelay/pkg/refresolve"
)

// The first acceptance of a relation through the host's ledger: a subnet's VCN. The compiled binding module in the production runtime asks the
// host for the resolution of its own ledger, the real Engine judges the subnet's provider state against the intent, and the verdict is what
// the ledger's binding of the VCN makes it: the VCN the intent names is CONFORMANT, another VCN the ledger also binds is DRIFT, and a VCN
// the ledger does not hold, or no longer holds, is never CONFORMANT.

const (
	accScope   = bindScope
	accSubnet  = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaexample"
	accVCN     = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaprod"
	accOther   = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaaother"
	accUnbound = "ocid1.vcn.oc1.eu-frankfurt-1.aaaaaaaanobody"
	accSchema  = "spec:\n  identity: {namespace: \"cic:network\", kind: SubnetOracleCloud, version: v0.1.0}\n  config_surface:\n    nodes:\n" +
		"      - {name: network_space_ref, shape_type: scalar, scalar_type: string, semantic_type: cic-reference, reference_target: \"cic:network:NetworkSpace\", mandatory: true}\n" +
		"      - {name: cidr_block, shape_type: scalar, scalar_type: string, mandatory: true}\n" +
		"      - {name: public_access, shape_type: scalar, scalar_type: boolean}\n"
	accCorrespondence = "spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/3\n  source: {schema: \"cic:network:SubnetOracleCloud\", version: v0.1.0}\n" +
		"  target: {representation: \"oci:core:Subnet\", observed_kind: \"cic:network:subnet\"}\n  fields:\n" +
		"    - {source: network_space_ref, target: vcnId, operation: reference, parent: \"cic:network:NetworkSpace\"}\n" +
		"    - {source: cidr_block, target: cidrBlock, operation: direct}\n" +
		"    - {source: public_access, target: prohibitPublicIpOnVnic, operation: invert}\n"
)

// accRealization is the digest of the realization the ledger binds under.
func accRealization() string { return realization.Digest([]byte(realizationDoc)) }

// accLedger writes the ledger of the host: the VCN of the intent bound, another VCN bound, and, when ended, the first one deleted.
func accLedger(t *testing.T, ended bool) string {
	t.Helper()
	dir := t.TempDir()
	l, err := approvalledger.Open(dir)
	require.NoError(t, err)
	digest := func(n string) string { return "sha256:" + strings.Repeat(n, 64)[:64] }
	bind := func(n, name, id string) approvalid.Ref {
		ref := approvalid.Ref{ApprovalDigest: digest(n), DecisionDigest: digest("d" + n), Target: "create_vcn|create@" + accScope + "/" + name}
		require.NoError(t, l.ReserveCreate(context.Background(), ref))
		require.NoError(t, l.Complete(ref, 201, "e", "o"))
		require.NoError(t, l.BindCreated(ref.ApprovalDigest, approvalledger.Binding{Object: "obj|" + id, EvidenceDigest: digest("e" + n), Realization: accRealization()}))
		return ref
	}
	prod := bind("a", "prod-vcn", accVCN)
	bind("b", "other-vcn", accOther)
	if ended {
		del := approvalid.Ref{ApprovalDigest: digest("c"), DecisionDigest: digest("dc"), Target: "delete_vcn|delete@" + accScope + "/prod-vcn/" + accVCN}
		require.NoError(t, l.ReserveDelete(context.Background(), del, approvalledger.Deletion{Object: "obj|" + accVCN, Logical: prod.Target, Creator: prod.ApprovalDigest}))
		require.NoError(t, l.Request(del, 202, "", "opc"))
		require.NoError(t, l.Release(del, approvalledger.Closing{EvidenceDigest: digest("1"), ClosingDigest: digest("2"), ClosingApprovalDigest: digest("3")}))
	}
	require.NoError(t, l.Close())
	return filepath.Join(dir, "approvals.ledger")
}

// accInput is the step input of a subnet whose provider state names the VCN it is in.
func accInput(vcn string) map[string]any {
	in := bindInput("unused")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	object := "sha256:" + strings.Repeat("1", 64)
	receipt := `{"materialization":{"input_digest":"sha256:2222","output_digest":"` + object + `"}}`
	evidence := `{"element_evidence":{"applied_defaults":[],"evidence_schema_version":1,"output_digest":"` + object + `","receipt_digest":"` + boundrecord.Digest([]byte(receipt)) + `"}}`
	projection := `{"fields":[{"key":"network_space_ref","provenance":"authored","value":"cic-ref:` + accScope + `:prod-vcn"},` +
		`{"key":"cidr_block","provenance":"authored","value":"10.0.1.0/24"},{"key":"public_access","provenance":"authored","value":false}]}`
	state := `{"id":"` + accSubnet + `","compartmentId":"` + accScope + `","vcnId":"` + vcn + `","cidrBlock":"10.0.1.0/24","prohibitPublicIpOnVnic":true}`
	in["schema_b64"], in["object_projection_b64"], in["receipt_b64"], in["evidence_b64"] = b64(accSchema), b64(projection), b64(receipt), b64(evidence)
	in["correspondence_b64"] = b64(accCorrespondence)
	in["observation_b64"] = b64(`{"state":` + state + `,"effective_config":{},"provider_metadata":{"resource_id":"` + accSubnet + `"}}`)
	in["observed_kind"], in["requested_resource_id"], in["scope_id"] = "cic:network:subnet", accSubnet, accScope
	in["verifiers"].(map[string]any)["references"] = map[string]any{"id": "test", "version": "1", "source_pin": "test@1"}
	return in
}

// accRun runs the binding module through the production host over the host's ledger.
func accRun(t *testing.T, ledger, vcn string) (*e2eRun, error) {
	t.Helper()
	host, pin := realEvaluator(t)
	referenceSource.Store(&ledgerReferences{path: ledger, realization: accRealization(), cfg: referenceResolutionConfig{ScopeID: accScope,
		ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace"}}})
	t.Cleanup(func() { referenceSource.Store(nil) })
	// this harness runs the binding step alone: the position the read of an execution records is the ledger's own, as it stands
	positionOf = func(context.Context) (ledgerpos.Record, bool) {
		n, head, err := referenceSource.Load().position()
		return ledgerpos.Record{LedgerSeq: n, LedgerHead: head}, err == nil
	}
	t.Cleanup(func() { positionOf = defaultPositionOf })
	return runBinding(t, bindingRun{host: host, pin: pin, granted: true, guest: buildBindModule(t), operation: "bind", payload: accInput(vcn), mutate: reactorProfile, refs: true})
}

func TestTheRelationOfASubnetToItsVCNIsJudgedThroughTheHostsLedger(t *testing.T) {
	for name, c := range map[string]struct {
		ended   bool
		vcn     string
		verdict string
	}{
		"the VCN the intent names":                      {false, accVCN, "CONFORMANT"},
		"another VCN the ledger also binds":             {false, accOther, "DRIFT"},
		"a VCN the ledger does not hold":                {false, accUnbound, ""},
		"the VCN the intent names, its binding ended":   {true, accVCN, ""},
		"another VCN, while the intent's one has ended": {true, accOther, "DRIFT"},
	} {
		t.Run(name, func(t *testing.T) {
			run, err := accRun(t, accLedger(t, c.ended), c.vcn)
			if c.verdict == "" {
				// whatever the engine says of what it cannot compare, it is no conformance
				if err == nil {
					native := run.art.Steps[0]
					require.NotNil(t, native.OutputDigest)
					out, gerr := storeOf(t, run).Get(*native.OutputDigest)
					require.NoError(t, gerr)
					assert.Contains(t, string(out), `"verdict_object":"INCOMPLETE"`, "an unresolvable relation is no verified conformance")
					t.Logf("measured: the step ended with the output %s", out)
				} else {
					t.Logf("measured: the step failed: %v", err)
				}
				return
			}
			require.NoError(t, err)
			in := run.load(t)
			rec := onlyEvaluation(t, in, run)
			assert.Equal(t, evalhost.ReferencesContract, rec.ContractID)
			assert.Equal(t, evalrecord.Allowed, rec.Decision)
			out, gerr := storeOf(t, run).Get(*run.art.Steps[0].OutputDigest)
			require.NoError(t, gerr)
			var o bindmodule.Output
			require.NoError(t, json.Unmarshal(out, &o))
			assert.Equal(t, c.verdict, o.VerdictObject)
			bound, gerr := storeOf(t, run).Get(o.RecordDigest)
			require.NoError(t, gerr)
			var record boundrecord.Record
			require.NoError(t, json.Unmarshal(bound, &record))
			require.NotNil(t, record.Input.References)
			doc, gerr := storeOf(t, run).Get(record.Input.References.Digest)
			require.NoError(t, gerr, "the resolution is evidence of the step")
			parsed, perr := refresolve.Parse(doc)
			require.NoError(t, perr)
			assert.Equal(t, accScope, parsed.ScopeID)
			// the chain verifies, and the resolution is never passed on its digest: without the verifier's pin and the ledger it was made from, it is refused
			problems := in.verify().Problems
			require.NotEmpty(t, problems, fmt.Sprint(problems))
			assert.Contains(t, strings.Join(problems, "\n"), "REFERENCE_RESOLUTION_NOT_DERIVED")
		})
	}
}

// nativeReferences is the host function of the module run natively: the same source, the same document.
func nativeReferences(t *testing.T, ledger string) bindmodule.References {
	t.Helper()
	src := &ledgerReferences{path: ledger, realization: accRealization(), cfg: referenceResolutionConfig{ScopeID: accScope,
		ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace"}}}
	return func() ([]byte, error) {
		raw, err := src.Resolution(context.Background())
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"ok": true, "references_b64": raw, "references_sha256": boundrecord.Digest(raw)})
	}
}

const (
	accSubnetParent = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaprod"
	accSubnetOther  = "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaaother"
	accInstance     = "ocid1.instance.oc1.eu-frankfurt-1.aaaaaaaaexample"
	// accInstanceSchema is the schema of the instance in the isolated synthetic trust environment only: the unsigned compute working copy has
	// the subnet as no config member, and this variant gives it the one scalar reference the relation is judged through.
	accInstanceSchema = "spec:\n  identity: {namespace: \"cic:compute\", kind: InstanceOracleCloud, version: v0.1.0}\n  config_surface:\n    nodes:\n" +
		"      - {name: subnet_ref, shape_type: scalar, scalar_type: string, semantic_type: cic-reference, reference_target: \"cic:network:Subnet\", mandatory: true}\n" +
		"      - {name: shape, shape_type: scalar, scalar_type: string, mandatory: true}\n"
	accInstanceCorrespondence = "spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/3\n  source: {schema: \"cic:compute:InstanceOracleCloud\", version: v0.1.0}\n" +
		"  target: {representation: \"oci:core:Instance\", observed_kind: \"cic:compute:instance\"}\n  fields:\n" +
		"    - {source: subnet_ref, target: subnetId, operation: reference, parent: \"cic:network:Subnet\", read: effective_config}\n" +
		"    - {source: shape, target: shape, operation: direct}\n"
)

// accSubnetLedger is the ledger of a host that bound a subnet of the intent and another one, under a VCN that is bound, too.
func accSubnetLedger(t *testing.T, ended bool) string {
	t.Helper()
	dir := t.TempDir()
	l, err := approvalledger.Open(dir)
	require.NoError(t, err)
	digest := func(n string) string { return "sha256:" + strings.Repeat(n, 64)[:64] }
	bind := func(n, op, name, id string) approvalid.Ref {
		ref := approvalid.Ref{ApprovalDigest: digest(n), DecisionDigest: digest("d" + n), Target: op + "|create@" + accScope + "/" + name}
		require.NoError(t, l.ReserveCreate(context.Background(), ref))
		require.NoError(t, l.Complete(ref, 201, "e", "o"))
		require.NoError(t, l.BindCreated(ref.ApprovalDigest, approvalledger.Binding{Object: "obj|" + id, EvidenceDigest: digest("e" + n), Realization: accRealization()}))
		return ref
	}
	bind("a", "create_vcn", "prod-vcn", accVCN)
	prod := bind("b", "create_subnet", "prod-subnet", accSubnetParent)
	bind("c", "create_subnet", "other-subnet", accSubnetOther)
	if ended {
		del := approvalid.Ref{ApprovalDigest: digest("f"), DecisionDigest: digest("df"), Target: "delete_subnet|delete@" + accScope + "/prod-subnet/" + accSubnetParent}
		require.NoError(t, l.ReserveDelete(context.Background(), del, approvalledger.Deletion{Object: "obj|" + accSubnetParent, Logical: prod.Target, Creator: prod.ApprovalDigest}))
		require.NoError(t, l.Request(del, 202, "", "opc"))
		require.NoError(t, l.Release(del, approvalledger.Closing{EvidenceDigest: digest("1"), ClosingDigest: digest("2"), ClosingApprovalDigest: digest("3")}))
	}
	require.NoError(t, l.Close())
	return filepath.Join(dir, "approvals.ledger")
}

// accInstanceInput is the step input of an instance whose provider state names the subnet it is in.
func accInstanceInput(subnet string) map[string]any {
	in := accInput(accVCN)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	projection := `{"fields":[{"key":"subnet_ref","provenance":"authored","value":"cic-ref:` + accScope + `:prod-subnet"},{"key":"shape","provenance":"authored","value":"VM.Standard.E4.Flex"}]}`
	// the module derives the subnet from the VNIC attachment and reports it in the effective configuration, never in the state
	state := `{"id":"` + accInstance + `","compartmentId":"` + accScope + `","shape":"VM.Standard.E4.Flex"}`
	in["schema_b64"], in["object_projection_b64"], in["correspondence_b64"] = b64(accInstanceSchema), b64(projection), b64(accInstanceCorrespondence)
	in["observation_b64"] = b64(`{"state":` + state + `,"effective_config":{"subnetId":"` + subnet + `"},"provider_metadata":{"resource_id":"` + accInstance + `"}}`)
	in["observed_kind"], in["requested_resource_id"] = "cic:compute:instance", accInstance
	return in
}

func TestTheRelationOfAnInstanceToItsSubnetIsJudgedThroughTheHostsLedger(t *testing.T) {
	for name, c := range map[string]struct {
		ended   bool
		subnet  string
		verdict string
	}{
		"the subnet the intent names":                    {false, accSubnetParent, "CONFORMANT"},
		"another subnet the ledger also binds":           {false, accSubnetOther, "DRIFT"},
		"a subnet the ledger does not hold":              {false, "ocid1.subnet.oc1.eu-frankfurt-1.aaaaaaaanobody", "INCOMPLETE"},
		"the VCN's identifier where a subnet is named":   {false, accVCN, "INCOMPLETE"},
		"the subnet the intent names, its binding ended": {true, accSubnetParent, "INCOMPLETE"},
	} {
		t.Run(name, func(t *testing.T) {
			host, pin := realEvaluator(t)
			referenceSource.Store(&ledgerReferences{path: accSubnetLedger(t, c.ended), realization: accRealization(), cfg: referenceResolutionConfig{ScopeID: accScope,
				ParentSchemas: map[string]string{"create_vcn": "cic:network:NetworkSpace", "create_subnet": "cic:network:Subnet"}}})
			t.Cleanup(func() { referenceSource.Store(nil) })
			positionOf = func(context.Context) (ledgerpos.Record, bool) {
				n, head, err := referenceSource.Load().position()
				return ledgerpos.Record{LedgerSeq: n, LedgerHead: head}, err == nil
			}
			t.Cleanup(func() { positionOf = defaultPositionOf })
			run, err := runBinding(t, bindingRun{host: host, pin: pin, granted: true, guest: buildBindModule(t), operation: "bind", payload: accInstanceInput(c.subnet), mutate: reactorProfile, refs: true})
			require.NoError(t, err)
			out, gerr := storeOf(t, run).Get(*run.art.Steps[0].OutputDigest)
			require.NoError(t, gerr)
			var o bindmodule.Output
			require.NoError(t, json.Unmarshal(out, &o))
			assert.Equal(t, c.verdict, o.VerdictObject)
		})
	}
}
