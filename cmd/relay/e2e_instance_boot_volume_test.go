package main

// The real Oracle module's observation of the boot volume of a compute instance through the real send boundary: the attachment list of the
// instance, and the one volume that list names, each a record of the host. The independent verifier, given the module's pinned profile of
// version 2, derives the same capacity from the recorded chain. Everything here is SYNTHETIC: the provider's answers are written by the
// tests; nothing was measured against OCI.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/o1verify"
)

const (
	e2eBoot      = "ocid1.bootvolume.oc1.eu-frankfurt-1.aaaaboot"
	e2eBootOther = "ocid1.bootvolume.oc1.eu-frankfurt-1.bbbbboot"
)

// bootReadPolicy is the instance read policy with the two boot volume reads: the list of the attachments of the instance in its compartment
// and availability domain, and the read of the one volume that list names, admitted only under that identifier.
func bootReadPolicy() map[string]hostsign.OperationPolicy {
	ops := instanceReadPolicy(true)
	ops["observe-boot-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumeAttachments", Collection: true, RetainResponse: true,
		QueryKeys: []string{"compartmentId", "availabilityDomain", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"},
		QueryPin: map[string][]string{"availabilityDomain": {"AD-1"}}, ReadsFor: "observe", PagingHeader: "opc-next-page"}
	ops["observe-boot-volume"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/bootVolumes/{related_id}", RetainResponse: true, ReadsFor: "observe",
		RelatedFrom: "observe-boot-attachments", RelatedPick: "bootVolumeId", RelatedWhere: map[string]string{"instanceId": "$resource_id", "lifecycleState": "ATTACHED"},
		RelatedPattern: `^ocid1\.bootvolume\.[A-Za-z0-9._-]+$`}
	return ops
}

func bootList(entries ...[2]string) string {
	var l []map[string]any
	for _, e := range entries {
		l = append(l, map[string]any{"id": "ba-" + e[1], "instanceId": instanceOCID, "bootVolumeId": e[0], "lifecycleState": e[1], "availabilityDomain": "AD-1"})
	}
	b, _ := json.Marshal(l)
	return string(b)
}

func bootVolumeOf(t *testing.T, resp interface{}) map[string]any {
	t.Helper()
	out, err := json.Marshal(resp)
	require.NoError(t, err)
	var r struct {
		Result struct {
			Effective map[string]any `json:"effective_config"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(out, &r))
	v, _ := r.Result.Effective["bootVolume"].(map[string]any)
	return v
}

func observeBootE2E(t *testing.T, bootList, volume, next string, ops map[string]hostsign.OperationPolicy) (*e2eRun, *pathDoer, map[string]any) {
	t.Helper()
	instanceBootAnswers.attachments, instanceBootAnswers.volume, instanceBootAnswers.nextPage = bootList, volume, next
	t.Cleanup(func() {
		instanceBootAnswers.attachments, instanceBootAnswers.volume, instanceBootAnswers.nextPage = "", "", ""
	})
	run, doer, _, resp, err := observeInstanceOracle(t, instanceOCID, ops, attachmentList([3]any{"ATTACHED", 0, "ocid1.subnet.oc1.eu-frankfurt-1.aaaa"}), "")
	require.NoError(t, err)
	assert.Equal(t, "ok", providerResultOf(t, resp).Status)
	return run, doer, bootVolumeOf(t, resp.Results["observed"])
}

// With a policy that admits the two reads, the module reports the attached boot volume and its size; the host recorded the list and the volume
// read each under its own operation, the volume under the identifier the list named; and the verifier derives the same value from the record.
func TestTheInstanceObservationReportsTheBootVolumeAndItsSizeFromARecordedChain(t *testing.T) {
	list := bootList([2]string{e2eBoot, "ATTACHED"}, [2]string{e2eBootOther, "DETACHED"})
	vol := `{"id":"` + e2eBoot + `","sizeInGBs":50,"lifecycleState":"AVAILABLE"}`
	run, doer, bv := observeBootE2E(t, list, vol, "", bootReadPolicy())
	require.NotNil(t, bv)
	assert.Equal(t, e2eBoot, bv["id"])
	assert.EqualValues(t, 50, bv["sizeInGBs"])
	last := doer.seen[len(doer.seen)-1]
	assert.Contains(t, last, "/20160918/bootVolumes/"+e2eBoot)
	assert.Contains(t, strings.Join(doer.seen, "\n"), "/20160918/bootVolumeAttachments?availabilityDomain=AD-1&compartmentId=ocid1.compartment.oc1..aaaa&instanceId="+instanceOCID)
	var ops []string
	for _, recs := range run.load(t).interactions {
		for _, r := range recs {
			ops = append(ops, r["intent"].(map[string]any)["operation"].(string))
		}
	}
	assert.ElementsMatch(t, []string{"observe", "observe-attachments", "observe-boot-attachments", "observe-boot-volume"}, ops)
	res := run.load(t).verifyWithInstanceProfile(t)
	assert.Empty(t, res.Problems)
	assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, "%v", res.Problems)
}

// A chain the reads do not prove reports no boot volume, and the instance is still observed.
func TestTheInstanceObservationDoesNotInventABootVolumeItDidNotProve(t *testing.T) {
	good := `{"id":"` + e2eBoot + `","sizeInGBs":50}`
	for name, c := range map[string]struct {
		list, vol, next string
		ops             map[string]hostsign.OperationPolicy
	}{
		"the list is paged":            {bootList([2]string{e2eBoot, "ATTACHED"}), good, "p2", bootReadPolicy()},
		"two attached attachments":     {bootList([2]string{e2eBoot, "ATTACHED"}, [2]string{e2eBootOther, "ATTACHED"}), good, "", bootReadPolicy()},
		"no attached attachment":       {bootList([2]string{e2eBoot, "DETACHED"}), good, "", bootReadPolicy()},
		"a volume of another identity": {bootList([2]string{e2eBoot, "ATTACHED"}), `{"id":"` + e2eBootOther + `","sizeInGBs":50}`, "", bootReadPolicy()},
		"a volume without a size":      {bootList([2]string{e2eBoot, "ATTACHED"}), `{"id":"` + e2eBoot + `"}`, "", bootReadPolicy()},
		"a provider with no volume":    {bootList([2]string{e2eBoot, "ATTACHED"}), "", "", bootReadPolicy()},
		"a policy without the reads":   {bootList([2]string{e2eBoot, "ATTACHED"}), good, "", instanceReadPolicy(true)},
	} {
		run, doer, bv := observeBootE2E(t, c.list, c.vol, c.next, c.ops)
		assert.Nil(t, bv, name)
		res := run.load(t).verifyWithInstanceProfile(t)
		assert.Equal(t, o1verify.VerdictVerified, res.EvidenceVerdict, "%s: %v", name, res.Problems)
		_ = doer
	}
}

// The permission for the one identifier is no permission for another: a policy that admits the related read does not let the module read a
// volume the host did not derive in this step, and the host refuses it before anything is signed.
func TestTheHostRefusesABootVolumeReadTheListDidNotName(t *testing.T) {
	list := bootList([2]string{e2eBoot, "ATTACHED"})
	_, doer, bv := observeBootE2E(t, list, `{"id":"`+e2eBoot+`","sizeInGBs":50}`, "", bootReadPolicy())
	require.NotNil(t, bv)
	for _, seen := range doer.seen {
		assert.NotContains(t, seen, e2eBootOther)
	}
}
