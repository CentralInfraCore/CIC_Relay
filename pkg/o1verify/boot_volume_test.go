// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"centralrelay/pkg/hostsign"
)

const (
	bootListPath = "/20160918/bootVolumeAttachments"
	bootVolPath  = "/20160918/bootVolumes/"
	bvID         = "ocid1.bootvolume.oc1.eu-frankfurt-1.bvaaaa"
	bvOther      = "ocid1.bootvolume.oc1.eu-frankfurt-1.bvbbbb"
)

const bootProfile = `{"kind":"CICEffectiveConfigProfileV2","resource_kind":"synthetic:instance","operations":["observe"],"projection":["displayName"],"derivations":[` +
	`{"field":"bootVolume","rule":"select-related","read":"observe-boot-attachments","where":{"instanceId":"$resource_id","lifecycleState":"ATTACHED"},` +
	`"pick":"bootVolumeId","pattern":"^ocid1\\.bootvolume\\.","single_page_header":"opc-next-page","then_read":"observe-boot-volume","then_id":"id","then_pick":"sizeInGBs"}]}`

func bootAttachment(instance, volume, state string) string {
	b, _ := json.Marshal(map[string]any{"id": "att-" + state, "instanceId": instance, "bootVolumeId": volume, "lifecycleState": state})
	return string(b)
}

// bootCase is the observation of an object, the list of its boot volume attachments (one page), and the read of the one boot volume the list
// names, in the same step, under a policy that records headers.
func bootCase(t *testing.T, listBody, volBody, volumePath string) *originCase {
	c := goodOrigin()
	c.policy.RecordVersion = hostsign.RecordFormHeaders
	c.policy.RecordResponseHeaders = []string{"opc-next-page"}
	c.policy.ResponseHeaderAllowlist = []string{"opc-next-page"}
	c.policy.Operations["observe-boot-attachments"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: bootListPath, Collection: true, RetainResponse: true,
		QueryKeys: []string{"compartmentId", "instanceId"}, QueryBind: map[string]string{"instanceId": "resource_id", "compartmentId": "scope"}, ReadsFor: "observe", PagingHeader: "opc-next-page"}
	c.policy.Operations["observe-boot-volume"] = hostsign.OperationPolicy{Methods: []string{"GET"}, PathTemplate: bootVolPath + "{related_id}", RetainResponse: true, ReadsFor: "observe",
		RelatedFrom: "observe-boot-attachments", RelatedPick: "bootVolumeId", RelatedWhere: map[string]string{"instanceId": "$resource_id", "lifecycleState": "ATTACHED"},
		RelatedPattern: `^ocid1\.bootvolume\.[a-z0-9.-]+$`}
	empty := sha([]byte(""))
	objBodyDigest := sha([]byte(c.body))
	c.record["record_version"], c.record["query_sha256"] = json.Number("3"), empty
	c.record["response_headers_sha256"] = sha(hostsign.ResponseHeadersDocument(c.policy.RecordResponseHeaders, http.Header{}, true, &objBodyDigest))
	c.body = originBody
	c.result = `{"state":` + originBody + `,"effective_config":{"displayName":"prod","bootVolume":{"id":"` + bvID + `","sizeInGBs":50}},"provider_metadata":{"resource_id":"x"}}`
	listDigest, volDigest := sha([]byte(listBody)), sha([]byte(volBody))
	doc := hostsign.ResponseHeadersDocument(c.policy.RecordResponseHeaders, onePage(), true, &listDigest)
	volDoc := hostsign.ResponseHeadersDocument(c.policy.RecordResponseHeaders, http.Header{}, true, &volDigest)
	q := sha([]byte(hostsign.CanonicalQuery(map[string]string{"compartmentId": originScope, "instanceId": originRes})))
	list := map[string]any{"decision": "allowed", "method": "GET", "host": originHost, "status": json.Number("200"), "request_body_sha256": nil,
		"path_sha256": sha([]byte(bootListPath)), "response_body_sha256": listDigest, "record_version": json.Number("3"), "query_sha256": q,
		"response_headers_sha256": sha(doc), "intent": map[string]any{"operation": "observe-boot-attachments", "resource_id": originRes, "binding_digest": originBind}}
	vol := map[string]any{"decision": "allowed", "method": "GET", "host": originHost, "status": json.Number("200"), "request_body_sha256": nil,
		"path_sha256": sha([]byte(volumePath)), "response_body_sha256": volDigest, "record_version": json.Number("3"), "query_sha256": empty,
		"response_headers_sha256": sha(volDoc), "intent": map[string]any{"operation": "observe-boot-volume", "resource_id": originRes, "binding_digest": originBind}}
	c.more = []map[string]any{list, vol}
	c.profiles = [][]byte{[]byte(bootProfile)}
	c.after = func(c *originCase, ev originEvidence) {
		list["policy_digest"], vol["policy_digest"] = c.policy.Digest(), c.policy.Digest()
		ev[listDigest], ev[volDigest] = []byte(listBody), []byte(volBody)
		ev[sha(doc)], ev[sha(volDoc)] = doc, volDoc
	}
	return c
}

func goodBootList() string {
	return "[" + bootAttachment(originRes, bvID, "ATTACHED") + "," + bootAttachment(originRes, bvOther, "DETACHED") + "]"
}
func goodBootVol() string { return `{"id":"` + bvID + `","sizeInGBs":50,"lifecycleState":"AVAILABLE"}` }

// The capacity of the boot volume is derived from the recorded evidence only: the list read of this step names the one attached volume, the
// related read of that very identifier follows it in the same step under the pinned policy, its answer names the same identifier, and the
// module's {id, sizeInGBs} is exactly that. Anything the evidence does not show leaves the module's value without a basis.
func TestTheBootVolumeCapacityIsDerivedFromTheRecordedChainOrNotAtAll(t *testing.T) {
	t.Run("positive control", func(t *testing.T) {
		got := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID).run()
		assert.Empty(t, got.reason)
		assert.True(t, got.effective.checked)
		assert.Empty(t, got.effective.reason)
	})
	for name, c := range map[string]struct {
		build func() *originCase
		want  string
	}{
		"the module reports another size": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.result = strings.Replace(c.result, `"sizeInGBs":50`, `"sizeInGBs":500`, 1)
			return c
		}, ReasonEffectiveConfigMismatch},
		"the module reports another volume": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.result = strings.Replace(c.result, `"id":"`+bvID, `"id":"`+bvOther, 1)
			return c
		}, ReasonEffectiveConfigMismatch},
		"the module reports a volume with nothing derived": {func() *originCase {
			return bootCase(t, "["+bootAttachment(originRes, bvID, "DETACHED")+"]", goodBootVol(), bootVolPath+bvID)
		}, ReasonEffectiveConfigMismatch},
		"two attached attachments": {func() *originCase {
			return bootCase(t, "["+bootAttachment(originRes, bvID, "ATTACHED")+","+bootAttachment(originRes, bvOther, "ATTACHED")+"]", goodBootVol(), bootVolPath+bvID)
		}, ReasonEffectiveConfigMismatch},
		"the attachment is another instance's": {func() *originCase {
			return bootCase(t, "["+bootAttachment("ocid1.instance.oc1..other", bvID, "ATTACHED")+"]", goodBootVol(), bootVolPath+bvID)
		}, ReasonEffectiveConfigMismatch},
		"the answer names another volume": {func() *originCase {
			return bootCase(t, goodBootList(), `{"id":"`+bvOther+`","sizeInGBs":50}`, bootVolPath+bvID)
		}, ReasonEffectiveConfigMismatch},
		"the answer has no size": {func() *originCase {
			return bootCase(t, goodBootList(), `{"id":"`+bvID+`"}`, bootVolPath+bvID)
		}, ReasonEffectiveConfigMismatch},
		"the size is a string": {func() *originCase {
			c := bootCase(t, goodBootList(), `{"id":"`+bvID+`","sizeInGBs":"50"}`, bootVolPath+bvID)
			c.result = strings.Replace(c.result, `"sizeInGBs":50`, `"sizeInGBs":"50"`, 1)
			return c
		}, ReasonEffectiveConfigMismatch},
		"the size is negative": {func() *originCase {
			c := bootCase(t, goodBootList(), `{"id":"`+bvID+`","sizeInGBs":-50}`, bootVolPath+bvID)
			c.result = strings.Replace(c.result, `"sizeInGBs":50`, `"sizeInGBs":-50`, 1)
			return c
		}, ReasonEffectiveConfigMismatch},
		"the volume read is under another pinned policy": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			other := c.policy
			other.Limits.TimeoutMS = 7
			c.extraPolicies = []hostsign.Policy{other}
			c.pinPolicy = true
			inner := c.after
			c.after = func(c *originCase, ev originEvidence) {
				inner(c, ev)
				c.more[1]["policy_digest"] = other.Digest()
			}
			return c
		}, ReasonRelatedReadNotBound},
		"the policy's related read names another list": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			op := c.policy.Operations["observe-boot-volume"]
			op.RelatedFrom = "observe-other"
			c.policy.Operations["observe-boot-volume"] = op
			return c
		}, ReasonRelatedReadNotBound},
		"the policy's related read picks another member": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			op := c.policy.Operations["observe-boot-volume"]
			op.RelatedPick = "volumeId"
			c.policy.Operations["observe-boot-volume"] = op
			return c
		}, ReasonRelatedReadNotBound},
		"the answer repeats a key": {func() *originCase {
			return bootCase(t, goodBootList(), `{"id":"`+bvID+`","sizeInGBs":50,"sizeInGBs":60}`, bootVolPath+bvID)
		}, ReasonDuplicateKey},
		"the volume read was of another path": {func() *originCase {
			return bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvOther)
		}, ReasonRelatedReadNotBound},
		"no volume read": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.more = c.more[:1]
			return c
		}, ReasonRelatedReadNotBound},
		"the volume read came before the list read": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.more[0], c.more[1] = c.more[1], c.more[0]
			return c
		}, ReasonRelatedReadNotBound},
		"the volume read was of another instance": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.more[1]["intent"].(map[string]any)["resource_id"] = "ocid1.instance.oc1..other"
			return c
		}, ReasonRelatedReadNotBound},
		"the volume read has another binding": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.more[1]["intent"].(map[string]any)["binding_digest"] = sha([]byte("another"))
			return c
		}, ReasonTargetMismatch},
		"the volume read carried a query": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.more[1]["query_sha256"] = sha([]byte("x=y"))
			return c
		}, ReasonQueryMismatch},
		"the volume answer is not retained": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			inner := c.after
			c.after = func(c *originCase, ev originEvidence) {
				inner(c, ev)
				delete(ev, c.more[1]["response_body_sha256"].(string))
			}
			return c
		}, ReasonEvidenceNotRetained},
		"a profile of version 1 with the rule": {func() *originCase {
			c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
			c.profiles = [][]byte{[]byte(strings.Replace(bootProfile, "V2", "V1", 1))}
			return c
		}, ReasonEffectiveProfileNotPinned},
	} {
		t.Run(name, func(t *testing.T) {
			got := c.build().run()
			switch c.want {
			case ReasonRelatedReadNotBound, ReasonQueryMismatch, ReasonEvidenceNotRetained, ReasonTargetMismatch, ReasonEffectiveProfileNotPinned:
				assert.Equal(t, c.want, got.effective.reason)
			default:
				assert.Empty(t, got.reason)
				assert.Equal(t, c.want, got.effective.reason)
			}
		})
	}
}

// A read the policy does not declare as a related read is a read of the object itself: the observation is then bound to it, and the answer is not
// the object's.
func TestARelatedReadThePolicyDoesNotDeclareIsNoRelatedRead(t *testing.T) {
	c := bootCase(t, goodBootList(), goodBootVol(), bootVolPath+bvID)
	op := c.policy.Operations["observe-boot-volume"]
	op.RelatedFrom = ""
	c.policy.Operations["observe-boot-volume"] = op
	got := c.run()
	assert.NotEmpty(t, got.reason)
}

// A profile of version 1 keeps its meaning: it cannot carry the members of the new rule, and a profile of version 2 may carry the old rules.
func TestAVersionOneProfileCannotCarryTheRelatedRule(t *testing.T) {
	_, ok := parseProfile([]byte(bootProfile))
	assert.True(t, ok)
	for name, doc := range map[string]string{
		"the rule in version 1":       strings.Replace(bootProfile, "V2", "V1", 1),
		"then_read on another rule":   strings.Replace(relProfile, `"pick":"subnetId"`, `"pick":"subnetId","then_read":"x"`, 1),
		"no then_read":                strings.Replace(bootProfile, `"then_read":"observe-boot-volume",`, "", 1),
		"no then_id":                  strings.Replace(bootProfile, `"then_id":"id",`, "", 1),
		"no then_pick":                strings.Replace(bootProfile, `,"then_pick":"sizeInGBs"`, "", 1),
		"the same read twice":         strings.Replace(bootProfile, `"then_read":"observe-boot-volume"`, `"then_read":"observe-boot-attachments"`, 1),
		"no pattern for the identity": strings.Replace(bootProfile, `"pattern":"^ocid1\\.bootvolume\\.",`, "", 1),
	} {
		_, ok := parseProfile([]byte(doc))
		assert.False(t, ok, name)
	}
	_, ok = parseProfile([]byte(strings.Replace(relProfile, "V1", "V2", 1)))
	assert.True(t, ok, "a version 2 profile has the rules of version 1")
}
