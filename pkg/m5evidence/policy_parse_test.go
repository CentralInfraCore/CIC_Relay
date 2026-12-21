package m5evidence_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/m5evidence"
	"centralrelay/pkg/resolutionjudge"
)

// A policy file is strict: every member it knows is read into the pin it names, and anything it does not know, or that is not of the
// shape it needs, is refused with a message that names the member. Nothing is silently dropped.
func TestAPolicyFileIsReadStrictlyIntoItsPins(t *testing.T) {
	full := `{"pinned_current_bundle_digest":"sha256:x","writer_key_id":"k","pinned_contract_digests":["a","b",1],"record_signed_at":true,"supported_derivations":["d1"],"update_operation":"upd",
	"create_target":{"operation":"c","method":"POST","path":"/p","binding_digest":"b","scopes":["s"],"scope_path":"sp","name_path":"np","correlation_path":"cp",
		"references":{"vcn_id":"create_vcn"},"parent_fields":{"vcn_id":"vcnId"}},
	"delete_target":{"operation":"d","path_template":"/x/{resource_id}","binding_digest":"b","effects":["e"],"absence_operation":"list","min_observations":2,
		"dependents_path":"dep","accepted_statuses":[202,204],"refused_statuses":[409],"adopted":{}},
	"write_request":{"create":{"accepted_statuses":[201],"refused_statuses":[400]},
		"update":{"operation":"u","method":"PUT","path_template":"/t/{resource_id}","binding_digest":"ub","accepted_statuses":[200],"refused_statuses":[412]}},
	"update_state":{"id_field":"id","projection":{"tags.env":"freeformTags.env"}},
	"absence_judge":{"id_field":"id","state_field":"state","terminal_states":["GONE"],"progress_states":["GOING"]},
	"resolution_judge":{"operation":"o","name_field":"n","correlation_field":"c","read_operation":"r","read_path":"/r","scope_query_key":"s","name_query_key":"q","paging_header":"p"}}`
	p, err := m5evidence.ParsePolicy([]byte(full))
	require.NoError(t, err)
	assert.Equal(t, "k", p.WriterKeyID)
	assert.Equal(t, []string{"a", "b"}, p.PinnedContractDigests, "only the strings of the list are pins")
	assert.True(t, p.RecordSignedAt)
	assert.Equal(t, []string{"d1"}, p.SupportedDerivations)
	assert.Equal(t, "upd", p.UpdateOperation)
	require.NotNil(t, p.Create)
	assert.Equal(t, "POST", p.Create.Method)
	assert.Equal(t, []string{"s"}, p.Create.Scopes)
	assert.Equal(t, map[string]string{"vcn_id": "create_vcn"}, p.Create.References)
	assert.Equal(t, map[string]string{"vcn_id": "vcnId"}, p.Create.ParentFields)
	require.NotNil(t, p.Delete)
	assert.EqualValues(t, 2, p.Delete.MinObservations)
	assert.Equal(t, []int{202, 204}, p.Delete.AcceptedStatuses)
	assert.Equal(t, []int{409}, p.Delete.RefusedStatuses)
	require.NotNil(t, p.WriteRequest)
	assert.Equal(t, []int{201}, p.WriteRequest.CreateAccepted)
	assert.Equal(t, []int{400}, p.WriteRequest.CreateRefused)
	assert.Equal(t, "PUT", p.WriteRequest.UpdateMethod)
	assert.Equal(t, "/t/{resource_id}", p.WriteRequest.UpdatePathTemplate)
	assert.Equal(t, "ub", p.WriteRequest.UpdateBindingDigest)
	assert.Equal(t, []int{200}, p.WriteRequest.UpdateAccepted)
	assert.Equal(t, []int{412}, p.WriteRequest.UpdateRefused)
	require.NotNil(t, p.UpdateState)
	assert.Equal(t, "id", p.UpdateState.IDField)
	assert.Equal(t, map[string]string{"tags.env": "freeformTags.env"}, p.UpdateState.Projection)
	require.NotNil(t, p.Absence)
	assert.Equal(t, []string{"GONE"}, p.Absence.TerminalStates)
	judge, ok := p.Judge.(resolutionjudge.Judge)
	require.True(t, ok)
	assert.Equal(t, "o", judge.Operation)
	assert.Equal(t, "p", judge.PagingHeader)
	assert.Equal(t, "sha256:x", p.PinnedCurrentBundleDigest)

	for name, bad := range map[string]string{
		"not an object":                    `[]`,
		"a trailing document":              `{} {}`,
		"an unknown member":                `{"surprise":1}`,
		"create_target not an object":      `{"create_target":1}`,
		"create_target unknown member":     `{"create_target":{"surprise":1}}`,
		"references not an object":         `{"create_target":{"references":[]}}`,
		"a reference without an operation": `{"create_target":{"references":{"m":""}}}`,
		"a reference that is no string":    `{"create_target":{"references":{"m":1}}}`,
		"parent_fields not an object":      `{"create_target":{"parent_fields":[]}}`,
		"a parent field that is empty":     `{"create_target":{"parent_fields":{"m":""}}}`,
		"a parent field that is no string": `{"create_target":{"parent_fields":{"m":1}}}`,
		"delete_target not an object":      `{"delete_target":[]}`,
		"delete_target unknown member":     `{"delete_target":{"surprise":1}}`,
		"min_observations not an integer":  `{"delete_target":{"min_observations":"x"}}`,
		"accepted_statuses not a list":     `{"delete_target":{"accepted_statuses":1}}`,
		"refused_statuses not integers":    `{"delete_target":{"refused_statuses":["x"]}}`,
		"refused_statuses fractions":       `{"delete_target":{"refused_statuses":[1.5]}}`,
		"adopted not an object":            `{"delete_target":{"adopted":[]}}`,
		"adopted not empty":                `{"delete_target":{"adopted":{"x":1}}}`,
		"write_request not an object":      `{"write_request":[]}`,
		"write_request unknown kind":       `{"write_request":{"delete":{}}}`,
		"write_request kind not object":    `{"write_request":{"create":1}}`,
		"write_request unknown member":     `{"write_request":{"create":{"surprise":1}}}`,
		"write_request bad statuses":       `{"write_request":{"update":{"accepted_statuses":"x"}}}`,
		"create operation has no method":   `{"write_request":{"create":{"method":"POST"}}}`,
		"update_state not an object":       `{"update_state":[]}`,
		"update_state unknown member":      `{"update_state":{"surprise":1}}`,
		"absence_judge not an object":      `{"absence_judge":[]}`,
		"absence_judge unknown member":     `{"absence_judge":{"surprise":1}}`,
		"absence_judge without states":     `{"absence_judge":{"id_field":"id","state_field":"s"}}`,
		"resolution_judge not an object":   `{"resolution_judge":[]}`,
		"resolution_judge a member short":  `{"resolution_judge":{"operation":"o"}}`,
		"resolution_judge empty member":    `{"resolution_judge":{"operation":"","name_field":"n","correlation_field":"c","read_operation":"r","read_path":"/r","scope_query_key":"s","name_query_key":"q","paging_header":"p"}}`,
	} {
		_, err := m5evidence.ParsePolicy([]byte(bad))
		assert.Error(t, err, name)
	}
	_, err = m5evidence.ParsePolicy([]byte(`{"update_state":{"id_field":"id","projection":[]}}`))
	assert.Error(t, err, "a projection that is no object")
}
