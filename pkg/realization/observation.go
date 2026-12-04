package realization

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Observation identity (O-1, owner requirement for the real OCI observation): a successful HTTP answer does not prove that the
// intended infrastructure object was observed. Before an observation may become an accepted state, the identity the provider
// REPORTS must be the identity that was REQUESTED and the scope the realization context names:
//
//	state.id                          == the requested resource id
//	provider_metadata.resource_id     == the requested resource id
//	state.compartmentId               == the context's scope_id
//
// Anything missing is a refusal (fail closed): an answer that does not say which object and which scope it is about proves
// nothing about either. This is the check itself, tested on fixtures; no component accepts observations in this build yet, so it
// is not wired into a production path (and says so).

// Result codes of the observation identity check.
const (
	// CodeObservationIdentityMissing: the observation does not carry the identity the check needs.
	CodeObservationIdentityMissing = "OBSERVATION_IDENTITY_MISSING"
	// CodeObservationResourceMismatch: the observed object is not the requested one.
	CodeObservationResourceMismatch = "OBSERVATION_RESOURCE_MISMATCH"
	// CodeObservationScopeMismatch: the observed object lies in another scope than the realization context's.
	CodeObservationScopeMismatch = "OBSERVATION_SCOPE_MISMATCH"
)

// CheckObservation checks the result member of an observe answer (`{"state":…,"effective_config":…,"provider_metadata":…}`)
// against the requested resource id and this context's scope.
func (c Context) CheckObservation(requestedResourceID string, result []byte) error {
	if requestedResourceID == "" {
		return fail(CodeObservationIdentityMissing, "no requested resource id to compare with")
	}
	dec := json.NewDecoder(bytes.NewReader(result))
	var obs struct {
		State    map[string]json.RawMessage `json:"state"`
		Metadata struct {
			ResourceID string `json:"resource_id"`
		} `json:"provider_metadata"`
	}
	if err := dec.Decode(&obs); err != nil {
		return fail(CodeObservationIdentityMissing, "the observation is not readable: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fail(CodeObservationIdentityMissing, "unexpected data after the observation")
	}
	str := func(field string) (string, bool) {
		raw, ok := obs.State[field]
		if !ok {
			return "", false
		}
		var s string
		if json.Unmarshal(raw, &s) != nil || s == "" {
			return "", false
		}
		return s, true
	}
	id, ok := str("id")
	if !ok {
		return fail(CodeObservationIdentityMissing, "the observed state carries no id")
	}
	if obs.Metadata.ResourceID == "" {
		return fail(CodeObservationIdentityMissing, "the observation metadata carries no resource id")
	}
	compartment, ok := str("compartmentId")
	if !ok {
		return fail(CodeObservationIdentityMissing, "the observed state carries no compartmentId")
	}
	if id != requestedResourceID || obs.Metadata.ResourceID != requestedResourceID {
		return fail(CodeObservationResourceMismatch, "observed %q (metadata %q), requested %q", id, obs.Metadata.ResourceID, requestedResourceID)
	}
	if compartment != c.ScopeID {
		return fail(CodeObservationScopeMismatch, "the object lies in scope %q, the realization context's is %q", compartment, c.ScopeID)
	}
	return nil
}
