package principal

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// What the host accepts as parts, the verifier accepts as the recorded form, and nothing else.
func TestTheTwoFormsAgree(t *testing.T) {
	for _, typ := range []string{"", TypeHuman, TypeService, TypeAgent, TypeSharedBearer, "bogus", "Service"} {
		for _, id := range []string{"", "op", "a/b", "a:b"} {
			for _, method := range []string{"", "bearer", "mtls"} {
				assert.Equal(t, Authenticated(typ, id, method), AuthenticatedRecord(typ+":"+id+"/"+method), "%q %q %q", typ, id, method)
			}
		}
	}
	assert.True(t, Authenticated("", "op", "test"))
	assert.False(t, Authenticated("", "op", "a/b"), "a method with the separator would be read as part of the id")
	for _, s := range []string{"", "unavailable", "none", ":/", "service:/bearer", ":op/", "bogus:op/bearer", "service:op", "op/bearer"} {
		assert.False(t, AuthenticatedRecord(s), "%q", s)
	}
}

// The id ends at the last separator: none, one at the start (no id) and one inside the id.
func TestTheSeparatorOfTheRecordedForm(t *testing.T) {
	assert.False(t, AuthenticatedRecord("service:op"), "no separator")
	assert.False(t, AuthenticatedRecord("service:/bearer"), "the separator first: no id")
	assert.False(t, AuthenticatedRecord("service:op/"), "the separator last: no method")
	assert.True(t, AuthenticatedRecord("service:a/bearer"), "a one-character id")
	assert.True(t, AuthenticatedRecord("service:/a/bearer"), "the id may begin with the separator")
}
