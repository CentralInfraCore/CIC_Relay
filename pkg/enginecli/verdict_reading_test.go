package enginecli

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// A stored answer whose verdict could be read two ways is refused, whatever its last or first key says.
func TestAnAmbiguousVerdictIsRefused(t *testing.T) {
	request := []byte(`{}`)
	answer := func(verdict string) []byte {
		return []byte(`{"protocol":2,"engine":{"name":"e","version":"1","source":"s"},"path_scheme":"cic-path/1","identity_scheme":"cic-elemid/1","profile":"` +
			ProfilePoC + `","request_digest":"` + digest(request) + `","verdict_digest":"` + digest([]byte(verdict)) + `","verdict":` + verdict + `}`)
	}
	_, err := AcceptResponse(request, answer(`{"verdict_schema_version":4,"path_scheme":"cic-path/1"}`))
	assert.NoError(t, err, "the control: this answer is acceptable")
	for name, verdict := range map[string]string{
		"the version twice, the right one last": `{"verdict_schema_version":2,"verdict_schema_version":4,"path_scheme":"cic-path/1"}`,
		"the version in another spelling":       `{"Verdict_Schema_Version":4,"path_scheme":"cic-path/1"}`,
		"both spellings":                        `{"verdict_schema_version":4,"VERDICT_SCHEMA_VERSION":2,"path_scheme":"cic-path/1"}`,
		"a key twice deeper":                    `{"verdict_schema_version":4,"path_scheme":"cic-path/1","fields":{"a":1,"a":2}}`,
		"the version as a float":                `{"verdict_schema_version":4.0,"path_scheme":"cic-path/1"}`,
		"the path scheme in another spelling":   `{"verdict_schema_version":4,"Path_Scheme":"cic-path/1"}`,
	} {
		_, err := AcceptResponse(request, answer(verdict))
		assert.Error(t, err, name)
	}
}

// Only the verdict contract the evaluator 0.3.0 writes (version 4) is accepted, of a run and of a recorded answer alike. Evidence
// of the earlier contract (version 2) is verified with the verifier of its time; there is no fallback and no rewriting of a version.
func TestOnlyTheCurrentVerdictContractIsAccepted(t *testing.T) {
	request := []byte(`{}`)
	answer := func(verdict string) []byte {
		return []byte(`{"protocol":2,"engine":{"name":"e","version":"1","source":"s"},"path_scheme":"cic-path/1","identity_scheme":"cic-elemid/1","profile":"` +
			ProfilePoC + `","request_digest":"` + digest(request) + `","verdict_digest":"` + digest([]byte(verdict)) + `","verdict":` + verdict + `}`)
	}
	_, err := AcceptResponse(request, answer(`{"verdict_schema_version":4,"path_scheme":"cic-path/1"}`))
	assert.NoError(t, err, "the control: the current contract is accepted")
	assert.Equal(t, 4, VerdictSchemaVersion)
	for name, verdict := range map[string]string{
		"the superseded version 2":   `{"verdict_schema_version":2,"path_scheme":"cic-path/1"}`,
		"version 1":                  `{"verdict_schema_version":1,"path_scheme":"cic-path/1"}`,
		"version 3":                  `{"verdict_schema_version":3,"path_scheme":"cic-path/1"}`,
		"a later version 5":          `{"verdict_schema_version":5,"path_scheme":"cic-path/1"}`,
		"version 0":                  `{"verdict_schema_version":0,"path_scheme":"cic-path/1"}`,
		"a negative version":         `{"verdict_schema_version":-4,"path_scheme":"cic-path/1"}`,
		"the version as a string":    `{"verdict_schema_version":"4","path_scheme":"cic-path/1"}`,
		"the version as null":        `{"verdict_schema_version":null,"path_scheme":"cic-path/1"}`,
		"no version":                 `{"path_scheme":"cic-path/1"}`,
		"a version with a plus":      `{"verdict_schema_version":+4,"path_scheme":"cic-path/1"}`,
		"a version with a leading 0": `{"verdict_schema_version":04,"path_scheme":"cic-path/1"}`,
		"an exponent spelling":       `{"verdict_schema_version":4e0,"path_scheme":"cic-path/1"}`,
		"the superseded version first, the current one repeated": `{"verdict_schema_version":2,"verdict_schema_version":4,"path_scheme":"cic-path/1"}`,
		"the current version first, the superseded one repeated": `{"verdict_schema_version":4,"verdict_schema_version":2,"path_scheme":"cic-path/1"}`,
	} {
		_, err := AcceptResponse(request, answer(verdict))
		if assert.Error(t, err, name) {
			// a closed refusal either way: the verdict is not the current contract, or it is not a document that reads one way
			assert.Regexp(t, CodeProtocol+"|"+CodeMalformed, err.Error(), name)
		}
	}
}
