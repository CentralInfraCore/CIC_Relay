package realization

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const good = `{"kind":"CICRealizationContext","version":1,"context_id":"oci-fra-obs","provider":"oci","region":"eu-frankfurt-1",` +
	`"host":"iaas.eu-frankfurt-1.oraclecloud.com","base_path":"/20160918","scope_id":"ocid1.compartment.oc1..aaaa"}`

func code(t *testing.T, raw, pin string) string {
	t.Helper()
	_, err := Admit([]byte(raw), pin)
	require.Error(t, err)
	var e *Error
	require.True(t, errors.As(err, &e))
	return e.Code
}

func TestAdmitsThePinnedObjectAndAddressesItByContent(t *testing.T) {
	a, err := Admit([]byte(good), Digest([]byte(good)))
	require.NoError(t, err)
	assert.Equal(t, Digest([]byte(good)), a.Digest)
	assert.Equal(t, "oci", a.Context.Provider)
	assert.Equal(t, "iaas.eu-frankfurt-1.oraclecloud.com", a.Context.Host)
	changed := strings.Replace(good, "eu-frankfurt-1.oraclecloud", "eu-amsterdam-1.oraclecloud", 1)
	assert.NotEqual(t, Digest([]byte(good)), Digest([]byte(changed)), "a different environment is a different address")
}

func TestNotPinned(t *testing.T) {
	other := strings.Replace(good, "oci-fra-obs", "oci-other", 1)
	assert.Equal(t, CodeNotPinned, code(t, other, Digest([]byte(good))), "valid, but not the pinned one")
	assert.Equal(t, CodeNotPinned, code(t, good, ""), "no pin: not 'accept anything'")
	assert.Equal(t, CodeNotPinned, code(t, good, "sha256:XYZ"))
	assert.Equal(t, CodeNotPinned, code(t, `not json`, Digest([]byte(good))), "an unpinned object is not even parsed")
}

func TestInvalidShapeAndValues(t *testing.T) {
	cases := map[string]string{
		"duplicate key":    strings.Replace(good, `"version":1,`, `"version":1,"version":2,`, 1),
		"unknown key":      strings.Replace(good, `"kind"`, `"extra":1,"kind"`, 1),
		"missing key":      strings.Replace(good, `,"scope_id":"ocid1.compartment.oc1..aaaa"`, ``, 1),
		"case-variant key": strings.Replace(good, `"host"`, `"Host"`, 1),
		"trailing data":    good + ` {}`,
		"wrong kind":       strings.Replace(good, "CICRealizationContext", "Other", 1),
		"wrong version":    strings.Replace(good, `"version":1`, `"version":2`, 1),
		"string version":   strings.Replace(good, `"version":1`, `"version":"1"`, 1),
		"bad context id":   strings.Replace(good, "oci-fra-obs", "OCI FRA", 1),
		"bad provider":     strings.Replace(good, `"provider":"oci"`, `"provider":""`, 1),
		"bad region":       strings.Replace(good, `"region":"eu-frankfurt-1"`, `"region":"EU"`, 1),
		"uppercase host":   strings.Replace(good, "iaas.eu", "IAAS.eu", 1),
		"host with a port": strings.Replace(good, "oraclecloud.com\"", "oraclecloud.com:443\"", 1),
		"host without dot": strings.Replace(good, "iaas.eu-frankfurt-1.oraclecloud.com", "localhost", 1),
		"relative path":    strings.Replace(good, "/20160918", "20160918", 1),
		"path with query":  strings.Replace(good, "/20160918", "/20160918?x=1", 1),
		"path with space":  strings.Replace(good, "/20160918", "/2016 0918", 1),
		"bad scope":        strings.Replace(good, "ocid1.compartment.oc1..aaaa", "has space", 1),
		"empty scope":      strings.Replace(good, "ocid1.compartment.oc1..aaaa", "", 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) { assert.Equal(t, CodeInvalid, code(t, raw, Digest([]byte(raw)))) })
	}
	assert.Contains(t, (&Error{Code: CodeInvalid, Message: "m"}).Error(), CodeInvalid)
}

const obsRes = "ocid1.vcn.oc1.eu-frankfurt-1.aaaa"

func obsDoc(id, meta, compartment string) string {
	state := `{"displayName":"x"`
	if id != "-" {
		state += `,"id":"` + id + `"`
	}
	if compartment != "-" {
		state += `,"compartmentId":"` + compartment + `"`
	}
	state += `}`
	metaDoc := `{"etag":"e1"}`
	if meta != "-" {
		metaDoc = `{"resource_id":"` + meta + `","etag":"e1"}`
	}
	return `{"state":` + state + `,"effective_config":{},"provider_metadata":` + metaDoc + `}`
}

func ctxOf(t *testing.T) Context {
	a, err := Admit([]byte(good), Digest([]byte(good)))
	require.NoError(t, err)
	return a.Context
}

// the observed object is the requested one in the context's scope, or the observation is not acceptable
func TestObservationIdentityIsCheckedBeforeItCanBecomeState(t *testing.T) {
	c := ctxOf(t)
	scope := c.ScopeID
	require.NoError(t, c.CheckObservation(obsRes, []byte(obsDoc(obsRes, obsRes, scope))), "positive control")

	for name, tc := range map[string]struct {
		doc, want string
		requested string
	}{
		"another object":                 {obsDoc("ocid1.vcn.oc1.eu-frankfurt-1.bbbb", obsRes, scope), CodeObservationResourceMismatch, obsRes},
		"metadata names another object":  {obsDoc(obsRes, "ocid1.vcn.oc1.eu-frankfurt-1.bbbb", scope), CodeObservationResourceMismatch, obsRes},
		"the requested object differs":   {obsDoc(obsRes, obsRes, scope), CodeObservationResourceMismatch, "ocid1.vcn.oc1.eu-frankfurt-1.cccc"},
		"another compartment":            {obsDoc(obsRes, obsRes, "ocid1.compartment.oc1..other"), CodeObservationScopeMismatch, obsRes},
		"no id in the state":             {obsDoc("-", obsRes, scope), CodeObservationIdentityMissing, obsRes},
		"no resource id in the metadata": {obsDoc(obsRes, "-", scope), CodeObservationIdentityMissing, obsRes},
		"no compartment in the state":    {obsDoc(obsRes, obsRes, "-"), CodeObservationIdentityMissing, obsRes},
		"empty id":                       {obsDoc("", obsRes, scope), CodeObservationIdentityMissing, obsRes},
		"id of the wrong type":           {strings.Replace(obsDoc(obsRes, obsRes, scope), `"id":"`+obsRes+`"`, `"id":7`, 1), CodeObservationIdentityMissing, obsRes},
		"compartment of the wrong type":  {strings.Replace(obsDoc(obsRes, obsRes, scope), `"compartmentId":"`+scope+`"`, `"compartmentId":["x"]`, 1), CodeObservationIdentityMissing, obsRes},
		"not json":                       {`nope`, CodeObservationIdentityMissing, obsRes},
		"trailing data":                  {obsDoc(obsRes, obsRes, scope) + ` {}`, CodeObservationIdentityMissing, obsRes},
		"nothing requested":              {obsDoc(obsRes, obsRes, scope), CodeObservationIdentityMissing, ""},
		"state is not an object":         {`{"state":"x","provider_metadata":{"resource_id":"` + obsRes + `"}}`, CodeObservationIdentityMissing, obsRes},
	} {
		t.Run(name, func(t *testing.T) {
			err := c.CheckObservation(tc.requested, []byte(tc.doc))
			require.Error(t, err)
			var e *Error
			require.True(t, errors.As(err, &e))
			assert.Equal(t, tc.want, e.Code)
		})
	}
}
