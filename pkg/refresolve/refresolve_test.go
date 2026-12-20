// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package refresolve

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	dig  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	vcnA = "ocid1.vcn.oc1.eu-frankfurt-1.aaaa"
	vcnB = "ocid1.vcn.oc1.eu-frankfurt-1.bbbb"
	net  = "cic:network:NetworkSpaceOracleCloud"
)

func doc(t *testing.T, scope string, entries ...Entry) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"kind": Kind, "contract": Contract, "scope_id": scope, "ledger_seq": 3, "ledger_head": "sha256:" + strings.Repeat("a", 64), "entries": entries})
	require.NoError(t, err)
	return raw
}

func entry(id, ref, state string) Entry {
	return Entry{ProviderID: id, ParentSchema: net, SemanticRef: ref, BindingDigest: dig, BindingOrigin: OriginAdopted, BindingState: state, EvidenceDigest: dig}
}

// An identifier resolves to the one reference a held binding gives; an identifier nobody bound, one whose binding ended and one two
// held bindings disagree about have none, and a document of another realization is refused whole.
func TestAnIdentifierResolvesOnlyThroughAHeldBindingOfThisRealization(t *testing.T) {
	d, err := Parse(doc(t, "scope-1", entry(vcnA, "prod-vcn", StateHeld), entry(vcnB, "old-vcn", StateEnded)))
	require.NoError(t, err)
	ref, ok, err := d.Resolve("scope-1", vcnA, net)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "prod-vcn", ref)
	for name, id := range map[string]string{"never bound": "ocid1.vcn.oc1.eu-frankfurt-1.cccc", "ended": vcnB} {
		_, ok, err := d.Resolve("scope-1", id, net)
		require.NoError(t, err, name)
		assert.False(t, ok, name)
	}
	_, ok, err = d.Resolve("scope-1", vcnA, "cic:network:SubnetOracleCloud")
	require.NoError(t, err)
	assert.False(t, ok, "a binding of another schema is no parent of this kind")
	_, _, err = d.Resolve("scope-2", vcnA, net)
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, CodeRealization, e.Code)

	_, err = Parse(doc(t, "scope-1", entry(vcnA, "one", StateHeld), entry(vcnA, "two", StateHeld)))
	require.Error(t, err, "two held bindings of one identifier are ambiguous: the document is refused, not read")
}

func TestTheDocumentIsClosed(t *testing.T) {
	good := string(doc(t, "scope-1", entry(vcnA, "prod-vcn", StateHeld)))
	for name, change := range map[string][2]string{
		"kind":      {Kind, "Other"},
		"contract":  {Contract, "cic-reference-resolution/2"},
		"unknown":   {`"entries"`, `"extra":1,"entries"`},
		"no scope":  {`"scope_id":"scope-1"`, `"scope_id":""`},
		"no seq":    {`"ledger_seq":3`, `"ledger_seq":0`},
		"no head":   {`"ledger_head":"sha256:` + strings.Repeat("a", 64) + `"`, `"ledger_head":""`},
		"state":     {`"binding_state":"held"`, `"binding_state":"maybe"`},
		"origin":    {`"binding_origin":"adopted"`, `"binding_origin":"found"`},
		"digest":    {`"evidence_digest":"` + dig + `"`, `"evidence_digest":"x"`},
		"no ref":    {`"semantic_ref":"prod-vcn"`, `"semantic_ref":""`},
		"trailing":  {`"scope-1"}`, `"scope-1"} {}`},
		"duplicate": {`"entries":[`, `"entries":[` + string(mustJSON(entry(vcnA, "prod-vcn", StateHeld))) + `,`},
	} {
		changed := strings.Replace(good, change[0], change[1], 1)
		require.NotEqual(t, good, changed, name)
		_, err := Parse([]byte(changed))
		var e *Error
		require.ErrorAs(t, err, &e, name)
		assert.Equal(t, CodeInvalid, e.Code, name)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
