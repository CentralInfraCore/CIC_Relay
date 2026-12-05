// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mappedVector struct{ Schema, Document, Projection, Receipt, Evidence, Correspondence, State, Mapped, Observed string }

// mappedMaterial is the network case of the reference vectors, observed with the given provider state.
func mappedMaterial(t *testing.T, state string) (InputMaterial, mappedVector) {
	t.Helper()
	raw, err := os.ReadFile("../materialization/testdata/vectors.json")
	require.NoError(t, err)
	var v struct{ Network mappedVector }
	require.NoError(t, json.Unmarshal(raw, &v))
	n := v.Network
	if state == "" {
		state = n.State
	}
	full := `{"id":"` + vcnID + `","compartmentId":"` + vcnScope + `",` + strings.TrimPrefix(state, "{")
	return InputMaterial{SchemaYAML: []byte(n.Schema), ObjectProjection: []byte(n.Projection), Receipt: []byte(n.Receipt), Evidence: []byte(n.Evidence),
		Correspondence: []byte(n.Correspondence), OracleResponse: answer(full), Rules: rules(t), Scope: realization.Context{ScopeID: vcnScope}}, n
}

// The reference mapping was written without this package: the mapped document and the observed side have to agree.
func TestAMappedObjectIsComparedUnderTheSchemasNames(t *testing.T) {
	m, v := mappedMaterial(t, "")
	doc, err := MappedDocument(m, vcnKind)
	require.NoError(t, err)
	assert.Equal(t, v.Mapped, string(doc))
	request, err := DeriveRequest(m, vcnKind, vcnID)
	require.NoError(t, err)
	var req struct {
		Observed    json.RawMessage
		Observation []struct{ Path, Coverage string }
	}
	require.NoError(t, json.Unmarshal(request, &req))
	assert.Equal(t, v.Observed, string(req.Observed))
	require.Len(t, req.Observation, 2)
	assert.Equal(t, "$.cidr_block", req.Observation[0].Path)
	assert.Equal(t, string(observation.Observed), req.Observation[0].Coverage)

	m.Request = request
	input, err := NewInput(m, meta)
	require.NoError(t, err)
	assert.Equal(t, objreqmap.MapID2, input.Map.Verifier.ID)
	assert.Equal(t, Digest(doc), input.Map.Digest)
	assert.Contains(t, string(doc), Digest(m.Correspondence), "the binding covers the correspondence through the mapped document")
	require.NoError(t, VerifyInput(input, m))

	// the same bytes without the correspondence, or with another one, are not this binding
	without := m
	without.Correspondence = nil
	assert.Equal(t, CodeMap, code(t, VerifyInput(input, without)).Code)
	other := m
	other.Correspondence = append([]byte("# another file\n"), m.Correspondence...)
	assert.Equal(t, CodeMap, code(t, VerifyInput(input, other)).Code)
}

func TestACorrespondenceThatDoesNotFitTheStepIsRefused(t *testing.T) {
	m, _ := mappedMaterial(t, "")
	_, err := DeriveRequest(m, "cic:network:subnet", vcnID)
	assert.Equal(t, CodeMap, code(t, err).Code)
	_, err = MappedDocument(m, "cic:network:subnet")
	require.Error(t, err)
	broken := m
	broken.Correspondence = []byte("spec: {}\n")
	_, err = DeriveRequest(broken, vcnKind, vcnID)
	assert.Equal(t, CodeMap, code(t, err).Code)
	for name, state := range map[string]string{
		"empty list": `{"cidrBlocks":[],"dnsLabel":"prod"}`,
		"number":     `{"cidrBlocks":[10],"dnsLabel":"prod"}`,
	} {
		m, _ := mappedMaterial(t, state)
		_, err := DeriveRequest(m, vcnKind, vcnID)
		assert.Equal(t, CodeObservation, code(t, err).Code, name)
	}
}
