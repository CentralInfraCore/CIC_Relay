// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/objreqmap"
	"centralrelay/pkg/observation"
	"centralrelay/pkg/realization"
)

const (
	sizeSchema = "spec:\n  identity: {namespace: \"cic:compute\", kind: InstanceOracleCloud, version: v0.1.0}\n  config_surface:\n    nodes:\n" +
		"      - {name: cpu_cores, shape_type: scalar, scalar_type: integer}\n" +
		"      - {name: memory_mb, shape_type: scalar, scalar_type: integer}\n" +
		"      - {name: disk_gb, shape_type: scalar, scalar_type: integer}\n" +
		"      - {name: os_image, shape_type: scalar, scalar_type: string}\n"
	sizeCorr = "spec:\n  kind: ProviderCorrespondence\n  contract: cic-provider-correspondence/4\n  source: {schema: \"cic:compute:InstanceOracleCloud\", version: v0.1.0}\n" +
		"  target: {representation: \"oci:core:Instance\", observed_kind: \"cic:compute:instance\"}\n  fields:\n" +
		"    - {source: cpu_cores, operation: unprovable, reason: shape-dependent-ratio}\n" +
		"    - {source: memory_mb, target: shapeConfig, operation: scaled, path: [memoryInGBs], from_unit: GiB, to_unit: MiB}\n" +
		"    - {source: disk_gb, target: bootVolume, operation: scaled, path: [sizeInGBs], from_unit: GiB, to_unit: GiB, read: effective_config}\n" +
		"    - {source: os_image, target: sourceDetails, operation: nested, path: [imageId]}\n"
	sizeProj = `{"fields":[{"key":"cpu_cores","provenance":"authored","value":2},{"key":"memory_mb","provenance":"authored","value":16384},` +
		`{"key":"disk_gb","provenance":"authored","value":50},{"key":"os_image","provenance":"authored","value":"ocid1.image.oc1..x"}]}`
)

func sizeRequest(t *testing.T, members, eff string) (map[string]json.RawMessage, []objreqmap.Coverage) {
	t.Helper()
	c, err := objreqmap.ParseCorrespondence([]byte(sizeCorr))
	require.NoError(t, err)
	mapped, err := objreqmap.Map3([]byte(sizeSchema), []byte(sizeProj), c)
	require.NoError(t, err)
	raw := `{"state":{"id":"` + instID + `","compartmentId":"` + vcnScope + `","shape":"VM.Standard.E4.Flex"` + members + `},"effective_config":{` + eff +
		`},"provider_metadata":{"resource_id":"` + instID + `"}}`
	acc, err := observation.Accept(subnetRulesFn(t), instKind, instID, realization.Context{ScopeID: vcnScope}, observation.Outcome{Result: []byte(raw)})
	require.NoError(t, err)
	observed, request, derr := derivedRequest(mapped, c, acc, nil, vcnScope)
	require.Nil(t, derr)
	var req struct {
		Observation []objreqmap.Coverage `json:"observation"`
	}
	require.NoError(t, json.Unmarshal(request, &req))
	var side map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(observed, &side))
	return side, req.Observation
}

// The sizing fields are formed from what the provider reported and from nothing else: a value only where the path finds a number that
// converts to an exact integer in the declared unit, "unknown" for anything else, and the cpu count never, since the correspondence says
// it cannot be formed. No value is a default, and none is rounded.
func TestTheSizingFieldsAreFormedFromTheReportedValuesOrNotAtAll(t *testing.T) {
	good := `,"shapeConfig":{"ocpus":2,"memoryInGBs":16},"sourceDetails":{"sourceType":"image","imageId":"ocid1.image.oc1..x"}`
	eff := `"bootVolume":{"sizeInGBs":50}`
	for name, c := range map[string]struct {
		members, eff              string
		cpu, mem, disk, image     string // coverage
		memVal, diskVal, imageVal string // value, "" for none
	}{
		"all reported":              {good, eff, "unknown", "observed", "observed", "observed", "16384", "50", `"ocid1.image.oc1..x"`},
		"memory not a whole number": {`,"shapeConfig":{"memoryInGBs":16.0001},"sourceDetails":{"imageId":"i"}`, eff, "unknown", "unknown", "observed", "observed", "", "50", `"i"`},
		"memory missing":            {`,"shapeConfig":{"ocpus":2},"sourceDetails":{"imageId":"i"}`, eff, "unknown", "unknown", "observed", "observed", "", "50", `"i"`},
		"memory is a string":        {`,"shapeConfig":{"memoryInGBs":"16"},"sourceDetails":{"imageId":"i"}`, eff, "unknown", "unknown", "observed", "observed", "", "50", `"i"`},
		"shape config absent":       {`,"sourceDetails":{"imageId":"i"}`, eff, "unknown", "unknown", "observed", "observed", "", "50", `"i"`},
		"no boot volume derived":    {good, ``, "unknown", "observed", "unobserved", "observed", "16384", "", `"ocid1.image.oc1..x"`},
		"boot volume of no size":    {good, `"bootVolume":{"id":"v"}`, "unknown", "observed", "unknown", "observed", "16384", "", `"ocid1.image.oc1..x"`},
		"boot volume size is null":  {good, `"bootVolume":{"sizeInGBs":null}`, "unknown", "observed", "unknown", "observed", "16384", "", `"ocid1.image.oc1..x"`},
		"no image":                  {`,"shapeConfig":{"memoryInGBs":16},"sourceDetails":{"sourceType":"bootVolume"}`, eff, "unknown", "observed", "observed", "unknown", "16384", "50", ""},
	} {
		side, cov := sizeRequest(t, c.members, c.eff)
		for field, want := range map[string]string{"cpu_cores": c.cpu, "memory_mb": c.mem, "disk_gb": c.disk, "os_image": c.image} {
			assert.Equal(t, want, coverageOf(cov, "$."+field), name+" "+field)
		}
		assert.NotContains(t, side, "cpu_cores", name+": the cpu count is never formed")
		for field, want := range map[string]string{"memory_mb": c.memVal, "disk_gb": c.diskVal, "os_image": c.imageVal} {
			if want == "" {
				assert.NotContains(t, side, field, name+" "+field)
			} else {
				assert.JSONEq(t, want, string(side[field]), name+" "+field)
			}
		}
	}
}

// The map of a version 4 correspondence is its own, reads references as the map of version 3 does, and no other map does.
func TestTheMapOfVersionFourIsItsOwnAndReadsReferences(t *testing.T) {
	for id, want := range map[string]bool{objreqmap.MapID: false, objreqmap.MapID2: false, objreqmap.MapID4: false, objreqmap.MapID5: true, objreqmap.MapID6: true, "": false} {
		assert.Equal(t, want, mapReadsReferences(id), id)
	}
	m := InputMaterial{SchemaYAML: []byte(sizeSchema), ObjectProjection: []byte(sizeProj), Correspondence: []byte(sizeCorr)}
	_, _, id, err := mapObject(m, instKind)
	require.NoError(t, err)
	assert.Equal(t, objreqmap.MapID6, id)
	reads, err := ReadsReferences(m, instKind)
	require.NoError(t, err)
	assert.True(t, reads)
	m.Correspondence = []byte(subnetCorr)
	m.SchemaYAML, m.ObjectProjection = []byte(subnetSch), []byte(subnetProj)
	_, _, id, err = mapObject(m, subnetKind)
	require.NoError(t, err)
	assert.Equal(t, objreqmap.MapID5, id, "a version 3 correspondence keeps its map")
}
