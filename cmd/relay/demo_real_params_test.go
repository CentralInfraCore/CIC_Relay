package main

import (
	"encoding/json"
	"os"

	"centralrelay/pkg/hostsign"
)

// demoRealParamsEnv names the file of the real provider launch parameters of the instance of a real-OCI run. It is unset in
// every synthetic run and in every other test: with it unset nothing of the synthetic contract, intent or policy changes.
const demoRealParamsEnv = "CIC_REAL_INSTANCE_PARAMS"

// demoRealParams are the launch parameters that a real provider needs and the synthetic flow does not carry: the shape, the real
// availability domain name, the image with its boot volume size, the shape configuration and the VNIC details. They reach the
// provider only as members of the signed member contract (covered logical paths of the Decision's SCS), never beside it.
type demoRealParams struct {
	Shape              string         `json:"shape"`
	AvailabilityDomain string         `json:"availability_domain"`
	SourceDetails      map[string]any `json:"source_details"`
	// ShapeConfig is absent for a fixed shape (the Always Free micro shape has no shapeConfig): then no such member is declared or sent.
	ShapeConfig map[string]any `json:"shape_config,omitempty"`
	Vnic        map[string]any `json:"vnic"`
	// VCNName is the display name of the existing VCN the run adopts: the logical name the listing is matched against.
	VCNName string `json:"vcn_name"`
}

// realParams is the real launch parameters of this run, or nil in a synthetic run.
func realParams() *demoRealParams {
	path := os.Getenv(demoRealParamsEnv)
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		panic("real instance parameters: " + err.Error())
	}
	var p demoRealParams
	if err := json.Unmarshal(raw, &p); err != nil || p.Shape == "" || p.AvailabilityDomain == "" || p.SourceDetails == nil || p.Vnic == nil || p.VCNName == "" {
		panic("real instance parameters: incomplete or not JSON")
	}
	return &p
}

// instanceShapeOf and instanceADOf are the shape and the availability domain of the instance of this run.
func instanceShapeOf() string {
	if p := realParams(); p != nil {
		return p.Shape
	}
	return instanceShape
}

func instanceADOf() string {
	if p := realParams(); p != nil {
		return p.AvailabilityDomain
	}
	return instanceAD
}

// vcnNameOf is the logical name of the VCN of this run: the display name of the existing VCN in a real run.
func vcnNameOf() string {
	if p := realParams(); p != nil {
		return p.VCNName
	}
	return vcnName
}

// hostLimitsOf are the byte limits of the operator's host policy. A real provider keeps terminated instances in its listings for hours, so
// the listing the host retains can exceed the synthetic 4096 bytes; a real run uses 65536 (the limit the other measured flows already use).
// The request limit and the timeout are unchanged, and nothing else of the policy is loosened.
func hostLimitsOf() hostsign.Limits {
	if realParams() != nil {
		return hostsign.Limits{TimeoutMS: 2000, MaxRequestBytes: 4096, MaxResponseBytes: 65536}
	}
	return hostsign.Limits{TimeoutMS: 2000, MaxRequestBytes: 4096, MaxResponseBytes: 4096}
}
