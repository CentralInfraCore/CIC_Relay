// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package registryrelease

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"regexp"

	"gopkg.in/yaml.v3"
)

// MaxBytes bounds one signed file.
const MaxBytes = 4 << 20

// releaseLine is where the signature blocks begin: `release:` at the start of a line.
var releaseLine = regexp.MustCompile(`(?m)^release:`)

// signed is a signed schema file taken apart.
type signed struct {
	content []byte   // the bytes the signatures cover
	digest  [32]byte // their SHA-256
	blocks  blocks
}

// blocks are the two signature blocks, with the members the signer writes and no others.
type blocks struct {
	Release struct {
		CreatedBy struct {
			Name        string `yaml:"name"`
			Email       string `yaml:"email"`
			Certificate string `yaml:"certificate"`
		} `yaml:"createdBy"`
		BuildHash string `yaml:"build_hash"`
		Sign      string `yaml:"sign"`
	} `yaml:"release"`
	Countersign struct {
		Authority struct {
			Name            string `yaml:"name"`
			Certificate     string `yaml:"certificate"`
			RootCertificate string `yaml:"root_certificate"`
		} `yaml:"authority"`
		SignedPayload string `yaml:"signed_payload"`
		Sign          string `yaml:"sign"`
		Workflow      string `yaml:"workflow"`
		TS            string `yaml:"ts"`
	} `yaml:"cic_countersign"`
}

// mapping reads raw as exactly one YAML document holding a mapping. A key written twice anywhere is refused.
func mapping(raw []byte) (map[string]any, bool) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var m map[string]any
	if dec.Decode(&m) != nil || m == nil {
		return nil, false
	}
	var more any
	return m, errors.Is(dec.Decode(&more), io.EOF)
}

// split takes a file apart: the signed content, then exactly the `release` and `cic_countersign` blocks, and nothing the
// signatures do not cover.
func split(raw []byte) (*signed, string) {
	if len(raw) > MaxBytes {
		return nil, CodeMalformed
	}
	at := releaseLine.FindIndex(raw)
	if at == nil {
		return nil, CodeNotSigned
	}
	content, tail := raw[:at[0]], raw[at[0]:]
	body, okBody := mapping(content)
	added, okAdded := mapping(tail)
	whole, okWhole := mapping(raw)
	if !okBody || !okAdded || !okWhole {
		return nil, CodeMalformed
	}
	release, _ := added["release"].(map[string]any)
	if _, other := release["envelope"]; other {
		return nil, CodeUnsupportedEnvelope
	}
	if len(added) != 2 || added["release"] == nil || added["cic_countersign"] == nil {
		return nil, CodeUncovered
	}
	for key, v := range added {
		if _, twice := body[key]; twice {
			return nil, CodeUncovered
		}
		body[key] = v
	}
	if !reflect.DeepEqual(body, whole) {
		return nil, CodeUncovered
	}
	s := &signed{content: content, digest: sha256.Sum256(content)}
	strict := yaml.NewDecoder(bytes.NewReader(tail))
	strict.KnownFields(true)
	if strict.Decode(&s.blocks) != nil {
		return nil, CodeUncovered
	}
	return s, ""
}
