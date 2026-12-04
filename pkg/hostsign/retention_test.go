// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package hostsign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memCollector keeps what it is given until it has taken room objects.
type memCollector struct {
	room    int
	objects [][]byte
}

func (c *memCollector) Add(b []byte) (string, error) {
	if len(c.objects) >= c.room {
		return "", errors.New("full")
	}
	c.objects = append(c.objects, append([]byte(nil), b...))
	return sha(b), nil
}

const retainedContext = `{"context":"bytes"}`

func retaining(c *Config, col Collector, have bool) {
	c.Policy.Operations["observe"] = OperationPolicy{Methods: []string{"GET"}, PathTemplate: "/20160918/vcns/{resource_id}", RetainResponse: true}
	c.Realization = &Realization{Digest: digD, Host: testHost, BasePath: "/20160918", Document: []byte(retainedContext)}
	c.Evidence = func(context.Context) (Collector, bool) { return col, have }
}

func TestARetainedResponseIsKeptWithThePolicyAndTheContext(t *testing.T) {
	col := &memCollector{room: 3}
	r := newRig(t, func(c *Config) { retaining(c, col, true) })
	resp, _ := r.do(t, baseReq())
	require.Equal(t, "completed", resp.Outcome)
	require.Len(t, col.objects, 3)
	assert.Equal(t, r.e.cfg.Policy.Bytes(), col.objects[0])
	assert.Equal(t, r.e.cfg.Policy.Digest(), sha(col.objects[0]), "the policy's address is its digest")
	assert.Equal(t, retainedContext, string(col.objects[1]))
	assert.Equal(t, cannedBd, string(col.objects[2]))
	assert.Equal(t, resp.HTTP.BodySHA256, sha(col.objects[2]))
}

func TestNothingIsSentWhenTheResponseCouldNotBeKept(t *testing.T) {
	cases := map[string]func(c *Config){
		"no collection at all":    func(c *Config) { retaining(c, nil, true); c.Evidence = nil },
		"the step collects none":  func(c *Config) { retaining(c, &memCollector{room: 3}, false) },
		"no realization context":  func(c *Config) { retaining(c, &memCollector{room: 3}, true); c.Realization = nil },
		"no context bytes":        func(c *Config) { retaining(c, &memCollector{room: 3}, true); c.Realization.Document = nil },
		"no room for the policy":  func(c *Config) { retaining(c, &memCollector{room: 0}, true) },
		"no room for the context": func(c *Config) { retaining(c, &memCollector{room: 1}, true) },
	}
	for name, mut := range cases {
		r := newRig(t, mut)
		resp, _ := r.do(t, baseReq())
		assert.Equal(t, "denied", resp.Outcome, name)
		require.NotNil(t, resp.Denial, name)
		assert.Equal(t, CodeEvidenceUnavailable, resp.Denial.Code, name)
		r.assertNothingLeft(t)
	}
}

func TestAResponseThatIsNotKeptDoesNotReachTheGuest(t *testing.T) {
	r := newRig(t, func(c *Config) { retaining(c, &memCollector{room: 2}, true) })
	resp, raw := r.do(t, baseReq())
	assert.Equal(t, "failed", resp.Outcome)
	require.NotNil(t, resp.Failure)
	assert.Equal(t, CodeEvidenceNotKept, resp.Failure.Code)
	assert.Nil(t, resp.HTTP)
	assert.NotContains(t, string(raw), "vcn\\\"")
}

func TestAnOperationThatIsNotRetainedCollectsNothing(t *testing.T) {
	col := &memCollector{room: 3}
	r := newRig(t, func(c *Config) { c.Evidence = func(context.Context) (Collector, bool) { return col, true } })
	resp, _ := r.do(t, baseReq())
	assert.Equal(t, "completed", resp.Outcome)
	assert.Empty(t, col.objects)
}

func TestRetentionIsOnlyForAPlainRead(t *testing.T) {
	for name, op := range map[string]OperationPolicy{
		"another method":  {Methods: []string{"DELETE"}},
		"two methods":     {Methods: []string{"GET", "HEAD"}},
		"with query keys": {Methods: []string{"GET"}, QueryKeys: []string{"a"}},
	} {
		op.PathTemplate, op.RetainResponse = "/v/{resource_id}", true
		p := refPolicy()
		p.Operations = map[string]OperationPolicy{"observe": op}
		assert.ErrorContains(t, p.Validate(), "retain_response", name)
	}
	p := refPolicy()
	p.Operations = map[string]OperationPolicy{"observe": {Methods: []string{"GET"}, PathTemplate: "/v/{resource_id}", RetainResponse: true}}
	assert.NoError(t, p.Validate())
}

func TestThePolicyBytesAreTheCanonicalFormOfTheDigest(t *testing.T) {
	p := refPolicy()
	b := p.Bytes()
	require.True(t, strings.HasPrefix(string(b), PolicyHeader))
	sum := sha256.Sum256(b)
	assert.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), p.Digest())
	var back Policy
	require.NoError(t, json.Unmarshal(b[len(PolicyHeader):], &back))
	assert.Equal(t, p.Digest(), back.Digest())
	assert.NotContains(t, string(b), "retain_response", "a policy without retention keeps the digest it had")
}

func TestTheContextPermitsOnlyItsHostAndBasePath(t *testing.T) {
	rz := &Realization{Host: testHost, BasePath: "/20160918"}
	assert.True(t, rz.Permits(testHost, "/20160918/vcns/x"))
	assert.False(t, rz.Permits("other.example.com", "/20160918/vcns/x"))
	assert.False(t, rz.Permits(testHost, "/20200101/vcns/x"))
}
