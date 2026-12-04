// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package evalhost

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/evalrecord"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
)

func TestOnlyAGrantedStepCollectsAndAFailedCollectionFailsIt(t *testing.T) {
	ok := scope(policy(t))
	bag := evidencestore.NewBag()
	d, code := ok.Keep(bag, []byte("x"))
	assert.Equal(t, []string{sha([]byte("x")), ""}, []string{d, code})
	assert.Equal(t, CodeMissing, ok.Failure(), "collecting is not evaluating")
	assert.Len(t, bag.Objects(), 1)

	for name, c := range map[string]struct {
		s    *Scope
		bag  *evidencestore.Bag
		size int
		code string
	}{
		"not granted":  {scope(nil), bag, 1, CodeUnauthorized},
		"no bag":       {scope(policy(t)), nil, 1, CodeNotKept},
		"over a limit": {scope(policy(t)), bag, evidencestore.MaxObjectBytes + 1, CodeNotKept},
	} {
		d, code := c.s.Keep(c.bag, make([]byte, c.size))
		assert.Equal(t, []string{"", c.code}, []string{d, code}, name)
		assert.Equal(t, c.code, c.s.Failure(), name)
		_, _ = c.s.Keep(nil, nil)
		assert.Equal(t, c.code, c.s.Failure(), "%s: the first failure stays", name)
	}
}

// The host collects the bytes behind every digest its record names, and the policy it applied.
func TestTheHostCollectsWhatItsRecordNames(t *testing.T) {
	p := policy(t)
	run := func(s *Scope, r Runner, w []byte) (map[string]bool, evalrecord.Record) {
		bag, log := evidencestore.NewBag(), hostsign.NewLog()
		host(t, r, binary).Evaluate(evidencestore.WithBag(context.Background(), bag), s, log, w)
		held := map[string]bool{}
		for _, o := range bag.Objects() {
			held[sha(o)] = true
		}
		return held, records(t, log)[0]
	}
	check := func(held map[string]bool, rec evalrecord.Record) {
		for _, digest := range []*string{rec.BindingDigest, rec.RequestSHA256, rec.ResponseSHA256, rec.VerdictDigest, rec.EvaluatorPolicyDigest} {
			if digest != nil {
				assert.True(t, held[*digest], *digest)
			}
		}
	}
	held, rec := run(scope(p), &fakeRunner{res: accepted()}, wire(t, contract, binding(request).Bytes(), request))
	require.NotNil(t, rec.VerdictDigest)
	assert.True(t, held[p.Digest()])
	check(held, rec)
	// a refused call, before the request is read, still keeps the policy it was refused under
	held, rec = run(scope(p), &fakeRunner{}, []byte("x"))
	assert.Equal(t, evalrecord.Denied, rec.Decision)
	assert.True(t, held[p.Digest()])
	check(held, rec)
}

func TestEvidenceThatCanNotBeCollectedFailsTheEvaluation(t *testing.T) {
	full := evidencestore.NewBag()
	for i := 0; i < evidencestore.MaxObjects; i++ {
		_, err := full.Add([]byte{byte(i), byte(i >> 8), 'f'})
		require.NoError(t, err)
	}
	s, log := scope(policy(t)), hostsign.NewLog()
	a := host(t, &fakeRunner{res: accepted()}, binary).Evaluate(evidencestore.WithBag(context.Background(), full), s, log, wire(t, contract, binding(request).Bytes(), request))
	assert.Equal(t, Answer{Code: CodeNotKept}, a)
	assert.Equal(t, CodeNotKept, s.Failure())
	rec := records(t, log)[0]
	assert.Equal(t, evalrecord.Failed, rec.Decision)
	assert.Equal(t, CodeNotKept, *rec.Code)
}
