// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package boundrecord

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/enginecli"
)

// The whole chain on the component boundary the Relay owns, with the REAL evaluator: the request this package's map builds is evaluated by the
// pinned binary through the enginecli client, the accepted result becomes the result binding, and the record verifies. Runs only when
// CIC_ENGINE_BIN names the evaluator (the same variable as the enginecli cross-repository tests); a missing binary is a SKIP, stated as one.
func TestTheRecordOfARealEvaluationVerifies(t *testing.T) {
	bin := os.Getenv("CIC_ENGINE_BIN")
	if bin == "" {
		t.Skip("SKIPPED: CIC_ENGINE_BIN is not set")
	}
	raw, err := os.ReadFile(bin)
	require.NoError(t, err)
	pinned := Digest(raw)
	c, err := enginecli.New(enginecli.Config{Path: bin, PinnedSHA256: pinned, ExpectedName: "cic-primitive-eval", Protocol: enginecli.ProtocolV2,
		Profile: enginecli.ProfilePoC, Timeout: 20 * time.Second, MaxRequestBytes: 4 << 20, MaxResponseBytes: 4 << 20})
	require.NoError(t, err)

	f := newFixture(t)
	res, err := c.Evaluate(context.Background(), f.in.Request)
	require.NoError(t, err)
	assert.Contains(t, string(res.Verdict), `"object":"CONFORMANT"`)
	result, err := ResultFrom(f.rec.Input, res, "store://v")
	require.NoError(t, err)
	rec := Seal(f.rec.Input, result)
	require.NoError(t, Verify(rec, f.in, ResultMaterial{Verdict: res.Verdict, PinnedBinaryDigest: pinned}))

	// the same record against a verdict of another request is refused: bytes swapped, digest kept
	other := newFixture(t)
	other.in.Request = requestFor(t, projection, f.in.OracleResponse, func(cov map[string]string) { cov["$.dnsLabel"] = "unobserved" })
	res2, err := c.Evaluate(context.Background(), other.in.Request)
	require.NoError(t, err)
	assert.Contains(t, string(res2.Verdict), `"object":"INCOMPLETE"`)
	assert.NotEqual(t, res.RequestDigest, res2.RequestDigest)
	err = Verify(rec, f.in, ResultMaterial{Verdict: res2.Verdict, PinnedBinaryDigest: pinned})
	assert.Equal(t, CodeVerdict, code(t, err).Code)
}

// With the same evaluator: a derived network request in which everything agrees is CONFORMANT, and the same request
// without the coverage of a list, or with it not observed, is INCOMPLETE however many other fields agree.
func TestAnAgreeingFieldDoesNotHideAnUnobservedList(t *testing.T) {
	bin := os.Getenv("CIC_ENGINE_BIN")
	if bin == "" {
		t.Skip("SKIPPED: CIC_ENGINE_BIN is not set")
	}
	raw, err := os.ReadFile(bin)
	require.NoError(t, err)
	c, err := enginecli.New(enginecli.Config{Path: bin, PinnedSHA256: Digest(raw), ExpectedName: "cic-primitive-eval", Protocol: enginecli.ProtocolV2,
		Profile: enginecli.ProfilePoC, Timeout: 20 * time.Second, MaxRequestBytes: 4 << 20, MaxResponseBytes: 4 << 20})
	require.NoError(t, err)
	_, m := networkBinding(t)
	res, err := c.Evaluate(context.Background(), m.Request)
	require.NoError(t, err)
	assert.Contains(t, string(res.Verdict), `"object":"CONFORMANT"`)
	const tags = `,{"coverage":"observed","path":"$.tags"}`
	for name, replacement := range map[string]string{"left out": "", "unobserved": `,{"coverage":"unobserved","path":"$.tags"}`} {
		res, err := c.Evaluate(context.Background(), editObservation(t, m.Request, tags, replacement))
		require.NoError(t, err, name)
		assert.Contains(t, string(res.Verdict), `"object":"INCOMPLETE"`, name)
	}
}
