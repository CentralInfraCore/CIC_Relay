// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package o1verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ErrExecutionIDReused: two different chains of a verified set claim the same execution identity (WP4-EXEC-5).
var ErrExecutionIDReused = errors.New("EXECUTION_ID_REUSED")

// executionIDRE is a random (version 4) UUID in lower case.
var executionIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// checkExecutionIdentity checks the execution identity over the whole artifact (WP4-EXEC-1..3): if any step's context is
// a version 3 record, every step's context must be one, each must recompute to its reference, and all must carry the same
// well-formed identity. An artifact whose contexts are all version 2 carries no identity and is judged as before.
func checkExecutionIdentity(steps []any, opt Options, res *Result, fail func(string, ...any)) {
	var ids, unresolved []string
	older := 0
	for pos, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ref := str(st, "references.execution_context.digest")
		rec, have := opt.ExecutionContexts[ref]
		if !have {
			unresolved = append(unresolved, "execution_context:"+ref)
			continue
		}
		got, vals, v3, ok := contextDigest(rec)
		if !v3 {
			older++
			continue
		}
		if !ok {
			fail("EXECUTION_CONTEXT_RECORD_INCOMPLETE: step %d", pos)
			continue
		}
		if got != ref {
			fail("EXECUTION_CONTEXT_DIGEST_MISMATCH: step %d: recomputed %s, referenced %s", pos, got, ref)
			continue
		}
		id := vals[executionIDField]
		if !executionIDRE.MatchString(id) {
			fail("EXECUTION_ID_INVALID: step %d: %q is not a lower-case version 4 UUID", pos, id)
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return
	}
	for _, u := range unresolved {
		if !slices.Contains(res.UnresolvedReferences, u) {
			res.UnresolvedReferences = append(res.UnresolvedReferences, u)
		}
	}
	if older > 0 {
		fail("EXECUTION_CONTEXT_VERSION_MIXED: %d steps carry a context without an execution identity", older)
	}
	slices.Sort(ids)
	if distinct := slices.Compact(ids); len(distinct) > 1 {
		fail("EXECUTION_ID_INCONSISTENT: one artifact, several execution identities: %s", strings.Join(distinct, ", "))
	}
}

// ExecutionClaim is the execution identity one verified artifact claims.
type ExecutionClaim struct {
	// ExecutionID is the identity in the artifact's context records.
	ExecutionID string `json:"execution_id"`
	// ChainHash is the artifact's chain hash.
	ChainHash string `json:"chain_hash"`
}

// ClaimOf reads the execution claim of an artifact from its first step's context record. ok=false if the artifact carries
// no execution identity. It is meaningful only for an artifact Verify found no problem in.
func ClaimOf(doc []byte, contexts map[string]map[string]any) (ExecutionClaim, bool) {
	var art struct {
		ChainHash string `json:"chain_hash"`
		Steps     []struct {
			References struct {
				ExecutionContext struct {
					Digest string `json:"digest"`
				} `json:"execution_context"`
			} `json:"references"`
		} `json:"steps"`
	}
	if json.Unmarshal(doc, &art) != nil || len(art.Steps) == 0 {
		return ExecutionClaim{}, false
	}
	_, vals, v3, ok := contextDigest(contexts[art.Steps[0].References.ExecutionContext.Digest])
	if !v3 || !ok {
		return ExecutionClaim{}, false
	}
	return ExecutionClaim{ExecutionID: vals[executionIDField], ChainHash: art.ChainHash}, true
}

// CheckExecutionClaims refuses a set in which two different chains claim one execution identity. The same artifact
// presented twice is one execution.
func CheckExecutionClaims(claims []ExecutionClaim) error {
	chains := map[string]string{}
	for _, c := range claims {
		if prev, seen := chains[c.ExecutionID]; seen && prev != c.ChainHash {
			return fmt.Errorf("%w: %s is claimed by the chains %s and %s", ErrExecutionIDReused, c.ExecutionID, prev, c.ChainHash)
		}
		chains[c.ExecutionID] = c.ChainHash
	}
	return nil
}
