// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package evalrecord is the evaluation record the host writes for every evaluate call (WP4-HOST-3..5): its byte form
// CICEVALINTv1, its strict reader and its digest. The record carries the execution identity; the content identity (request,
// verdict, bound record, step output) does not (WP4-EXEC-4).
//
// Status: scaffold. No host writes it yet and no verifier reads it from an artifact.
package evalrecord

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Header is the first line of the byte form.
const Header = "CICEVALINTv1"

// The closed set of decisions.
const (
	// Allowed: the evaluator ran and its answer was accepted.
	Allowed = "allowed"
	// Denied: the call was refused before the evaluator ran.
	Denied = "denied"
	// Failed: the call was permitted and did not produce an accepted answer.
	Failed = "failed"
)

// ErrBadRecord is returned for a record, or bytes, that are not the CICEVALINTv1 form.
var ErrBadRecord = errors.New("EVALUATION_RECORD_INVALID")

// Record is one evaluation record. A nil member did not exist (WP4-FAIL-2).
type Record struct {
	// InteractionID is <execution_id>/<step_index>/<seq>.
	InteractionID string
	// Seq is the position in the step's interaction list, shared with the other interaction kinds.
	Seq int
	// Decision is Allowed, Denied or Failed.
	Decision string
	// Code is the refusal or failure code; nil exactly when allowed.
	Code *string
	// Operation is the step's requested operation.
	Operation string
	// ContractID is the evaluation contract.
	ContractID string
	// ExecutionID is the host-generated identity of the execution.
	ExecutionID string
	// WorkflowID is the workflow of the step.
	WorkflowID string
	// StepIndex is the step.
	StepIndex int
	// InputDigest is the step's input digest.
	InputDigest string
	// ModuleEnvelopeDigest is the release envelope of the calling module.
	ModuleEnvelopeDigest *string
	// ProfileDigest is the calling module's ABI profile digest.
	ProfileDigest *string
	// EvaluatorBinarySHA256 is the digest of the evaluator that was run, or was asked for.
	EvaluatorBinarySHA256 *string
	// EvaluatorPolicyDigest is the policy that was applied.
	EvaluatorPolicyDigest *string
	// BindingDigest is the digest of the input binding closed before the call.
	BindingDigest *string
	// RequestSHA256 is the digest of the request bytes.
	RequestSHA256 *string
	// ResponseSHA256 is the digest of the raw response bytes.
	ResponseSHA256 *string
	// VerdictDigest is the digest of the accepted verdict bytes.
	VerdictDigest *string
}

var (
	// a random (version 4) UUID in lower case
	executionIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	// digestRE is sha256: and 64 lowercase hex.
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// null is the written form of a member that did not exist.
const null = "null"

// field is one line of the byte form: a name and access to the member it carries.
type field struct {
	name     string
	text     *string  // required text member
	opt      **string // optional text member
	num      *int     // number member
	isDigest bool
}

// fields is the fixed order of the byte form (WP4-HOST-4).
func (r *Record) fields() []field {
	return []field{
		{name: "interaction_id", text: &r.InteractionID},
		{name: "seq", num: &r.Seq},
		{name: "decision", text: &r.Decision},
		{name: "code", opt: &r.Code},
		{name: "operation", text: &r.Operation},
		{name: "contract_id", text: &r.ContractID},
		{name: "execution_id", text: &r.ExecutionID},
		{name: "workflow_id", text: &r.WorkflowID},
		{name: "step_index", num: &r.StepIndex},
		{name: "input_digest", text: &r.InputDigest, isDigest: true},
		{name: "binding_module_envelope_digest", opt: &r.ModuleEnvelopeDigest, isDigest: true},
		{name: "profile_digest", opt: &r.ProfileDigest, isDigest: true},
		{name: "evaluator_binary_sha256", opt: &r.EvaluatorBinarySHA256, isDigest: true},
		{name: "evaluator_policy_digest", opt: &r.EvaluatorPolicyDigest, isDigest: true},
		{name: "intent.binding_digest", opt: &r.BindingDigest, isDigest: true},
		{name: "request_sha256", opt: &r.RequestSHA256, isDigest: true},
		{name: "response_sha256", opt: &r.ResponseSHA256, isDigest: true},
		{name: "verdict_digest", opt: &r.VerdictDigest, isDigest: true},
	}
}

// bad builds the refusal.
func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadRecord, fmt.Sprintf(format, a...))
}

// plain accepts a non-empty value of printable ASCII.
func plain(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// check enforces the rules of the record that need nothing but the record.
func (r *Record) check() error {
	for _, f := range r.fields() {
		if f.num != nil {
			if *f.num < 0 {
				return bad("%s is negative", f.name)
			}
			continue
		}
		var v string
		if f.text != nil {
			v = *f.text
		} else {
			if *f.opt == nil {
				continue
			}
			v = **f.opt
			if v == null {
				return bad("%s: the text %q cannot be told from an absent member", f.name, null)
			}
		}
		if !plain(v) {
			return bad("%s is empty or not printable ASCII", f.name)
		}
		if f.isDigest && !digestRE.MatchString(v) {
			return bad("%s is not sha256:<64 lowercase hex>", f.name)
		}
	}
	if !executionIDRE.MatchString(r.ExecutionID) {
		return bad("execution_id is not a lower-case version 4 UUID")
	}
	if want := fmt.Sprintf("%s/%d/%d", r.ExecutionID, r.StepIndex, r.Seq); r.InteractionID != want {
		return bad("interaction_id must be %s", want)
	}
	switch r.Decision {
	case Allowed:
		if r.Code != nil {
			return bad("an allowed record carries no code")
		}
		for _, f := range r.fields() {
			if f.opt != nil && f.name != "code" && *f.opt == nil {
				return bad("an allowed record must carry %s", f.name)
			}
		}
	case Denied, Failed:
		if r.Code == nil {
			return bad("a %s record must carry a code", r.Decision)
		}
		if r.VerdictDigest != nil {
			return bad("a %s record has no accepted verdict", r.Decision)
		}
		if r.Decision == Denied && r.ResponseSHA256 != nil {
			return bad("a denied call has no response")
		}
	default:
		return bad("unknown decision")
	}
	return nil
}

// Bytes is the CICEVALINTv1 form: the header and one name=value line per member, in the fixed order.
func Bytes(r Record) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(Header + "\n")
	for _, f := range r.fields() {
		v := null
		if f.num != nil {
			v = strconv.Itoa(*f.num)
		} else if f.text != nil {
			v = *f.text
		} else if *f.opt != nil {
			v = **f.opt
		}
		b.WriteString(f.name + "=" + v + "\n")
	}
	return []byte(b.String()), nil
}

// Parse reads the CICEVALINTv1 form. Only the exact bytes Bytes would write are accepted.
func Parse(raw []byte) (Record, error) {
	var r Record
	fields := r.fields()
	lines := strings.Split(string(raw), "\n")
	if len(lines) != len(fields)+2 || lines[0] != Header || lines[len(lines)-1] != "" {
		return Record{}, bad("not a %s record of %d members", Header, len(fields))
	}
	for i, f := range fields {
		v, ok := strings.CutPrefix(lines[i+1], f.name+"=")
		if !ok {
			return Record{}, bad("line %d is not %s", i+2, f.name)
		}
		if f.num != nil {
			n, err := strconv.Atoi(v)
			if err != nil || strconv.Itoa(n) != v {
				return Record{}, bad("%s is not a canonical number", f.name)
			}
			*f.num = n
		} else if f.text != nil {
			*f.text = v
		} else if v != null {
			s := v
			*f.opt = &s
		}
	}
	if err := r.check(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// Digest is sha256:<hex> of Bytes; it is what enters the step's host interaction list digest.
func Digest(r Record) (string, error) {
	b, err := Bytes(r)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:]), nil
}
