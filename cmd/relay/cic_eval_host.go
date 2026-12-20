// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/enginecli"
	"centralrelay/pkg/evalhost"
	"centralrelay/pkg/evalpolicy"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
)

// WP4: the "cic-eval" host module and its operator configuration. The one host function, evaluate, is authorised by the
// step's evaluation scope, which only the cabinet puts into the call context (WP4-AUTH); which executable answers is the
// operator's configuration, and whether it may is the admitted evaluator policy's.

const (
	// evaluatorPolicyEnv is the path of the evaluator policy; its digest must be listed by the pinned trust bundle.
	evaluatorPolicyEnv = "CIC_EVALUATOR_POLICY"
	// evaluatorPathEnv and evaluatorPinEnv name the executable of the evaluation contract and its sha256:<hex> pin.
	evaluatorPathEnv = "CIC_EVALUATOR_PATH"
	// evaluatorPinEnv is the pin of that executable.
	evaluatorPinEnv = "CIC_EVALUATOR_SHA256"
)

// engineProcessContract is the one evaluation contract the relay can drive: the protocol 2 process boundary.
const engineProcessContract = "cic-eval/engine-process@2"

// The bounds of one evaluation; the step's profile limits apply around them.
const (
	// evaluatorTimeout bounds one run of the executable.
	evaluatorTimeout = 30 * time.Second
	// evaluatorMaxRequest bounds the request bytes.
	evaluatorMaxRequest = 1 << 20
	// evaluatorMaxResponse bounds the answer bytes.
	evaluatorMaxResponse = 4 << 20
	// evaluateMaxWire bounds the call a guest can hand over: both members in base64, and the frame.
	evaluateMaxWire = 2*evaluatorMaxRequest + 64<<10
)

// evalHostFromEnv builds the host of the configured executable. Nothing configured: a host without evaluators, which refuses
// every contract.
func evalHostFromEnv() (*evalhost.Host, error) {
	path, pin := strings.TrimSpace(os.Getenv(evaluatorPathEnv)), strings.TrimSpace(os.Getenv(evaluatorPinEnv))
	if path == "" && pin == "" {
		return evalhost.New(nil)
	}
	if path == "" || pin == "" {
		return nil, fmt.Errorf("%s and %s are set together or not at all", evaluatorPathEnv, evaluatorPinEnv)
	}
	client, err := enginecli.New(enginecli.Config{Path: path, PinnedSHA256: pin, Protocol: enginecli.ProtocolV2, Profile: enginecli.ProfilePoC,
		RequireSelfContained: true, Timeout: evaluatorTimeout, MaxRequestBytes: evaluatorMaxRequest, MaxResponseBytes: evaluatorMaxResponse})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", evaluatorPathEnv, err)
	}
	host, err := evalhost.New(map[string]evalhost.Evaluator{engineProcessContract: {BinarySHA256: pin, Runner: client},
		evalhost.ReferencesContract: {BinarySHA256: pin, Runner: client}})
	if err != nil {
		return nil, err
	}
	host.SetReferences(lateReferences{})
	return host, nil
}

// evaluatorPolicyFromEnv admits the named evaluator policy against the digests the trust bundle accepts. Not named: nil,
// and every evaluate operation is refused. Named and not admissible: an error, at start-up (WP4-POL-3).
func evaluatorPolicyFromEnv(accepted []string) (*evalpolicy.Policy, error) {
	path := strings.TrimSpace(os.Getenv(evaluatorPolicyEnv))
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied trust-domain path
	if err != nil {
		return nil, fmt.Errorf("%s: %w", evaluatorPolicyEnv, err)
	}
	p, err := evalpolicy.Admit(raw, accepted)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", evaluatorPolicyEnv, err)
	}
	return p, nil
}

// evaluatorPolicySetter is the part of the cabinet service that takes the admitted policy.
type evaluatorPolicySetter interface {
	SetEvaluatorPolicy(*evalpolicy.Policy)
}

// installEvaluatorPolicy hands the admitted policy to the cabinet service, once the trust bundle is loaded.
func installEvaluatorPolicy(svc any, accepted []string) (*evalpolicy.Policy, error) {
	p, err := evaluatorPolicyFromEnv(accepted)
	if err != nil || p == nil {
		return nil, err
	}
	setter, ok := svc.(evaluatorPolicySetter)
	if !ok {
		return nil, errors.New("the cabinet service takes no evaluator policy")
	}
	setter.SetEvaluatorPolicy(p)
	return p, nil
}

// makeCICEvalHostSetupFn returns a HostSetupFn that registers the "cic-eval" host module, with the same call ABI as the
// "git" and "cic-flow" modules: (req_ptr, req_len, out_ptr, out_len) -> bytes written or -1.
func makeCICEvalHostSetupFn(host *evalhost.Host) func(ctx context.Context, r wazero.Runtime) error {
	return func(ctx context.Context, r wazero.Runtime) error {
		b := r.NewHostModuleBuilder("cic-eval")
		b.NewFunctionBuilder().
			WithFunc(makeEvaluateFn(host)).
			WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
			WithResultNames("n").
			Export("evaluate")
		b.NewFunctionBuilder().
			WithFunc(makeKeepFn()).
			WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
			WithResultNames("n").
			Export("keep")
		b.NewFunctionBuilder().
			WithFunc(makeReferencesFn(host)).
			WithParameterNames("req_ptr", "req_len", "out_ptr", "out_len").
			WithResultNames("n").
			Export("references")
		_, err := b.Instantiate(ctx)
		return err
	}
}

// makeEvaluateFn serves one evaluate call. The scope and the interaction list come from the call context, never from the
// guest. A call outside a recorded step is refused and can not be recorded; every other call is.
func makeEvaluateFn(host *evalhost.Host) func(context.Context, api.Module, uint32, uint32, uint32, uint32) int32 {
	return func(ctx context.Context, mod api.Module, reqPtr, reqLen, outPtr, outLen uint32) int32 {
		if cabinet.RefusedDuringInitialize(ctx) {
			return gitWriteJSON(mod, outPtr, outLen, evalhost.Answer{Code: evalhost.CodeUnauthorized})
		}
		scope, ok := cabinet.EvaluationScopeFrom(ctx)
		if !ok {
			return gitWriteJSON(mod, outPtr, outLen, evalhost.Answer{Code: evalhost.CodeUnauthorized})
		}
		var wire []byte
		if reqLen <= evaluateMaxWire {
			if view, ok := mod.Memory().Read(reqPtr, reqLen); ok {
				wire = append([]byte(nil), view...)
			}
		}
		log, _ := hostsign.LogFrom(ctx)
		return gitWriteJSON(mod, outPtr, outLen, host.Evaluate(ctx, scope, log, wire))
	}
}

// keepAnswer is what the keep call answers.
type keepAnswer struct {
	// OK is true when the object was collected.
	OK bool `json:"ok"`
	// Code is the refusal when not.
	Code string `json:"code,omitempty"`
	// Digest is the object's address.
	Digest string `json:"digest,omitempty"`
}

// makeKeepFn serves one keep call: the request bytes are one object of the step's evidence (WP4-STORE). The scope and the
// collection come from the call context, never from the guest.
func makeKeepFn() func(context.Context, api.Module, uint32, uint32, uint32, uint32) int32 {
	return func(ctx context.Context, mod api.Module, reqPtr, reqLen, outPtr, outLen uint32) int32 {
		if cabinet.RefusedDuringInitialize(ctx) {
			return gitWriteJSON(mod, outPtr, outLen, keepAnswer{Code: evalhost.CodeUnauthorized})
		}
		scope, ok := cabinet.EvaluationScopeFrom(ctx)
		if !ok {
			return gitWriteJSON(mod, outPtr, outLen, keepAnswer{Code: evalhost.CodeUnauthorized})
		}
		bag, _ := evidencestore.BagFrom(ctx)
		var view []byte
		readable := false
		if reqLen <= evidencestore.MaxObjectBytes {
			view, readable = mod.Memory().Read(reqPtr, reqLen)
		}
		if !readable {
			bag = nil // an object that can not be read is an object that is not kept
		}
		digest, code := scope.Keep(bag, view)
		return gitWriteJSON(mod, outPtr, outLen, keepAnswer{OK: code == "", Code: code, Digest: digest})
	}
}
