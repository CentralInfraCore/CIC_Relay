package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/tetratelabs/wazero/api"

	"centralrelay/core/cabinet"
	"centralrelay/pkg/evidencestore"
	"centralrelay/pkg/hostsign"
	"centralrelay/pkg/hostsign/ociprofile"
)

// cic-flow.send (O-1 WP-04, contract 03-sign-send-contract.md). The guest describes the request
// structurally; everything security-relevant happens here, on the host side, in the fixed order
// implemented by pkg/hostsign.Engine. This file is the composition root: it is the only place
// that joins the generic seam, the provider profile (ociprofile), the Vault signer and the
// per-module manifest.

// sendConfig is the OPERATOR configuration of cic-flow.send. It is not part of any module artifact
// and not guest-supplied; without it a module that imports cic-flow.send is rejected at load.
type sendConfig struct {
	policy   hostsign.Policy
	profiles []hostsign.Profile
	// keyID is the provider key identifier the signing profile puts into the Authorization header
	// (OCI: <tenancy OCID>/<user OCID>/<fingerprint>). The guest names neither key nor identifier.
	keyID string
}

// loadSendConfig reads the operator deployment policy (JSON, hostsign.Policy) and validates it.
func loadSendConfig(policyPath, keyID string) (*sendConfig, error) {
	raw, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, fmt.Errorf("cic-flow.send policy: %w", err)
	}
	var p hostsign.Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("cic-flow.send policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("cic-flow.send policy: %w", err)
	}
	if keyID == "" {
		return nil, fmt.Errorf("cic-flow.send policy: CIC_OCI_SIGN_KEY_ID is required with CIC_HOSTSIGN_POLICY")
	}
	return &sendConfig{policy: p, profiles: []hostsign.Profile{ociprofile.New()}, keyID: keyID}, nil
}

// sendConfigFromEnv returns nil (send not configured) when CIC_HOSTSIGN_POLICY is unset.
func sendConfigFromEnv() (*sendConfig, error) {
	path := os.Getenv("CIC_HOSTSIGN_POLICY")
	if path == "" {
		return nil, nil
	}
	return loadSendConfig(path, os.Getenv("CIC_OCI_SIGN_KEY_ID"))
}

// configureSend installs the operator configuration; call once at startup.
func (r *cicFlowRegistry) configureSend(cfg *sendConfig) {
	r.mu.Lock()
	r.send = cfg
	r.mu.Unlock()
}

// handleMatches: a manifest secret handle matches a key_ref exactly or as "<prefix>/*".
func handleMatches(handle, ref string) bool {
	if handle == ref {
		return true
	}
	if prefix, ok := strings.CutSuffix(handle, "/*"); ok {
		rest, found := strings.CutPrefix(ref, prefix+"/")
		return found && rest != "" && !strings.Contains(rest, "/")
	}
	return false
}

// bindSend builds the per-module send engine from the operator config and the module's verified
// manifest. The module's manifest decides WHICH key refs it may use and which egress it has; the
// operator policy decides what may be sent where.
func (r *cicFlowRegistry) bindSend(m capabilityManifest, projectYAML []byte) (*hostsign.Engine, error) {
	r.mu.RLock()
	cfg := r.send
	r.mu.RUnlock()
	if cfg == nil {
		return nil, fmt.Errorf("module imports cic-flow.send but the operator configured no cic-flow.send policy (CIC_HOSTSIGN_POLICY)")
	}
	var mu sync.Mutex
	cache := map[string]hostsign.Signer{}
	keys := func(ref string) (hostsign.Key, bool) {
		allowed := false
		for _, s := range m.Secrets {
			if containsFold(s.Ops, "sign") && handleMatches(s.Handle, ref) {
				allowed = true
			}
		}
		if !allowed || r.resolve == nil {
			return hostsign.Key{}, false
		}
		mu.Lock()
		defer mu.Unlock()
		sg, ok := cache[ref]
		if !ok {
			s, err := r.resolve(ref)
			if err != nil {
				return hostsign.Key{}, false
			}
			sg, cache[ref] = s, s
		}
		return hostsign.Key{Signer: sg, KeyID: cfg.keyID}, true
	}
	sum := sha256.Sum256(projectYAML)
	return hostsign.NewEngine(hostsign.Config{
		Marker:   referenceMarker(),
		Held:     heldByLedger,
		Policy:   cfg.policy,
		Profiles: cfg.profiles,
		Keys:     keys,
		Egress: func(method, host string, port int, path string) bool {
			return m.Egress.allows(method, host, port, path)
		},
		Doer: r.doer,
		// the raw response of a retained operation goes into the step's own evidence collection
		Evidence: stepEvidence,
		// the host boundary enforces the operator's authenticated realization context; with none configured every send is denied
		Realization: engineRealization(),
		// INTERIM: the digest of the verified project.yaml stands in for the ABI profile digest until the
		// WP-03 profile artifact exists (recorded as profile_digest).
		ProfileDigest: "sha256:" + hex.EncodeToString(sum[:]),
	})
}

// makeSendFn is the cic-flow.send host function: the guest's structured JSON request is handled by
// the module's engine; the answer is the guest-visible response (never a signature or Authorization).
func makeSendFn(deps cicFlowDeps) func(context.Context, api.Module, uint32, uint32, uint32, uint32) int32 {
	return func(ctx context.Context, mod api.Module, reqPtr, reqLen, outPtr, outLen uint32) int32 {
		if deps.send == nil {
			return gitWriteError(mod, outPtr, outLen, "cic-flow.send: not granted to this module")
		}
		view, ok := mod.Memory().Read(reqPtr, reqLen)
		if !ok {
			return gitWriteError(mod, outPtr, outLen, "bad request memory")
		}
		raw := append([]byte(nil), view...)
		return gitWriteJSON(mod, outPtr, outLen, json.RawMessage(routeSend(ctx, deps.send, raw)))
	}
}

// proposalIntentOperation is the intent operation of a module's proposal. It names no send policy and no send policy may be given it:
// a request under it is only ever taken by a proposal run, never handed to the engine, so a proposal cannot become a send by an
// operator's policy, a workflow step or a module's choice.
const proposalIntentOperation = "cic.propose"

// routeSend is what the send host function does with a request: in a proposal run the host takes it and sends nothing; anywhere else a
// request that names the proposal intent is refused before the engine, and every other request is the engine's.
func routeSend(ctx context.Context, engine interface {
	Handle(context.Context, []byte) []byte
}, raw []byte) []byte {
	if capture, ok := cabinet.ProposalCaptureFrom(ctx); ok {
		return takeProposal(capture, raw)
	}
	var probe struct {
		Intent struct {
			Operation string `json:"operation"`
		} `json:"intent"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.Intent.Operation == proposalIntentOperation {
		return []byte(`{"v":1,"outcome":"failed","failure":{"code":"PROPOSAL_OUTSIDE_PROPOSAL_RUN"}}`)
	}
	return engine.Handle(ctx, raw)
}

// stepEvidence is the evidence collection of the step a call belongs to.
func stepEvidence(ctx context.Context) (hostsign.Collector, bool) {
	bag, ok := evidencestore.BagFrom(ctx)
	if !ok {
		return nil, false
	}
	return bag, true
}

// engineRealization is the realization binding of the send engines: the admitted context's host and API base path, or, with no
// context admitted, the fail-closed marker that denies every request (REALIZATION_REQUIRED).
func engineRealization() *hostsign.Realization {
	if admittedRealization == nil {
		return &hostsign.Realization{}
	}
	c := admittedRealization.Context
	return &hostsign.Realization{Digest: admittedRealization.Digest, Host: c.Host, BasePath: c.BasePath, Document: admittedRealization.Raw, Scope: c.ScopeID}
}

// takeProposal answers a request of a proposal run: the first request is taken and answered "captured", any other is refused. The
// answer has the shape of a send answer and no field that says anything about the provider, because nothing was sent.
func takeProposal(c *cabinet.ProposalCapture, raw []byte) []byte {
	var probe struct {
		V int `json:"v"`
	}
	if json.Unmarshal(raw, &probe) != nil || probe.V != 1 {
		return []byte(`{"v":1,"outcome":"failed","failure":{"code":"PROPOSAL_MALFORMED"}}`)
	}
	if !c.Take(raw) {
		return []byte(`{"v":1,"outcome":"failed","failure":{"code":"PROPOSAL_EXTRA"}}`)
	}
	return []byte(`{"v":1,"outcome":"captured"}`)
}
