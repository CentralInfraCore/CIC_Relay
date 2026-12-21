// Package synthetic is test support for the controlled write: an in-process SYNTHETIC provider and a synthetic trust world.
// Nothing in it is a real provider, a real Vault or a real signature: the provider is a few maps in memory that apply the three
// body semantics the synthetic member contract declares, and the world signs with throw-away P-256 keys. It is imported by
// tests only and is never linked into the relay binary.
package synthetic

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"

	"centralrelay/pkg/controlledwrite"
)

// ResourceID is the id of the one resource the synthetic provider holds.
const ResourceID = "thing-1"

// PathTemplate is the pinned write path of the synthetic provider.
const PathTemplate = "/synthetic/things/" + controlledwrite.ResourcePlaceholder

// Fault selects a failure the synthetic provider injects into the next Send.
type Fault int

// Faults of the synthetic provider.
const (
	// FaultNone is a normal answer.
	FaultNone Fault = iota
	// FaultTransportBeforeApply fails with a transport error before the write is applied.
	FaultTransportBeforeApply
	// FaultTransportAfterApply applies the write and then fails with a transport error (the answer is lost).
	FaultTransportAfterApply
	// FaultStatus answers with Provider.Status after applying nothing.
	FaultStatus
	// FaultStatusAfterApply applies the write and then answers with Provider.Status (the provider failed after it changed).
	FaultStatusAfterApply
	// FaultPanic panics inside Send.
	FaultPanic
)

// Provider is the SYNTHETIC provider: one resource with a replace-whole-map member (labels), a merge-keys member (options) and
// a replace-scalar member (size), an etag and a request log. It validates nothing of the module's intent, only the HTTP
// preconditions a real provider would, so that the controller's own checks are what stand between a request and a change.
type Provider struct {
	mu     sync.Mutex
	Labels map[string]any
	Opts   map[string]any
	Size   int
	etag   int
	// Fault and Status are the injected failure of the next Send; Fault resets to FaultNone after it fires.
	Fault  Fault
	Status int
	// Calls is every request the provider received, as received.
	Calls []controlledwrite.SendRequest
	// Applied counts the writes that changed the state.
	Applied int
}

// NewProvider returns a synthetic provider in a drifted state: labels env=drift, team=net, extra=x, stamp=t1.
func NewProvider() *Provider {
	return &Provider{
		Labels: map[string]any{"env": "drift", "team": "net", "extra": "x", "stamp": "t1"},
		Opts:   map[string]any{"a": float64(1), "c": float64(3), "locked": "L"},
		Size:   10, etag: 1,
	}
}

// ETag is the current etag of the resource.
func (p *Provider) ETag() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return "etag-" + strconv.Itoa(p.etag)
}

// Touch changes the resource behind everyone's back: another writer moved it, so every etag taken before is stale.
func (p *Provider) Touch() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Labels["stamp"] = "t2"
	p.etag++
}

// Observe returns the observed projection in the logical namespace of the synthetic contract.
func (p *Provider) Observe() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	o := map[string]any{"capacity": p.Size, "other.unrelated": "u"}
	for k, v := range p.Labels {
		o["tags."+k] = v
	}
	for k, v := range p.Opts {
		o["opts."+k] = v
	}
	return o
}

// Send implements controlledwrite.Sender.
func (p *Provider) Send(_ context.Context, req controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	cp := controlledwrite.SendRequest{Method: req.Method, Path: req.Path, Body: append([]byte(nil), req.Body...), Headers: map[string]string{}, Intent: req.Intent}
	for k, v := range req.Headers {
		cp.Headers[k] = v
	}
	p.Calls = append(p.Calls, cp)
	f := p.Fault
	p.Fault = FaultNone
	switch f {
	case FaultPanic:
		panic("synthetic provider panic")
	case FaultTransportBeforeApply:
		return controlledwrite.SendResult{}, errors.New("synthetic transport error")
	case FaultStatus:
		return controlledwrite.SendResult{Status: p.Status, OpcRequestID: "opc-fault"}, nil
	}
	res, err := p.apply(req)
	switch f {
	case FaultTransportAfterApply:
		return controlledwrite.SendResult{}, errors.New("synthetic transport error after the write")
	case FaultStatusAfterApply:
		return controlledwrite.SendResult{Status: p.Status, OpcRequestID: "opc-fault"}, nil
	}
	return res, err
}

// apply is the provider's own handling of a write: method and path, If-Match, then the three body semantics.
func (p *Provider) apply(req controlledwrite.SendRequest) (controlledwrite.SendResult, error) {
	if req.Method != "PUT" || req.Path != strings.Replace(PathTemplate, controlledwrite.ResourcePlaceholder, ResourceID, 1) {
		return controlledwrite.SendResult{Status: 404, OpcRequestID: "opc-404"}, nil
	}
	if req.Headers["if-match"] != "etag-"+strconv.Itoa(p.etag) {
		return controlledwrite.SendResult{Status: 412, OpcRequestID: "opc-412"}, nil
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(req.Body, &body); err != nil {
		return controlledwrite.SendResult{Status: 400, OpcRequestID: "opc-400"}, nil
	}
	for name, raw := range body {
		switch name {
		case "labels": // replace-whole-map
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				return controlledwrite.SendResult{Status: 400}, nil
			}
			p.Labels = m
		case "options": // merge-keys
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				return controlledwrite.SendResult{Status: 400}, nil
			}
			for k, v := range m {
				p.Opts[k] = v
			}
		case "size": // replace-scalar
			var n int
			if err := json.Unmarshal(raw, &n); err != nil {
				return controlledwrite.SendResult{Status: 400}, nil
			}
			p.Size = n
		default:
			return controlledwrite.SendResult{Status: 400, OpcRequestID: "opc-400"}, nil
		}
	}
	p.etag++
	p.Applied++
	return controlledwrite.SendResult{Status: 200, ETag: "etag-" + strconv.Itoa(p.etag), OpcRequestID: "opc-ok"}, nil
}
