package cabinet

// proposal.go is how a controlled write obtains its operation proposal from the module. The proposal is the request the module
// itself builds; it is produced by running the module's operation through the same gate a workflow step runs through (the
// operator's effect policy, the request schema and ceiling, the initialization the profile asks for, the response ceiling and
// schema), and the module hands it to the host's cic-flow.send like any request. A host function that finds a ProposalCapture on
// the call's context takes the request and sends nothing. The call carries no step authority, so a send engine that is reached
// anyway refuses; the module cannot make a request leave through this path.

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

// ProposedRequest is the request the module handed to the host, as the module wrote it.
type ProposedRequest struct {
	// Raw is the exact JSON of the cic-flow.send request the guest made.
	Raw []byte
}

// ProposalCapture collects what a module handed to the host during one proposal run. It takes at most one request: a second one
// is refused, so a proposal is one request.
type ProposalCapture struct {
	mu    sync.Mutex
	taken *ProposedRequest
	extra int
}

// proposalKey is the context key of a ProposalCapture.
type proposalKey struct{}

// WithProposalCapture returns a context on which the host function cic-flow.send collects the guest's request instead of sending.
func WithProposalCapture(ctx context.Context) (context.Context, *ProposalCapture) {
	c := &ProposalCapture{}
	return context.WithValue(ctx, proposalKey{}, c), c
}

// ProposalCaptureFrom returns the capture a context carries.
func ProposalCaptureFrom(ctx context.Context) (*ProposalCapture, bool) {
	c, ok := ctx.Value(proposalKey{}).(*ProposalCapture)
	return c, ok && c != nil
}

// Take stores the request and reports whether it was the first. Only the first is kept.
func (c *ProposalCapture) Take(raw []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.taken != nil {
		c.extra++
		return false
	}
	c.taken = &ProposedRequest{Raw: append([]byte(nil), raw...)}
	return true
}

// Result returns the one request taken; it is false when none was taken or more than one was offered.
func (c *ProposalCapture) Result() (*ProposedRequest, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.taken, c.taken != nil && c.extra == 0
}

// Proposal is what a module's proposal run produced.
type Proposal struct {
	// Request is the request the module handed to the host; Response is the module's own report of it, as it wrote it.
	Request  ProposedRequest
	Response []byte
	// Grant is the authority the operation ran under.
	Grant OperationGrant
}

// OperationProposer is implemented by a cabinet that can run a module's write operation as a proposal.
type OperationProposer interface {
	ProposeOperation(ctx context.Context, moduleID, operation string, input []byte) (*Proposal, error)
}

// ProposeOperation asks the cabinet to run the module's write operation as a proposal. A cabinet that cannot proposes nothing.
func ProposeOperation(ctx context.Context, c Cabinet, moduleID, operation string, input []byte) (*Proposal, error) {
	p, ok := c.(OperationProposer)
	if !ok {
		return nil, fmt.Errorf("%w: this cabinet cannot run a proposal", ErrInvalid)
	}
	return p.ProposeOperation(ctx, moduleID, operation, input)
}

// ProposeOperation implements OperationProposer. The module must be authorised for the operation as an external write (the same
// answer AuthorizeOperation gives), and the run passes the profile gate with the real request: the effect policy, the request
// schema and ceiling. The module runs with no step authority, under a capture, and its answer is held to the profile's response
// ceiling and schema.
func (c *cabinetService) ProposeOperation(ctx context.Context, moduleID, operation string, input []byte) (*Proposal, error) {
	grant, err := c.AuthorizeOperation(moduleID, operation, EffectExternalWrite)
	if err != nil {
		return nil, err
	}
	m, err := c.GetModule(moduleID)
	if err != nil || m == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q is not loaded", moduleID)
	}
	var inputData interface{}
	if err := json.Unmarshal(input, &inputData); err != nil {
		return nil, fmt.Errorf("%w: the proposal request is not JSON: %v", ErrInvalid, err)
	}
	step := ExecutionGraphStep{Raw: moduleID + "." + operation, ComponentID: moduleID, FunctionName: operation}
	gate, err := c.profileGateFor(ctx, m, step, inputData, nil, gateEnvelope{})
	if err != nil {
		return nil, err
	}
	if gate == nil {
		return nil, refuseOperation(CodeBindingModuleUnauthorized, "module %q has no admitted ABI profile", moduleID)
	}
	host, err := c.wasmManager.NewHostInstance(ctx, moduleID)
	if err != nil {
		return nil, fmt.Errorf("failed to create WASM host instance for module %q: %w", moduleID, err)
	}
	defer host.Close(ctx)
	if ierr := initializeInstance(ctx, host, gate); ierr != nil {
		return nil, ierr
	}
	runCtx, capture := WithProposalCapture(ctx)
	if gate.timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(runCtx, gate.timeout)
		defer cancel()
	}
	data, errJSON := host.Call(runCtx, gate.op.Name, moduleID, string(input))
	if gate.maxResponse > 0 && len(data) > gate.maxResponse {
		return nil, &ProfileGateError{Phase: RejectionPhaseDispatch, Code: CodeResponseTooLarge, base: ErrInvalid,
			Detail: fmt.Sprintf("the response is %d bytes, the profile allows %d", len(data), gate.maxResponse)}
	}
	if verr := gate.validateResponse(data, errJSON); verr != nil {
		return nil, verr
	}
	if errJSON != "null" && errJSON != "" {
		return nil, fmt.Errorf("%w: the module's proposal returned an error: %s", ErrInvalid, errJSON)
	}
	req, one := capture.Result()
	if !one {
		return nil, fmt.Errorf("%w: the module did not hand the host exactly one request", ErrInvalid)
	}
	return &Proposal{Request: *req, Response: []byte(data), Grant: *grant}, nil
}
