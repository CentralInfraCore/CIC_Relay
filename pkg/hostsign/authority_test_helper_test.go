package hostsign

import (
	"context"
	"encoding/json"
)

// stepFor puts on ctx the authority of a write step of the operation the request names, so that a test of another rule is
// not decided by the step authority.
func stepFor(ctx context.Context, raw []byte) context.Context {
	var r struct {
		Intent struct {
			Operation string `json:"operation"`
		} `json:"intent"`
	}
	_ = json.Unmarshal(raw, &r)
	return WithStepAuthority(ctx, StepAuthority{Operation: r.Intent.Operation, Effect: EffectExternalWrite, HostBoundary: BoundarySignSend})
}
