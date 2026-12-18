// SPDX-License-Identifier: AGPL-3.0-or-later

package cabinet

import (
	"context"
	"testing"

	"centralrelay/pkg/hostsign"

	"github.com/stretchr/testify/assert"
)

// The gate's effect alone grants nothing: the second layer behind the refusal of unauthenticated provider workflows.
func TestStepAuthority_OnlyAnAuthenticatedPrincipalGetsAny(t *testing.T) {
	g := &profileGate{effect: hostsign.EffectExternalWrite}
	g.op.Name, g.op.HostBoundary = "destroy", hostsign.BoundarySignSend
	assert.Equal(t, hostsign.StepAuthority{}, stepAuthority(context.Background(), g))
	authenticated := WithPrincipal(context.Background(), Principal{ID: "operator-1", Method: "bearer", Type: PrincipalTypeService})
	assert.Equal(t, hostsign.StepAuthority{Operation: "destroy", Effect: hostsign.EffectExternalWrite, HostBoundary: hostsign.BoundarySignSend}, stepAuthority(authenticated, g))
	assert.Equal(t, hostsign.StepAuthority{}, stepAuthority(authenticated, nil))
}

// A step with nothing to grant does not keep an authority its context already carries.
func TestStepAuthority_AnOuterAuthorityIsReplaced(t *testing.T) {
	outer := hostsign.WithStepAuthority(context.Background(), hostsign.StepAuthority{Operation: "destroy", Effect: hostsign.EffectExternalWrite})
	assert.Equal(t, hostsign.StepAuthority{}, hostsign.StepAuthorityFrom(withStepAuthority(outer, hostsign.StepAuthority{})))
}
