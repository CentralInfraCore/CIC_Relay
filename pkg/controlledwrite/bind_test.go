package controlledwrite_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/controlledwrite"
)

// uncertainMarked leaves an UNCERTAIN create that carries its marker.
func (a *adoptWorld) uncertainMarked(name, tag string) *controlledwrite.Outcome {
	a.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{}, errors.New("connection reset")
	}
	out := a.mustCreate(a.markedInput(name, tag, nil))
	require.Equal(a.t, controlledwrite.StateUncertain, out.State)
	a.answer = func() (controlledwrite.SendResult, error) {
		return controlledwrite.SendResult{Status: 201, ETag: "etag-c", OpcRequestID: "opc-c"}, nil
	}
	return out
}

func (a *adoptWorld) bind(approvalDigest string) (string, error) {
	return a.c.BindCreated(controlledwrite.BindInput{CreateApprovalDigest: approvalDigest, Evidence: []byte("the host's own read")})
}

// The identity of a created object comes from the judge's reading of the host's own read, once; a second binding, of the create or of the
// object, is refused, and so is an adoption of that object under another name: a rename does not change which object it is.
func TestACreatedObjectIsBoundOnceAndIsNotAdoptedAgainUnderAnotherName(t *testing.T) {
	a := newAdoptWorld(t)
	out := a.mustCreate(a.markedInput("vcn-made", "1", nil))
	require.True(t, out.Succeeded())
	ap := out.Record.ApprovalDigest
	a.sent = nil
	// a create whose identity is not shown holds adoptions of the scope: the object may be listed under another name
	a.refusedAdopt(a.adoptInput("vcn-renamed", "thing-1", "r", []byte("read"), nil), approvalid.CodeTargetUncertain)
	a.bj.id = "thing-1"
	obj, err := a.bind(ap)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.ObjectKey("thing-1"), obj)
	assert.Equal(t, []string{"create-synthetic|create@scope-a/vcn-made " + ap}, a.bj.asked, "the judge is asked for this create's target and marker")
	got, ok := a.led.BoundObject(ap)
	require.True(t, ok)
	assert.Equal(t, obj, got)
	_, err = a.bind(ap)
	assert.Equal(t, controlledwrite.CodeCreateNotBindable, controlledwrite.CodeOf(err), "a create is bound once")
	// the same object under another name is the same object
	a.refusedAdopt(a.adoptInput("vcn-renamed", "thing-1", "r2", []byte("read"), nil), approvalid.CodeTargetOccupied)
	// another object under another name is not
	_, err = a.c.Adopt(a.adoptInput("vcn-other", "thing-2", "o", []byte("read"), nil))
	require.NoError(t, err)
	// a second create cannot be bound to the object the first one holds
	out2 := a.mustCreate(a.markedInput("vcn-two", "2", nil))
	_, err = a.bind(out2.Record.ApprovalDigest)
	require.Error(t, err)
	assert.Equal(t, approvalid.CodeTargetOccupied, controlledwrite.CodeOf(err), "%v", err)
	_, still := a.led.CreateRef(out2.Record.ApprovalDigest)
	assert.True(t, still, "a refused binding leaves the create unbound")
}

// A missing or uncertain identity makes no binding: the judge's refusal, a create that did not take effect, one that is not on the ledger and a
// malformed digest all leave the ledger as it was.
func TestAnIdentityThatIsNotShownBindsNothing(t *testing.T) {
	a := newAdoptWorld(t)
	out := a.mustCreate(a.markedInput("vcn-made", "1", nil))
	ap := out.Record.ApprovalDigest
	a.bj.err = errors.New("no element carries the marker")
	_, err := a.bind(ap)
	assert.Equal(t, controlledwrite.CodeBindNotShown, controlledwrite.CodeOf(err))
	_, ok := a.led.BoundObject(ap)
	assert.False(t, ok)
	a.bj.err = nil
	_, err = a.bind("sha256:" + string(make([]byte, 0)) + "zz")
	assert.Equal(t, controlledwrite.CodeCreateNotBindable, controlledwrite.CodeOf(err), "a malformed digest")
	_, err = a.bind(sha([]byte("no such create")))
	assert.Equal(t, controlledwrite.CodeCreateNotBindable, controlledwrite.CodeOf(err))
	// the judge says nothing of its own: an empty id is not an identity
	a.bj.id = ""
	_, err = a.bind(ap)
	assert.Error(t, err)
	_, ok = a.led.BoundObject(ap)
	assert.False(t, ok)
	// no judge configured: nothing is bound
	a.bj = nil
	a.rebuildAdoptWithoutBind()
	_, err = a.bind(ap)
	assert.Equal(t, controlledwrite.CodeBindNotConfigured, controlledwrite.CodeOf(err))
}

// A create that was UNCERTAIN is bound only after it was resolved as effected, and then by the same invariant as a normal one.
func TestAnUncertainCreateIsBoundOnlyAfterItIsResolvedAsEffected(t *testing.T) {
	a := newAdoptWorld(t)
	out := a.uncertainMarked("vcn-u", "u")
	a.sent = nil
	ap := out.Record.ApprovalDigest
	a.bj.id = "thing-u"
	_, err := a.bind(ap)
	assert.Equal(t, controlledwrite.CodeCreateNotBindable, controlledwrite.CodeOf(err), "an unresolved create is not bound")
	a.refusedAdopt(a.adoptInput("vcn-else", "thing-x", "x", []byte("read"), nil), approvalid.CodeTargetUncertain)
	ev := []byte("the read that shows the object")
	require.NoError(t, a.c.Resolve(a.resolutionInput(out, createTarget[:len("create-synthetic|create@scope-a/")]+"vcn-u", "EFFECTED", ev, "u", a.w.Approver)))
	obj, err := a.bind(ap)
	require.NoError(t, err)
	assert.Equal(t, controlledwrite.ObjectKey("thing-u"), obj)
	a.refusedAdopt(a.adoptInput("vcn-else", "thing-u", "y", []byte("read"), nil), approvalid.CodeTargetOccupied)
}

// An uncertain create resolved as not effected holds nothing and has no object to bind.
func TestACreateThatDidNotTakeEffectHasNoObjectToBind(t *testing.T) {
	a := newAdoptWorld(t)
	out := a.uncertainMarked("vcn-n", "n")
	ev := []byte("the read that shows no object")
	require.NoError(t, a.c.Resolve(a.resolutionInput(out, "create-synthetic|create@scope-a/vcn-n", "NOT_EFFECTED", ev, "n", a.w.Approver)))
	a.bj.id = "thing-n"
	_, err := a.bind(out.Record.ApprovalDigest)
	assert.Equal(t, controlledwrite.CodeCreateNotBindable, controlledwrite.CodeOf(err))
	// and nothing in the scope is held for it
	_, err = a.c.Adopt(a.adoptInput("vcn-free", "thing-f", "f", []byte("read"), nil))
	require.NoError(t, err)
}

// Adoption and binding of one object at the same time give exactly one binding.
func TestAnAdoptionAndABindingOfOneObjectRaceToOneBinding(t *testing.T) {
	for i := 0; i < 20; i++ {
		a := newAdoptWorld(t)
		out := a.mustCreate(a.markedInput("vcn-made", "1", nil))
		// a second create holds nothing back: bind it first so the adoption is not held by an unshown identity
		other := a.mustCreate(a.markedInput("vcn-o", "2", nil))
		a.bj.id = "thing-o"
		_, err := a.bind(other.Record.ApprovalDigest)
		require.NoError(t, err)
		a.bj.id = "thing-race"
		var wg sync.WaitGroup
		var okBind, okAdopt bool
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := a.bind(out.Record.ApprovalDigest)
			okBind = err == nil
		}()
		go func() {
			defer wg.Done()
			_, err := a.c.Adopt(a.adoptInput("vcn-ad", "thing-race", "z", []byte("read"), nil))
			okAdopt = err == nil
		}()
		wg.Wait()
		assert.False(t, okBind && okAdopt, "one object is bound once")
	}
}
