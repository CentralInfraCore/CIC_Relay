package controlledwrite

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/realizationrel"
)

// References: the objects of one kind that another kind's create depends on. The desired state the approver signs does not carry a provider
// identifier of the parent (it would not survive the parent being deleted and created again, and a caller could assert any): it carries a
// reference to the parent's logical target, in one closed form, and the host resolves it from the ledger's own binding of that target.
const (
	// RefPrefix opens a reference: "cic-ref:<scope>:<logical target>".
	RefPrefix = "cic-ref:"
	// CodeReferenceLiteral refuses a pinned reference member that carries anything but a reference: a provider identifier given by the caller.
	CodeReferenceLiteral = "REFERENCE_LITERAL"
	// CodeReferenceNotPinned refuses a reference at a member the operator did not pin for this kind.
	CodeReferenceNotPinned = "REFERENCE_NOT_PINNED"
	// CodeReferenceMalformed refuses a reference that is not in its closed form.
	CodeReferenceMalformed = "REFERENCE_MALFORMED"
)

// RefLedger is the part of the ledger that resolves references and takes a create that has parents.
type RefLedger interface {
	// ReserveCreateRefs reserves ref for a create that depends on the parent objects, under the realization.
	ReserveCreateRefs(ctx context.Context, ref approvalid.Ref, parents []string, realization string) error
	// BoundOf names the object bound to a logical target, when the target is held, the identity is shown, the object is settled and it was
	// bound under the realization; otherwise the reason.
	BoundOf(logical, realization string) (object, approval, reason string, ok bool)
	// LogicalOf names the create-target key of the logical target that holds object, "" when none does.
	LogicalOf(object string) string
}

// ResolvedRef is one reference the host resolved: the member, the reference as signed, the parent's ledger target and approval, and the
// provider identifier the ledger's binding gave.
type ResolvedRef struct {
	// Member is the SCS path that carried the reference.
	Member string `json:"member"`
	// Token is the reference as the desired state carries it.
	Token string `json:"token"`
	// ParentTarget is the ledger target of the parent's logical target (the create target the parent occupies).
	ParentTarget string `json:"parent_target"`
	// ParentApproval is the Approval of the create or the adoption that holds it.
	ParentApproval string `json:"parent_approval"`
	// Object is the lock key of the parent object and ResourceID the provider identifier put in the desired state.
	Object     string `json:"object"`
	ResourceID string `json:"resource_id"`
}

// parseRef splits a reference into its scope and logical target.
func parseRef(token string) (scope, logical string, ok bool) {
	rest, has := strings.CutPrefix(token, RefPrefix)
	if !has {
		return "", "", false
	}
	scope, logical, ok = strings.Cut(rest, ":")
	return scope, logical, ok && scope != "" && logical != "" && !strings.ContainsAny(rest, " |\n\"\\")
}

// ParentTarget is the ledger target of the logical target a parent's create occupies: the parent kind's create operation, the scope and the
// logical name.
func ParentTarget(parentOperation, scope, logical string) string {
	return parentOperation + "|create@" + scope + "/" + logical
}

// ResolveReferences replaces, in the desired state, every pinned reference by the provider identifier the ledger's binding of its target
// gives. It reads the ledger and records nothing. A pinned member that holds anything but a reference, a reference at a member that is not
// pinned, a malformed reference, and a parent that is not bound and settled under this realization are all refused before anything is
// reserved: with the cause named, so that a missing, ended, uncertain or other-realization binding is told from the others.
func (c *Controller) ResolveReferences(scs *realizationrel.SCS) (*realizationrel.SCS, []ResolvedRef, error) {
	paths := make([]string, 0, len(scs.Changes))
	for p := range scs.Changes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	rl, hasLedger := c.cfg.Ledger.(RefLedger)
	var out []ResolvedRef
	cur := scs
	for _, p := range paths {
		ch := scs.Changes[p]
		tok, isStr := ch.To.(string)
		parentOp, pinned := c.cfg.References[p]
		isRef := isStr && strings.HasPrefix(tok, RefPrefix)
		switch {
		case !pinned && !isRef:
			continue
		case !pinned:
			return nil, nil, denyf(StageBinding, CodeReferenceNotPinned, "the desired state refers to a parent at %q, which the operator did not pin as a reference of this kind", p)
		case !isRef || !ch.HasTo || ch.HasFrom:
			return nil, nil, denyf(StageBinding, CodeReferenceLiteral, "%q is a reference to a parent object: it carries %s, not a reference; a provider identifier is never taken from the desired state", p, RefPrefix+"<scope>:<logical target>")
		}
		scope, logical, ok := parseRef(tok)
		if !ok {
			return nil, nil, denyf(StageBinding, CodeReferenceMalformed, "the reference at %q is not %s<scope>:<logical target>", p, RefPrefix)
		}
		if !hasLedger || c.cfg.Realization == "" {
			return nil, nil, denyf(StageBinding, approvalid.CodeReferenceNotBound, "the controller has no ledger that resolves references, or no realization: nothing is resolved")
		}
		target := ParentTarget(parentOp, scope, logical)
		obj, ap, why, bound := rl.BoundOf(target, c.cfg.Realization)
		if !bound {
			return nil, nil, denyf(StageBinding, approvalid.CodeReferenceNotBound, "the parent %s:%s of %q is not a bound, settled object under this realization: %s", scope, logical, p, why)
		}
		id, hasObj := strings.CutPrefix(obj, "obj|")
		if !hasObj || id == "" {
			return nil, nil, denyf(StageBinding, approvalid.CodeReferenceNotBound, "the ledger names no usable object for the parent of %q", p)
		}
		next, err := cur.WithResolved(p, id)
		if err != nil {
			return nil, nil, fromRealization(StageBinding, err)
		}
		cur = next
		out = append(out, ResolvedRef{Member: p, Token: tok, ParentTarget: target, ParentApproval: ap, Object: obj, ResourceID: id})
	}
	return cur, out, nil
}

// Parents returns the objects the references name, in the order of the references.
func Parents(refs []ResolvedRef) []string {
	out := make([]string, len(refs))
	for i, r := range refs {
		out[i] = r.Object
	}
	return out
}

// String names a resolved reference for a log line.
func (r ResolvedRef) String() string { return fmt.Sprintf("%s -> %s", r.Token, r.Object) }
