package approvalledger

import (
	"context"
	"strings"
	"testing"

	"centralrelay/pkg/approvalid"
)

// The outcome of a write is held to its bounds exactly: a COMPLETED status is 100..599, a delete's acceptance 200..299, and a header is at
// most maxField bytes. Each bound is tried on both sides of its edge, and the edge itself is accepted.
func TestTheOutcomeOfAWriteIsHeldToItsExactBounds(t *testing.T) {
	ctx := context.Background()
	long := strings.Repeat("e", maxField)
	for _, c := range []struct {
		name         string
		status       int
		etag, opc    string
		complete, ok bool
	}{
		{"complete: lowest status", 100, "", "", true, true},
		{"complete: below the lowest", 99, "", "", true, false},
		{"complete: highest status", 599, "", "", true, true},
		{"complete: above the highest", 600, "", "", true, false},
		{"complete: the longest etag", 200, long, "", true, true},
		{"complete: an etag one byte too long", 200, long + "e", "", true, false},
		{"complete: the longest request id", 200, "", long, true, true},
		{"complete: a request id one byte too long", 200, "", long + "e", true, false},
		{"complete: not UTF-8", 200, "\xff", "", true, false},
		{"request: lowest 2xx", 200, "", "", false, true},
		{"request: below the lowest", 199, "", "", false, false},
		{"request: highest 2xx", 299, "", "", false, true},
		{"request: above the highest", 300, "", "", false, false},
		{"request: the longest etag", 202, long, "", false, true},
		{"request: an etag one byte too long", 202, long + "e", "", false, false},
		{"request: the longest request id", 202, "", long, false, true},
		{"request: a request id one byte too long", 202, "", long + "e", false, false},
		{"request: not UTF-8", 202, "", "\xff", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, _ := openDir(t)
			ref := mkref("w", "op|obj")
			if c.complete {
				wantCode(t, l.Reserve(ctx, ref), "")
			} else {
				wantCode(t, l.ReserveDelete(ctx, ref, Deletion{Object: "obj|ocid1", Logical: "create|x"}), "")
			}
			var err error
			if c.complete {
				err = l.Complete(ref, c.status, c.etag, c.opc)
			} else {
				err = l.Request(ref, c.status, c.etag, c.opc)
			}
			if c.ok {
				wantCode(t, err, "")
			} else {
				wantCode(t, err, approvalid.CodeBadRef)
				// a refused outcome leaves the reservation as it was: the write can still be completed rightly
				if c.complete {
					wantCode(t, l.Complete(ref, 200, "", ""), "")
				} else {
					wantCode(t, l.Request(ref, 202, "", ""), "")
				}
			}
		})
	}
}
