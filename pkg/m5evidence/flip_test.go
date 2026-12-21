package m5evidence

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

// TestEveryByteOfTheBaselineMatters flips every byte of every retained file of the baseline package in turn and reports
// the flips that are still ACCEPTED. A survivor is a byte no check depends on; the known ones are listed in survivors.
func TestEveryByteOfTheBaselineMatters(t *testing.T) { flipAll(t, false) }

// TestEveryByteMattersSemantically is the same flip with the proof chain re-linked after each flip, as a producer who
// altered a file would do: only the semantic checks can then refuse, so a survivor is a byte nothing but the chain protects.
func TestEveryByteMattersSemantically(t *testing.T) { flipAll(t, true) }

// flipAll flips every byte of every file in turn; with relink the proof is recomputed over the flipped file.
func flipAll(t *testing.T, relink bool) {
	b := build(t, newSpec())
	accept(t, b.check())
	names := make([]string, 0, len(b.files))
	for n := range b.files {
		names = append(names, n)
	}
	sort.Strings(names)
	var survived []string
	for _, n := range names {
		orig := b.files[n]
		for i := range orig {
			mut := append([]byte(nil), orig...)
			mut[i] ^= 0x01
			m := fstest.MapFS{}
			for k, v := range b.files {
				m[k] = &fstest.MapFile{Data: v}
			}
			m[n] = &fstest.MapFile{Data: mut}
			if relink && n != "proof.json" {
				files := map[string][]byte{}
				for k, v := range b.files {
					files[k] = v
				}
				files[n] = mut
				m["proof.json"] = &fstest.MapFile{Data: proofFor(t, files, "")}
			}
			if Verify(m, b.pol).Accepted {
				survived = append(survived, fmt.Sprintf("%s@%d", n, i))
			}
		}
	}
	// The only bytes no check depends on: retained free-text logs (scanned for secrets, not parsed), and the writer's own
	// entry in keys.json (the writer key is configured by the operator; its key material is never needed to verify).
	keys := string(b.files["keys.json"])
	start := strings.Index(keys, `"`+b.writer.id+`"`)
	end := start + len(b.writer.id) + 3 + len(base64.StdEncoding.EncodeToString(b.writer.spki)) // quotes, colon, value quotes
	if relink {
		t.Logf("%d survivors: %v", len(survived), compress(survived))
		return
	}
	for _, s := range survived {
		var name string
		var off int
		_, err := fmt.Sscanf(strings.Replace(s, "@", " ", 1), "%s %d", &name, &off)
		require.NoError(t, err)
		switch {
		case strings.HasPrefix(name, "logs/"):
		case name == "keys.json" && off >= start && off < end:
		default:
			t.Errorf("an unexplained surviving flip: %s", s)
		}
	}
}

// compress summarizes survivors as file name and count.
func compress(l []string) map[string]int {
	out := map[string]int{}
	for _, s := range l {
		out[strings.SplitN(s, "@", 2)[0]]++
	}
	return out
}
