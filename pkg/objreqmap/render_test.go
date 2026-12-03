package objreqmap

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// ADR 0006: quote, backslash and b f n r t have short escapes, the other controls are \u00xx, everything from the space on is
// written as it is.
func TestTheCanonicalStringEscapes(t *testing.T) {
	for in, want := range map[string]string{
		`"`: `"\""`, `\`: `"\\"`, "\b": `"\b"`, "\f": `"\f"`, "\n": `"\n"`, "\r": `"\r"`, "\t": `"\t"`,
		"\x00": `"\u0000"`, "\x1f": `"\u001f"`, " ": `" "`, "aé<>&": "\"aé<>&\"",
	} {
		assert.Equal(t, want, JSONString(in), "%q", in)
	}
}

func TestARefusalRendersItsCodeAndDetail(t *testing.T) {
	assert.Equal(t, "C: detail", (&Error{Code: "C", Detail: "detail"}).Error())
}
