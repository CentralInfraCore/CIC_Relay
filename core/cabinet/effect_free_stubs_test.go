package cabinet

// The native stubs of this package's tests compute inside the process. A test that checks the refusal of an unclassified
// component uses an identifier that is not listed here.
func init() {
	effectFreeNative = append(effectFreeNative, "echo@1.0", "first@1.0", "core.first@1.0", "failing@1.0", "typed2@1.0", "e2e.echo@1.0")
}
