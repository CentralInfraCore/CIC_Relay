// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2025-2026 Sinkó Gábor Zoltán / CentralInfraCore

// Package grammarrelease decides whether the grammar files an object was materialised under are those of an admitted
// primitive release. Three statements have to agree with the pinned file set of the grammar name: the files themselves,
// the artifact list of the signed PrimitiveRelease record, and the release members of the materialisation manifest.
package grammarrelease

// Pin is the file set a grammar name stands for: path to sha256:<hex> of the raw bytes.
type Pin struct {
	// ManifestSHA256 is the sha256:<hex> of the sha256sum text of the files in path order; the grammar name carries its
	// first eight digits, which identifies nothing by itself.
	ManifestSHA256 string
	Files          map[string]string
}

// Pins are the grammar pins this verifier knows, copied from corpus/pins.yaml of cic-primitive-forms at the module
// version the verifier links (f12801700f4d).
func Pins() map[string]Pin {
	return map[string]Pin{
		"cic-primitives-73ae469-6a188078": {ManifestSHA256: "sha256:6a188078cce5dcbd14576d1ae4391602cd6720d22c6c482c1d78e5a4d9eefca3", Files: map[string]string{
			"LICENSE.md": "sha256:4fffcdac095c0623fefb8515ab80b3e9629c0febc454456cd08b3cdf3c941720",
			"proposals/atom-grammar/P0-4-ACCESS-GRAMMAR.md":         "sha256:bc90c0ee03b418485d3e5d8ebbe2db52b60f8181dd57d0762973eef053d33279",
			"proposals/atom-grammar/P0-4-MIGRATION.md":              "sha256:b2a95bbee08c84aa4a2a88814617b630bb6dae0082ee4b1bbc258c0a27f76622",
			"proposals/atom-grammar/README.md":                      "sha256:3e5e335199815e1035511584bc610f0034bacdfe2ec9fdd7189b2af47f48a92b",
			"proposals/atom-grammar/access-vectors/resolution.yaml": "sha256:2d5c485d85fe0fa25011b7b49136deb9f396596b63046ea8e2bb28a733961be0",
			"proposals/atom-grammar/access_policy.py":               "sha256:62978692ec2e4987f62c666c667a18a272b7f9b15078aa2451cda9114e821e72",
			"proposals/atom-grammar/check_grammar.py":               "sha256:ef2d6a6e0f692c0e8a92cb813021193a8904cb41a7abc0ea838730b106726375",
			"proposals/atom-grammar/instance-grammar.schema.yaml":   "sha256:3af267cd6e7f0b9317e62bfcb8f0d1d20ef7f9b274d70a3c87538dff64fda657",
			"schemas/aggregate/policy-surface.yaml":                 "sha256:96e6f21d2752ac76332fc8ec092626fdbf56c91103875383ffee7a0ed8a3b8f0",
			"schemas/atomic/access.yaml":                            "sha256:281a0a5ec91c6e068bd50263cd4070ee8e2a5f8fdd559965e4c4da2818667df5",
			"schemas/atomic/role.yaml":                              "sha256:71fc185a0bf78b7ba57b30bdea7fabda370a63b5c73de1cc4444aeea4f679659",
			"schemas/atomic/shape.yaml":                             "sha256:3faf92f5dd57aaf384052e86fe2a06ac7cac545c26dbd1359d8c74fdb097bea7",
		}},
	}
}
