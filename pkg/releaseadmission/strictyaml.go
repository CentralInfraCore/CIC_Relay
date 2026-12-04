package releaseadmission

import (
	"errors"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// CICYAMLv1: the strict YAML profile of the CONTENT identity.
//
// The content digest decides a release's applicability, so two parsers that read the same bytes differently would take different
// security decisions. The profile therefore does not inherit any YAML library's defaults (YAML 1.1 or 1.2 implicit typing,
// timestamps, merge keys, aliases): it is a contract two independent implementations (this one and tools/releaseadmission_ref/strict_yaml.py)
// follow, and they are compared on a corpus (yaml-corpus.json). Whatever is ambiguous is REFUSED, never guessed:
//
//   - document-wide: one document, a mapping at the root, no aliases, no anchors, no explicit tags, no duplicate keys;
//   - inside `spec`: quoted and block scalars are strings; a plain scalar is null (null, ~, empty), a boolean (true, false), an
//     integer (0 or -?[1-9][0-9]*) or, if it is none of these and not ambiguous, a string; "ambiguous" is anything a YAML 1.1 or 1.2
//     parser may type differently: yes/no/on/off/y/n and capitalised booleans or null, any other integer form (leading zero,
//     sign, underscores, hex, octal, binary, sexagesimal), floats, .inf/.nan, ISO dates and timestamps, the merge and value keys;
//   - mapping keys are strings (quoted, or a plain string); an integer, boolean, null or complex key is refused.
//
// The first violation in document order decides the category.

// Refusal is a violation of the profile.
type Refusal struct{ Code string }

// Error renders the category.
func (r *Refusal) Error() string { return "CICYAMLv1: " + r.Code }

var (
	// plainNull is the canonical plain null: null, ~ or nothing.
	plainNull = regexp.MustCompile(`^(null|~|)$`)
	// plainBool is the canonical plain boolean.
	plainBool = regexp.MustCompile(`^(true|false)$`)
	// plainInt is the canonical plain integer.
	plainInt = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	// ambiguousPlain are the plain forms some YAML parser types otherwise (see the profile above).
	ambiguousPlain = []*regexp.Regexp{
		regexp.MustCompile(`(?i)^(y|n|yes|no|on|off|true|false|null|~)$`),
		regexp.MustCompile(`^[-+]?[0-9][0-9_]*$`),
		regexp.MustCompile(`^[-+]?([0-9][0-9_]*)?\.[0-9_]*([eE][-+]?[0-9]+)?$`),
		regexp.MustCompile(`^[-+]?[0-9][0-9_]*[eE][-+]?[0-9]+$`),
		regexp.MustCompile(`^[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?$`),
		regexp.MustCompile(`^[-+]?0[xXoObB][0-9a-fA-F_]+$`),
		regexp.MustCompile(`(?i)^[-+]?\.(inf|nan)$`),
		regexp.MustCompile(`^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt ].*)?$`),
		regexp.MustCompile(`^(<<|=)$`),
	}
)

// quotedOrBlock are the scalar styles that are always strings.
const quotedOrBlock = yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle | yaml.LiteralStyle | yaml.FoldedStyle

// refuse builds a profile refusal with its category.
func refuse(code string) error { return &Refusal{code} }

// structuralPass checks the document-wide rules in document order.
func structuralPass(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode {
		return refuse("ALIAS")
	}
	if n.Anchor != "" {
		return refuse("ANCHOR")
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return refuse("TAG")
	}
	switch n.Kind {
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := structuralPass(c); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if err := structuralPass(k); err != nil {
				return err
			}
			if k.Kind == yaml.ScalarNode {
				if seen[k.Value] {
					return refuse("DUPLICATE_KEY")
				}
				seen[k.Value] = true
			}
			if err := structuralPass(v); err != nil {
				return err
			}
		}
	}
	return nil
}

// scalarValue types one scalar node under the profile.
func scalarValue(n *yaml.Node) (any, error) {
	if n.Style&quotedOrBlock != 0 {
		return n.Value, nil // any quoted or block style is a string
	}
	text := n.Value
	switch {
	case plainNull.MatchString(text):
		return nil, nil
	case plainBool.MatchString(text):
		return text == "true", nil
	case plainInt.MatchString(text):
		return jsonNumber(text), nil
	}
	for _, re := range ambiguousPlain {
		if re.MatchString(text) {
			return nil, refuse("AMBIGUOUS_SCALAR")
		}
	}
	return text, nil
}

// valueOf builds the canonical value of a node under the profile.
func valueOf(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.ScalarNode:
		return scalarValue(n)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := valueOf(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := doc{}
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return nil, refuse("NON_STRING_KEY")
			}
			kv, err := scalarValue(k)
			if err != nil {
				return nil, err
			}
			ks, ok := kv.(string)
			if !ok {
				return nil, refuse("NON_STRING_KEY")
			}
			if out[ks], err = valueOf(v); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return nil, refuse("PARSE_ERROR")
}

// ContentDigest is the content digest of the `spec` of a payload under CICYAMLv1, or a *Refusal naming why there is none.
func ContentDigest(payload string) (string, error) {
	dec := yaml.NewDecoder(strings.NewReader(payload))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return "", refuse("NO_DOCUMENT")
		}
		return "", refuse("PARSE_ERROR")
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		if err == nil {
			return "", refuse("MULTI_DOCUMENT")
		}
		return "", refuse("PARSE_ERROR")
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return "", refuse("NOT_A_MAPPING")
	}
	top := root.Content[0]
	if err := structuralPass(top); err != nil {
		return "", err
	}
	var spec *yaml.Node
	for i := 0; i < len(top.Content); i += 2 {
		if k := top.Content[i]; k.Kind == yaml.ScalarNode && k.Value == "spec" {
			spec = top.Content[i+1]
			break
		}
	}
	if spec == nil {
		return "", refuse("NO_SPEC")
	}
	v, err := valueOf(spec)
	if err != nil {
		return "", err
	}
	return CanonicalDigest(doc{"spec": v})
}
