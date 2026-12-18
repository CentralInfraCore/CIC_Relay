package realizationrel

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"centralrelay/pkg/approvalid"
	"centralrelay/pkg/strictjson"
)

// KindContract is the wire kind of the member contract.
const KindContract = "CICMemberContractV2"

// KindContractV3 is the wire kind of a member contract whose members also declare create_only paths: values that can be
// set only when the object is created. It is a separate kind, not a new optional key of KindContract: the digest of every
// existing contract, its shape and its meaning stay exactly as they were, and a relay that does not know V3 refuses it.
const KindContractV3 = "CICMemberContractV3"

// KindContractV1 is the superseded wire kind (members had no "unchanged"); it is refused with CONTRACT_KIND_SUPERSEDED.
const KindContractV1 = "CICMemberContractV1"

// What the host does with a body member that has no approved change (the contract's "unchanged" member).
const (
	// UnchangedCarry emits an unchanged member with its carried values (a whole-map member with every observed key).
	UnchangedCarry = "carry" // the member is emitted with its carried values (whole-map: with every observed key)
	// UnchangedOmit leaves an unchanged member out of the body; sound only where the semantics make that a no-op.
	UnchangedOmit = "omit" // the member is left out of the body; only sound when the semantics make that a no-op
)

// Semantics of a body member.
const (
	// SemReplaceWholeMap marks a member whose value replaces the whole provider map, so every key must be sent.
	SemReplaceWholeMap = "replace-whole-map"
	// SemMergeKeys marks a member whose keys are merged into the provider map, so only changed keys are sent.
	SemMergeKeys = "merge-keys"
	// SemReplaceScalar marks a member whose single value replaces the provider scalar.
	SemReplaceScalar = "replace-scalar"
	// SemUnmeasured marks semantics nobody measured at the provider; admission refuses it.
	SemUnmeasured = "unmeasured"
)

// Measured markers.
const (
	// MeasuredSynthetic marks a contract whose semantics come from a synthetic provider, not a measured one.
	MeasuredSynthetic = "synthetic"
	// MeasuredProviderMeasured marks a contract whose semantics were measured at the provider; it needs evidence.
	MeasuredProviderMeasured = "provider-measured"
)

// Path classes (11/F1).
const (
	// ClassMutable is the class of paths an approved change may modify.
	ClassMutable = "mutable"
	// ClassCarried is the class of paths that are sent unchanged and must therefore be in the SCS preserve set.
	ClassCarried = "carried"
	// ClassCreateOnly is the class of paths a create may set and an update may not change (KindContractV3 only). An update
	// never sends one: a merge-keys or scalar member leaves it out, and a whole-map member that observed one is refused.
	ClassCreateOnly = "create_only"
	// ClassReserved is the class of provider-owned paths: a candidate body may not set them and a whole-map body may not drop them.
	ClassReserved = "reserved"
)

// SerializerCanonicalV1 is the one serializer this relay knows: the bytes of pkg/canonicaljson (keys sorted, no
// whitespace, Go's JSON string escaping including the HTML-safe escapes), no trailing newline.
const SerializerCanonicalV1 = "cic-canonical-json-v1"

var (
	// idRE is the closed form of a contract_id: a letter first, then letters, digits, dot, underscore or hyphen, at most 64 characters.
	idRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,63}$`)
	// versionRE is the closed form of a contract version: three dot-separated non-negative integers.
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
)

// Member is one body member of a request body and the rules that govern it.
//
// Paths of Covers and Volatile are logical (the namespace of SCS and observed values); paths of Mutable, Carried and
// Reserved are provider paths: "<BodyMember>" for a scalar member and "<BodyMember>.<key>" or "<BodyMember>.*" for a map
// member. For a map member Covers is exactly "<L>.*" and the logical path "<L>.<key>" is the provider path
// "<BodyMember>.<key>"; for a scalar member Covers is exactly one logical path and it is the provider path "<BodyMember>".
type Member struct {
	BodyMember string
	Covers     []string
	Semantics  string
	Unchanged  string
	Mutable    []string
	// CreateOnly is empty for a KindContract (V2) member.
	CreateOnly []string
	Carried    []string
	Reserved   []string
	Volatile   []string
}

// Contract is the parsed member contract.
type Contract struct {
	// Kind is KindContract or KindContractV3; it decides the shape, the canonical form and whether CreateOnly is declared.
	Kind                      string
	ID                        string
	Version                   string
	SerializerID              string
	Measured                  string
	MeasurementEvidenceDigest string
	Members                   []Member
}

// memberShape is the strict JSON shape of a contract member: unknown or missing keys are refused.
var memberShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"body_member": nil, "covers": nil, "semantics": nil, "unchanged": nil, "mutable": nil, "carried": nil, "reserved": nil, "volatile": nil,
	},
	Required: []string{"body_member", "covers", "semantics", "unchanged", "mutable", "carried", "reserved", "volatile"},
}

// memberShapeV3 is memberShape plus the create_only list, required in a V3 contract (an empty list is an explicit statement).
var memberShapeV3 = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"body_member": nil, "covers": nil, "semantics": nil, "unchanged": nil, "mutable": nil, "create_only": nil, "carried": nil, "reserved": nil, "volatile": nil,
	},
	Required: []string{"body_member", "covers", "semantics", "unchanged", "mutable", "create_only", "carried", "reserved", "volatile"},
}

// contractShapeV3 is contractShape with V3 members.
var contractShapeV3 = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "contract_id": nil, "version": nil, "serializer_id": nil, "measured": nil,
		"measurement_evidence_digest": nil, "members": {Elem: memberShapeV3},
	},
	Required: []string{"kind", "contract_id", "version", "serializer_id", "measured", "members"},
}

// contractShape is the strict JSON shape of a member contract: unknown or missing keys are refused.
var contractShape = &strictjson.Shape{
	Keys: map[string]*strictjson.Shape{
		"kind": nil, "contract_id": nil, "version": nil, "serializer_id": nil, "measured": nil,
		"measurement_evidence_digest": nil, "members": {Elem: memberShape},
	},
	Required: []string{"kind", "contract_id", "version", "serializer_id", "measured", "members"},
}

// memberWire is the pointer-typed decode target of a contract member, so that an absent key is distinguishable from an empty one.
type memberWire struct {
	BodyMember *string   `json:"body_member"`
	Covers     *[]string `json:"covers"`
	Semantics  *string   `json:"semantics"`
	Unchanged  *string   `json:"unchanged"`
	Mutable    *[]string `json:"mutable"`
	CreateOnly *[]string `json:"create_only"`
	Carried    *[]string `json:"carried"`
	Reserved   *[]string `json:"reserved"`
	Volatile   *[]string `json:"volatile"`
}

// contractWire is the pointer-typed decode target of a member contract, so that an absent key is distinguishable from an empty one.
type contractWire struct {
	Kind     *string       `json:"kind"`
	ID       *string       `json:"contract_id"`
	Version  *string       `json:"version"`
	Serial   *string       `json:"serializer_id"`
	Measured *string       `json:"measured"`
	Evidence *string       `json:"measurement_evidence_digest"`
	Members  *[]memberWire `json:"members"`
}

// malformedContract builds the CONTRACT_MALFORMED refusal.
func malformedContract(format string, a ...any) error {
	return refuse(CodeContractMalformed, format, a...)
}

// sortedUnique returns a sorted copy of in and refuses a duplicate or any element that valid rejects.
func sortedUnique(name string, in []string, valid func(string) bool) ([]string, error) {
	out := append([]string(nil), in...)
	sort.Strings(out)
	for i, p := range out {
		if !valid(p) {
			return nil, malformedContract("%s: %q is not a valid path", name, p)
		}
		if i > 0 && out[i-1] == p {
			return nil, malformedContract("%s: %q is listed twice", name, p)
		}
	}
	return out, nil
}

// parseContract reads and shape-checks the wire bytes; it enforces nothing that needs the whole contract (admission does).
func parseContract(raw []byte) (*Contract, error) {
	var peek struct {
		Kind *string `json:"kind"`
	}
	if json.Unmarshal(raw, &peek) == nil && peek.Kind != nil && *peek.Kind == KindContractV1 {
		return nil, refuse(CodeContractSuperseded, "%s is superseded by %s (members now declare unchanged: carry|omit)", KindContractV1, KindContract)
	}
	shape := contractShape
	if peek.Kind != nil && *peek.Kind == KindContractV3 {
		shape = contractShapeV3
	}
	if err := strictjson.Scan(raw, shape); err != nil {
		return nil, malformedContract("%v", err)
	}
	var w contractWire
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, malformedContract("%v", err)
	}
	if w.Kind == nil || w.ID == nil || w.Version == nil || w.Serial == nil || w.Measured == nil || w.Members == nil {
		return nil, malformedContract("a member is null")
	}
	if *w.Kind != KindContract && *w.Kind != KindContractV3 {
		return nil, malformedContract("kind must be %s or %s", KindContract, KindContractV3)
	}
	if !idRE.MatchString(*w.ID) || !versionRE.MatchString(*w.Version) {
		return nil, malformedContract("contract_id or version is outside the allowed form")
	}
	c := &Contract{Kind: *w.Kind, ID: *w.ID, Version: *w.Version, SerializerID: *w.Serial, Measured: *w.Measured}
	if !idRE.MatchString(c.SerializerID) {
		return nil, malformedContract("serializer_id is outside the allowed form")
	}
	switch c.Measured {
	case MeasuredSynthetic, MeasuredProviderMeasured:
	default:
		return nil, malformedContract("measured must be %q or %q", MeasuredSynthetic, MeasuredProviderMeasured)
	}
	if w.Evidence != nil {
		if !approvalid.ValidDigest(*w.Evidence) {
			return nil, malformedContract("measurement_evidence_digest is not sha256:<64 lowercase hex>")
		}
		if c.Measured == MeasuredSynthetic {
			return nil, malformedContract("a synthetic contract must not carry a measurement_evidence_digest")
		}
		c.MeasurementEvidenceDigest = *w.Evidence
	}
	if len(*w.Members) == 0 {
		return nil, malformedContract("a contract needs at least one member")
	}
	seen := map[string]bool{}
	for i, mw := range *w.Members {
		if mw.BodyMember == nil || mw.Covers == nil || mw.Semantics == nil || mw.Unchanged == nil || mw.Mutable == nil || mw.Carried == nil || mw.Reserved == nil || mw.Volatile == nil {
			return nil, malformedContract("member %d: a member is null", i)
		}
		if c.Kind == KindContractV3 && mw.CreateOnly == nil {
			return nil, malformedContract("member %d: a member is null", i)
		}
		m, err := buildMember(mw)
		if err != nil {
			return nil, err
		}
		if seen[m.BodyMember] {
			return nil, malformedContract("body_member %q occurs twice", m.BodyMember)
		}
		seen[m.BodyMember] = true
		c.Members = append(c.Members, *m)
	}
	sort.Slice(c.Members, func(i, j int) bool { return c.Members[i].BodyMember < c.Members[j].BodyMember })
	return c, nil
}

// buildMember validates one decoded member and returns it with every path list checked and sorted.
func buildMember(mw memberWire) (*Member, error) {
	m := &Member{BodyMember: *mw.BodyMember, Semantics: *mw.Semantics}
	if !segRE.MatchString(m.BodyMember) || strings.Contains(m.BodyMember, ".") {
		return nil, malformedContract("body_member %q is not one path segment", m.BodyMember)
	}
	switch m.Semantics {
	case SemReplaceWholeMap, SemMergeKeys, SemReplaceScalar, SemUnmeasured:
	default:
		return nil, malformedContract("member %q: unknown semantics %q", m.BodyMember, m.Semantics)
	}
	m.Unchanged = *mw.Unchanged
	if m.Unchanged != UnchangedCarry && m.Unchanged != UnchangedOmit {
		return nil, malformedContract("member %q: unchanged must be %q or %q", m.BodyMember, UnchangedCarry, UnchangedOmit)
	}
	var err error
	if m.Covers, err = sortedUnique(m.BodyMember+".covers", *mw.Covers, validPattern); err != nil {
		return nil, err
	}
	if len(m.Covers) != 1 {
		return nil, malformedContract("member %q: covers must hold exactly one pattern", m.BodyMember)
	}
	if m.Semantics == SemReplaceScalar && isWild(m.Covers[0]) {
		return nil, malformedContract("member %q: a scalar member covers one exact path", m.BodyMember)
	}
	if (m.Semantics == SemReplaceWholeMap || m.Semantics == SemMergeKeys) && !isWild(m.Covers[0]) {
		return nil, malformedContract("member %q: a map member covers \"<path>.*\"", m.BodyMember)
	}
	provider := func(p string) bool {
		if !validPattern(p) {
			return false
		}
		if m.Semantics == SemReplaceScalar {
			return p == m.BodyMember
		}
		return strings.HasPrefix(p, m.BodyMember+".")
	}
	if m.Mutable, err = sortedUnique(m.BodyMember+".mutable", *mw.Mutable, provider); err != nil {
		return nil, err
	}
	if mw.CreateOnly != nil {
		if m.CreateOnly, err = sortedUnique(m.BodyMember+".create_only", *mw.CreateOnly, provider); err != nil {
			return nil, err
		}
	}
	if m.Carried, err = sortedUnique(m.BodyMember+".carried", *mw.Carried, provider); err != nil {
		return nil, err
	}
	if m.Reserved, err = sortedUnique(m.BodyMember+".reserved", *mw.Reserved, provider); err != nil {
		return nil, err
	}
	if m.Volatile, err = sortedUnique(m.BodyMember+".volatile", *mw.Volatile, validPattern); err != nil {
		return nil, err
	}
	return m, nil
}

// strs converts a string slice to a []any, the form the closed value model uses.
func strs(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

// Canonical returns the canonical bytes of the contract: sorted keys, members sorted by body_member, every list sorted, so
// the order a producer listed things in never changes the digest.
func (c *Contract) Canonical() ([]byte, error) {
	members := make([]any, len(c.Members))
	for i, m := range c.Members {
		members[i] = map[string]any{
			"body_member": m.BodyMember, "covers": strs(m.Covers), "semantics": m.Semantics, "unchanged": m.Unchanged,
			"mutable": strs(m.Mutable), "carried": strs(m.Carried), "reserved": strs(m.Reserved), "volatile": strs(m.Volatile),
		}
		if c.Kind == KindContractV3 {
			members[i].(map[string]any)["create_only"] = strs(m.CreateOnly)
		}
	}
	kind := c.Kind
	if kind == "" {
		kind = KindContract
	}
	doc := map[string]any{
		"kind": kind, "contract_id": c.ID, "version": c.Version, "serializer_id": c.SerializerID,
		"measured": c.Measured, "members": members,
	}
	if c.MeasurementEvidenceDigest != "" {
		doc["measurement_evidence_digest"] = c.MeasurementEvidenceDigest
	}
	return canonicalBytes(doc)
}

// DigestOf returns the member_contract_digest of raw: sha256 of its canonical bytes. It checks the shape only; it is how an
// operator computes the digest to pin, and says nothing about whether the contract would be admitted.
func DigestOf(raw []byte) (string, error) {
	c, err := parseContract(raw)
	if err != nil {
		return "", err
	}
	b, err := c.Canonical()
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// Admitted is a contract that passed Admit. Its fields are not exported, so a value of this type cannot be built in any other way.
type Admitted struct {
	c         Contract
	digest    string
	canonical []byte
}

// Digest is the member_contract_digest a Decision carries.
func (a *Admitted) Digest() string { return a.digest }

// Canonical returns a copy of the canonical contract bytes.
func (a *Admitted) Canonical() []byte { return append([]byte(nil), a.canonical...) }

// SerializerID is the serializer the contract pins.
func (a *Admitted) SerializerID() string { return a.c.SerializerID }

// Measured is the measured marker of the contract.
func (a *Admitted) Measured() string { return a.c.Measured }

// ID and Version identify the contract.
func (a *Admitted) ID() string { return a.c.ID }

// Version is the version of the admitted contract.
func (a *Admitted) Version() string { return a.c.Version }

// MatchesDecision refuses unless the Decision's member_contract_digest is the digest of this admitted contract (M55).
func (a *Admitted) MatchesDecision(memberContractDigest string) error {
	if memberContractDigest != a.digest {
		return refuse(CodeContractDigestMismatch, "the Decision names %s, the admitted contract is %s", memberContractDigest, a.digest)
	}
	return nil
}

// member returns the contract member with the given body_member name, or nil.
func (a *Admitted) member(name string) *Member {
	for i := range a.c.Members {
		if a.c.Members[i].BodyMember == name {
			return &a.c.Members[i]
		}
	}
	return nil
}

// memberFor returns the member whose covers match the logical path (admission guarantees at most one).
func (a *Admitted) memberFor(logical string) *Member {
	for i := range a.c.Members {
		if matches(a.c.Members[i].Covers[0], logical) {
			return &a.c.Members[i]
		}
	}
	return nil
}

// toProvider maps a logical path covered by the member to its provider path.
func (m *Member) toProvider(logical string) string {
	if m.Semantics == SemReplaceScalar {
		return m.BodyMember
	}
	prefix := m.Covers[0][:len(m.Covers[0])-1] // keeps the dot
	return m.BodyMember + "." + logical[len(prefix):]
}

// classify returns the class of a provider path: the most specific matching pattern wins, and admission guarantees two
// patterns of one specificity never match one path in different classes.
func (m *Member) classify(provider string) (string, bool) {
	best, class := 0, ""
	for _, set := range []struct {
		name string
		pats []string
	}{{ClassMutable, m.Mutable}, {ClassCreateOnly, m.CreateOnly}, {ClassCarried, m.Carried}, {ClassReserved, m.Reserved}} {
		for _, p := range set.pats {
			if matches(p, provider) && specificity(p) > best {
				best, class = specificity(p), set.name
			}
		}
	}
	return class, class != ""
}

// knownSerializers is the set of serializer ids this relay can produce.
var knownSerializers = map[string]bool{SerializerCanonicalV1: true}

// Admit reads, pins and checks a member contract. The contract is identified by the sha256 of its canonical bytes, which
// must be one of pinned (operator configuration); a contract the operator did not pin is refused whatever it says.
func Admit(contractBytes []byte, pinned []string) (*Admitted, error) {
	c, err := parseContract(contractBytes)
	if err != nil {
		return nil, err
	}
	canon, err := c.Canonical()
	if err != nil {
		return nil, err
	}
	digest := sha(canon)
	ok := false
	for _, p := range pinned {
		if p == digest {
			ok = true
		}
	}
	if !ok {
		return nil, refuse(CodeContractNotPinned, "contract digest %s is not pinned", digest)
	}
	for _, m := range c.Members {
		if m.Semantics == SemUnmeasured {
			return nil, refuse(CodeContractUnmeasured, "member %q has unmeasured semantics (the D5 gate refuses it)", m.BodyMember)
		}
	}
	for _, m := range c.Members {
		if m.Semantics == SemReplaceWholeMap && m.Unchanged == UnchangedOmit {
			return nil, refuse(CodeContractOmitUnsafe, "member %q: a replace-whole-map member cannot be omitted when unchanged (its keys would be lost)", m.BodyMember)
		}
	}
	if c.Measured == MeasuredProviderMeasured && c.MeasurementEvidenceDigest == "" {
		return nil, refuse(CodeContractNoEvidence, "a provider-measured contract needs measurement_evidence_digest")
	}
	if !knownSerializers[c.SerializerID] {
		return nil, refuse(CodeContractSerializer, "serializer_id %q is not known to this relay", c.SerializerID)
	}
	for i := range c.Members {
		for j := i + 1; j < len(c.Members); j++ {
			if overlap(c.Members[i].Covers[0], c.Members[j].Covers[0]) {
				return nil, refuse(CodeContractCoversOverlap, "members %q and %q cover overlapping paths", c.Members[i].BodyMember, c.Members[j].BodyMember)
			}
		}
	}
	for _, m := range c.Members {
		classes := []struct {
			name string
			pats []string
		}{{ClassMutable, m.Mutable}, {ClassCreateOnly, m.CreateOnly}, {ClassCarried, m.Carried}, {ClassReserved, m.Reserved}}
		for x := 0; x < len(classes); x++ {
			for y := x + 1; y < len(classes); y++ {
				for _, p := range classes[x].pats {
					for _, q := range classes[y].pats {
						if overlap(p, q) && specificity(p) == specificity(q) {
							return nil, refuse(CodeContractClassOverlap, "member %q: %q (%s) and %q (%s) match one path", m.BodyMember, p, classes[x].name, q, classes[y].name)
						}
					}
				}
			}
		}
	}
	return &Admitted{c: *c, digest: digest, canonical: canon}, nil
}
