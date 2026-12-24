package ecosystem

import (
	"strings"
	"unicode"

	"github.com/Masterminds/semver/v3"
	pep440 "github.com/aquasecurity/go-pep440-version"
)

// comparePEP440 is PyPI's canonical ordering (PEP 440).
func comparePEP440(a, b string) (int, bool) {
	va, errA := pep440.Parse(a)
	vb, errB := pep440.Parse(b)
	if errA != nil || errB != nil {
		return 0, false
	}
	return va.Compare(vb), true
}

// compareNpm uses semver ordering; invalid npm versions fall back to PEP 440
// ordering, matching the original matcher.
func compareNpm(a, b string) (int, bool) {
	va, errA := semver.NewVersion(a)
	vb, errB := semver.NewVersion(b)
	if errA == nil && errB == nil {
		return va.Compare(vb), true
	}
	return comparePEP440(a, b)
}

// compareSemverLoose parses semver (leading v allowed, e.g. Go tags and
// Composer versions); unparseable pairs fall back to the generic token order.
func compareSemverLoose(a, b string) (int, bool) {
	va, errA := semver.NewVersion(strings.TrimSpace(a))
	vb, errB := semver.NewVersion(strings.TrimSpace(b))
	if errA == nil && errB == nil {
		return va.Compare(vb), true
	}
	return compareGeneric(a, b)
}

// compareGeneric is the fallback used when a version is not valid semver or
// native ecosystem syntax: it tokenizes digits and letters (separators are
// ignored), compares digit runs as arbitrary-size integers and letters
// case-insensitively, and orders a numeric token greater than a string token.
func compareGeneric(a, b string) (int, bool) {
	ta := genericTokens(a)
	tb := genericTokens(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 0, true
	}
	for i := 0; i < len(ta) || i < len(tb); i++ {
		if i >= len(ta) {
			return paddingCompare(tb[i], true), true
		}
		if i >= len(tb) {
			return paddingCompare(ta[i], false), true
		}
		if c := compareToken(ta[i], tb[i]); c != 0 {
			return c, true
		}
	}
	return 0, true
}

type versionToken struct {
	num   bool
	value string
}

func genericTokens(s string) []versionToken {
	s = strings.ToLower(strings.TrimSpace(s))
	var tokens []versionToken
	runes := []rune(s)
	for i := 0; i < len(runes); {
		r := runes[i]
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			i++
			continue
		}
		j := i + 1
		for j < len(runes) && unicode.IsDigit(runes[j]) == unicode.IsDigit(r) && (unicode.IsLetter(runes[j]) || unicode.IsDigit(runes[j])) {
			j++
		}
		part := string(runes[i:j])
		if unicode.IsDigit(r) {
			part = trimLeadingZeros(part)
			tokens = append(tokens, versionToken{num: true, value: part})
		} else {
			tokens = append(tokens, versionToken{value: part})
		}
		i = j
	}
	return tokens
}

// paddingCompare orders a missing token against an existing one. A missing
// numeric token is zero; a missing string token is the release marker, which
// sorts after prerelease words (alpha, beta, rc, ...) and before unknown
// strings.
func paddingCompare(t versionToken, missingLeft bool) int {
	var c int
	if t.num {
		if t.value == "" { // zero
			c = 0
		} else {
			c = -1 // existing positive number > missing zero
		}
	} else {
		c = qualifierRank(t.value) - qualifierRelease
	}
	if missingLeft {
		return -c
	}
	return c
}

func compareToken(a, b versionToken) int {
	if a.num && b.num {
		return compareNumericStrings(a.value, b.value)
	}
	if a.num != b.num {
		if a.num {
			return 1
		}
		return -1
	}
	return strings.Compare(a.value, b.value)
}

func trimLeadingZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	return s
}

func compareNumericStrings(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// Maven ComparableVersion qualifier ranks.
const qualifierRelease = 5

var mavenQualifierRanks = map[string]int{
	"alpha": 0, "a": 0,
	"beta": 1, "b": 1,
	"milestone": 2, "m": 2,
	"rc": 3, "cr": 3,
	"snapshot": 4,
	"":         5, "ga": 5, "final": 5, "release": 5,
	"sp": 6,
}

func qualifierRank(q string) int {
	q = strings.ToLower(q)
	if rank, ok := mavenQualifierRanks[q]; ok {
		return rank
	}
	// Unknown qualifiers sort after release/sp by their spelling.
	return 7
}

// compareMaven implements a ComparableVersion-style ordering: separators
// (. - _ +) delimit tokens, digit and letter runs are separate tokens,
// numeric tokens compare numerically, qualifiers follow
// alpha < beta < milestone < rc < snapshot < release < sp < unknown.
func compareMaven(a, b string) (int, bool) {
	ta := mavenTokens(a)
	tb := mavenTokens(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 0, true
	}
	for i := 0; i < len(ta) || i < len(tb); i++ {
		if i >= len(ta) {
			return mavenPaddingCompare(tb[i], true), true
		}
		if i >= len(tb) {
			return mavenPaddingCompare(ta[i], false), true
		}
		if c := compareMavenToken(ta[i], tb[i]); c != 0 {
			return c, true
		}
	}
	return 0, true
}

type mavenToken struct {
	num   bool
	value string // digits without leading zeros, or lowercase qualifier
}

func mavenTokens(s string) []mavenToken {
	runes := []rune(strings.ToLower(strings.TrimSpace(s)))
	var out []mavenToken
	for i := 0; i < len(runes); {
		r := runes[i]
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			i++
			continue
		}
		j := i + 1
		for j < len(runes) && unicode.IsDigit(runes[j]) == unicode.IsDigit(r) && (unicode.IsLetter(runes[j]) || unicode.IsDigit(runes[j])) {
			j++
		}
		part := string(runes[i:j])
		if unicode.IsDigit(r) {
			part = strings.TrimLeft(part, "0")
			out = append(out, mavenToken{num: true, value: part})
		} else {
			if _, ok := mavenQualifierRanks[part]; !ok {
				// keep unknown qualifier spelling
			} else if rank := mavenQualifierRanks[part]; rank == 5 {
				part = ""
			} else {
				part = canonicalMavenQualifier(part)
			}
			out = append(out, mavenToken{value: part})
		}
		i = j
	}
	return out
}

func canonicalMavenQualifier(q string) string {
	switch q {
	case "a":
		return "alpha"
	case "b":
		return "beta"
	case "m":
		return "milestone"
	case "cr":
		return "rc"
	default:
		return q
	}
}

func compareMavenToken(a, b mavenToken) int {
	if a.num && b.num {
		if a.value == "" && b.value == "" {
			return 0
		}
		return compareNumericStrings(a.value, b.value)
	}
	if a.num != b.num {
		// In Maven, a numeric token is greater than a qualifier.
		if a.num {
			return 1
		}
		return -1
	}
	ra, rb := qualifierRank(a.value), qualifierRank(b.value)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	if ra >= 7 {
		return strings.Compare(a.value, b.value)
	}
	return 0
}

func mavenPaddingCompare(t mavenToken, missingLeft bool) int {
	var c int
	if t.num {
		if t.value == "" {
			c = 0
		} else {
			c = -1
		}
	} else {
		c = qualifierRank(t.value) - qualifierRelease
	}
	if missingLeft {
		return -c
	}
	return c
}

// compareRubyGems follows Gem::Version ordering: segments are letter/digit
// runs (separators ignored), numeric segments compare numerically, string
// segments compare lexicographically and sort before numeric segments
// (so 1.0.pre < 1.0), and trailing zero segments are removed.
func compareRubyGems(a, b string) (int, bool) {
	sa := rubySegments(a)
	sb := rubySegments(b)
	for i := 0; i < len(sa) || i < len(sb); i++ {
		if i >= len(sa) {
			if sb[i].num {
				if sb[i].value == "" {
					continue
				}
				return -1, true
			}
			return 1, true // missing numeric (0) > string prerelease
		}
		if i >= len(sb) {
			if sa[i].num {
				if sa[i].value == "" {
					continue
				}
				return 1, true
			}
			return -1, true
		}
		if c := compareRubyToken(sa[i], sb[i]); c != 0 {
			return c, true
		}
	}
	return 0, true
}

type rubyToken struct {
	num   bool
	value string
}

func rubySegments(s string) []rubyToken {
	s = strings.ToLower(strings.TrimSpace(s))
	runes := []rune(s)
	var out []rubyToken
	for i := 0; i < len(runes); {
		r := runes[i]
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			i++
			continue
		}
		j := i + 1
		for j < len(runes) && unicode.IsDigit(runes[j]) == unicode.IsDigit(r) && (unicode.IsLetter(runes[j]) || unicode.IsDigit(runes[j])) {
			j++
		}
		part := string(runes[i:j])
		if unicode.IsDigit(r) {
			part = strings.TrimLeft(part, "0")
			out = append(out, rubyToken{num: true, value: part})
		} else {
			out = append(out, rubyToken{value: part})
		}
		i = j
	}
	for len(out) > 0 && out[len(out)-1].num && out[len(out)-1].value == "" {
		out = out[:len(out)-1]
	}
	return out
}

func compareRubyToken(a, b rubyToken) int {
	if a.num && b.num {
		if a.value == "" && b.value == "" {
			return 0
		}
		return compareNumericStrings(a.value, b.value)
	}
	if a.num != b.num {
		if a.num {
			return 1 // numeric (release) > string (prerelease)
		}
		return -1
	}
	return strings.Compare(a.value, b.value)
}

// compareNuGet compares four-part numeric versions (missing parts are 0),
// prerelease labels with semver rules (numeric identifiers lower than string
// identifiers, case-insensitive), and ignores build metadata after '+'.
func compareNuGet(a, b string) (int, bool) {
	va, okA := parseNuGetVersion(a)
	vb, okB := parseNuGetVersion(b)
	if !okA || !okB {
		return compareGeneric(a, b)
	}
	for i := 0; i < 4; i++ {
		if va.parts[i] != vb.parts[i] {
			if va.parts[i] < vb.parts[i] {
				return -1, true
			}
			return 1, true
		}
	}
	if len(va.pre) == 0 && len(vb.pre) == 0 {
		return 0, true
	}
	if len(va.pre) == 0 {
		return 1, true // release > prerelease
	}
	if len(vb.pre) == 0 {
		return -1, true
	}
	for i := 0; i < len(va.pre) || i < len(vb.pre); i++ {
		if i >= len(va.pre) {
			return -1, true
		}
		if i >= len(vb.pre) {
			return 1, true
		}
		pa, pb := va.pre[i], vb.pre[i]
		if pa == pb {
			continue
		}
		na, nb := isDigits(pa), isDigits(pb)
		if na && nb {
			ca, cb := strings.TrimLeft(pa, "0"), strings.TrimLeft(pb, "0")
			if c := compareNumericStrings(ca, cb); c != 0 {
				return c, true
			}
			continue
		}
		if na != nb {
			if na {
				return -1, true // numeric prerelease id < alphanumeric
			}
			return 1, true
		}
		return strings.Compare(strings.ToLower(pa), strings.ToLower(pb)), true
	}
	return 0, true
}

type nugetVersion struct {
	parts [4]uint64
	pre   []string
}

func parseNuGetVersion(raw string) (nugetVersion, bool) {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "+"); idx >= 0 {
		s = s[:idx]
	}
	var pre []string
	if idx := strings.Index(s, "-"); idx >= 0 {
		if idx == len(s)-1 {
			return nugetVersion{}, false
		}
		pre = strings.Split(s[idx+1:], ".")
		s = s[:idx]
	}
	if s == "" {
		return nugetVersion{}, false
	}
	segments := strings.Split(s, ".")
	if len(segments) > 4 {
		return nugetVersion{}, false
	}
	var v nugetVersion
	for i, seg := range segments {
		if seg == "" || !isDigits(seg) {
			return nugetVersion{}, false
		}
		var n uint64
		for _, r := range seg {
			n = n*10 + uint64(r-'0')
		}
		v.parts[i] = n
	}
	v.pre = pre
	return v, true
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// compareCRAN compares CRAN package_version tuples: version parts separated
// by '.', '-' or '+' are compared numerically (missing parts are 0; trailing
// zero segments are equal). Unrecognized versions fall back to generic tokens.
func compareCRAN(a, b string) (int, bool) {
	pa, okA := cranParts(a)
	pb, okB := cranParts(b)
	if !okA || !okB {
		return compareGeneric(a, b)
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if c := compareNumericStrings(x, y); c != 0 {
			return c, true
		}
	}
	return 0, true
}

func cranParts(raw string) ([]string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false
	}
	repl := strings.NewReplacer("-", ".", "+", ".")
	s = repl.Replace(s)
	parts := strings.Split(s, ".")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || !isDigits(p) {
			return nil, false
		}
		out = append(out, strings.TrimLeft(p, "0"))
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out, true
}

// compareOpam follows opam version ordering loosely: '+', '-', '.', '_' and
// '~' separate tokens, numeric tokens compare numerically and strings compare
// lexicographically with '~' (prerelease) sorting before letters and numbers.
// Missing trailing tokens count as the release version. Unrecognized pairs
// fall back to generic order.
func compareOpam(a, b string) (int, bool) {
	ta := opamTokens(a)
	tb := opamTokens(b)
	if len(ta) == 0 && len(tb) == 0 {
		return 0, true
	}
	for i := 0; i < len(ta) || i < len(tb); i++ {
		if i >= len(ta) {
			return opamPadding(tb[i], true), true
		}
		if i >= len(tb) {
			return opamPadding(ta[i], false), true
		}
		if c := compareOpamToken(ta[i], tb[i]); c != 0 {
			return c, true
		}
	}
	return 0, true
}

func opamPadding(t versionToken, missingLeft bool) int {
	var c int
	if t.num {
		if t.value == "" {
			c = 0
		} else {
			c = -1 // missing zero < existing positive number
		}
	} else {
		c = 1 // missing release > prerelease string
	}
	if missingLeft {
		return c
	}
	return -c
}

func compareOpamToken(a, b versionToken) int {
	if a.num && b.num {
		return compareNumericStrings(a.value, b.value)
	}
	if a.num != b.num {
		if a.num {
			return 1
		}
		return -1
	}
	if a.value == "~" && b.value != "~" {
		return -1
	}
	if b.value == "~" && a.value != "~" {
		return 1
	}
	return strings.Compare(a.value, b.value)
}

func opamTokens(raw string) []versionToken {
	s := strings.ToLower(strings.TrimSpace(raw))
	runes := []rune(s)
	var out []versionToken
	for i := 0; i < len(runes); {
		r := runes[i]
		if r == '~' {
			out = append(out, versionToken{value: "~"})
			i++
			continue
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			i++
			continue
		}
		j := i + 1
		for j < len(runes) && unicode.IsDigit(runes[j]) == unicode.IsDigit(r) && (unicode.IsLetter(runes[j]) || unicode.IsDigit(runes[j])) {
			j++
		}
		part := string(runes[i:j])
		if unicode.IsDigit(r) {
			out = append(out, versionToken{num: true, value: trimLeadingZeros(part)})
		} else {
			out = append(out, versionToken{value: part})
		}
		i = j
	}
	return out
}
