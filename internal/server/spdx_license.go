package server

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// The identifiers of the SPDX License List (https://spdx.org/licenses/),
// then, after an empty line, its exceptions.
//
//go:embed spdx_licenses.txt
var spdxLicenseList string

// spdxLicenseIDs and spdxExceptionIDs map an identifier in lower case to
// how the list writes it: SPDX compares them without regard to case.
var spdxLicenseIDs, spdxExceptionIDs = func() (map[string]string, map[string]string) {
	index := func(list string) map[string]string {
		m := map[string]string{}
		for id := range strings.FieldsSeq(list) {
			m[strings.ToLower(id)] = id
		}
		return m
	}
	licenses, exceptions, _ := strings.Cut(strings.ReplaceAll(spdxLicenseList, "\r\n", "\n"), "\n\n")
	return index(licenses), index(exceptions)
}()

// spdxLicenseID is the listed identifier a name stands for. "+" after one
// means that version or a later one.
func spdxLicenseID(name string) (string, bool) {
	if id, ok := spdxLicenseIDs[strings.ToLower(name)]; ok {
		return id, true
	}
	if base, ok := strings.CutSuffix(name, "+"); ok {
		if id, ok := spdxLicenseIDs[strings.ToLower(base)]; ok {
			return id + "+", true
		}
	}
	return "", false
}

var spdxName = regexp.MustCompile(`^[A-Za-z0-9.+-]+$`)

// spdxExpression reads an SPDX license expression and writes it with the
// identifiers as the list has them. A name that is not listed goes through
// ref, or, when ref is nil, makes it no expression. The text comes from
// packages on endpoints, so nesting is counted rather than recursed into.
func spdxExpression(text string, ref func(string) string) (string, bool) {
	var out strings.Builder
	depth, operand, exception, licensed := 0, true, false, false
	for tok := range strings.FieldsSeq(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(text)) {
		switch {
		case exception:
			id, ok := spdxExceptionIDs[strings.ToLower(tok)]
			if !ok {
				return "", false
			}
			out.WriteString(" WITH " + id)
			exception, licensed = false, false
		case operand && tok == "(":
			depth++
			out.WriteString("(")
		case operand:
			id, ok := spdxLicenseID(tok)
			if !ok {
				if ref == nil || !spdxName.MatchString(tok) || tok == "AND" || tok == "OR" || tok == "WITH" {
					return "", false
				}
				id = ref(tok)
			}
			out.WriteString(id)
			operand, licensed = false, true
		case tok == ")" && depth > 0:
			depth--
			out.WriteString(")")
			licensed = false
		case tok == "AND" || tok == "OR":
			out.WriteString(" " + tok + " ")
			operand = true
		case tok == "WITH" && licensed:
			exception = true
		default:
			return "", false
		}
	}
	return out.String(), depth == 0 && !operand && !exception
}

type spdxExtractedLicense struct {
	LicenseID     string `json:"licenseId"`
	ExtractedText string `json:"extractedText"`
	Name          string `json:"name"`
	Comment       string `json:"comment"`
}

// spdxLicenseRefs collects the license names of a document that the SPDX
// list does not have, by their LicenseRef-. SPDX takes an unlisted name only
// that way; written as it is, it makes the whole document invalid.
type spdxLicenseRefs map[string]spdxExtractedLicense

var spdxRefUnsafe = regexp.MustCompile(`[^A-Za-z0-9.]+`)

func (r spdxLicenseRefs) ref(name string) string {
	// The hash keeps names apart that read the same once the characters a
	// reference may not have are gone. References, too, ignore case.
	sum := sha256.Sum256([]byte(strings.ToLower(name)))
	readable := spdxRefUnsafe.ReplaceAllString(name, "-")
	readable = strings.Trim(readable[:min(len(readable), 40)], "-.")
	id := "LicenseRef-"
	if readable != "" {
		id += readable + "-"
	}
	id += fmt.Sprintf("%x", sum[:6])
	if have, ok := r[strings.ToLower(id)]; ok {
		return have.LicenseID
	}
	title, _, _ := strings.Cut(name, "\n")
	if short := []rune(title); len(short) > 200 {
		title = string(short[:200]) + "…"
	}
	r[strings.ToLower(id)] = spdxExtractedLicense{LicenseID: id, ExtractedText: name, Name: strings.TrimSpace(title),
		Comment: "What the package names as its license; it is not an identifier of the SPDX License List."}
	return id
}

// declared is the licenseDeclared of a package that names lic.
func (r spdxLicenseRefs) declared(lic string) string {
	lic = strings.ToValidUTF8(strings.TrimSpace(lic), "\uFFFD")
	if lic == "" || strings.EqualFold(lic, "UNKNOWN") || strings.EqualFold(lic, "NOASSERTION") {
		return "NOASSERTION"
	}
	// Once without collecting, so that text that turns out to be no
	// expression leaves no reference behind that nothing uses.
	if _, ok := spdxExpression(lic, func(n string) string { return n }); ok {
		expr, _ := spdxExpression(lic, r.ref)
		return expr
	}
	return r.ref(lic)
}

func (r spdxLicenseRefs) list() []spdxExtractedLicense {
	out := make([]spdxExtractedLicense, 0)
	for _, k := range slices.Sorted(maps.Keys(r)) {
		out = append(out, r[k])
	}
	return out
}
