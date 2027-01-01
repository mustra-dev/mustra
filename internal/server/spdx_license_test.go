package server

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// A name the SPDX list does not have makes a document invalid unless it is a
// LicenseRef- that the document explains.
func TestSPDXDeclaredLicense(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"MIT", "MIT"}, {"mit", "MIT"}, {"apache-2.0+", "Apache-2.0+"}, {"GPL-2.0+", "GPL-2.0+"},
		{"(MIT OR Apache-2.0)", "(MIT OR Apache-2.0)"},
		{"MIT AND (BSD-3-Clause OR GPL-2.0-only WITH Classpath-exception-2.0)", "MIT AND (BSD-3-Clause OR GPL-2.0-only WITH Classpath-exception-2.0)"},
		{"", "NOASSERTION"}, {"UNKNOWN", "NOASSERTION"}, {"noassertion", "NOASSERTION"},
		{"BSD", "LicenseRef-BSD-*"}, {"BSD OR MIT", "LicenseRef-BSD-* OR MIT"},
		{"Apache License, Version 2.0", "LicenseRef-Apache-License-Version-2.0-*"},
		{"MIT/Apache-2.0", "LicenseRef-MIT-Apache-2.0-*"},
		{"LicenseRef-Ours", "LicenseRef-LicenseRef-Ours-*"}, // theirs is not explained in this document
		{"MIT OR", "LicenseRef-MIT-OR-*"}, {"MIT WITH MIT", "LicenseRef-MIT-WITH-MIT-*"},
		{"(MIT", "LicenseRef-MIT-*"}, {"()", "LicenseRef-*"}, {"\u00e9\xff", "LicenseRef-*"},
		{"(MIT) WITH Classpath-exception-2.0", "LicenseRef-MIT-WITH-Classpath-exception-2.0-*"},
	} {
		refs := spdxLicenseRefs{}
		got := refs.declared(c.in)
		want := strings.ReplaceAll(regexp.QuoteMeta(c.want), `\*`, "[0-9a-f]{12}")
		if !regexp.MustCompile("^" + want + "$").MatchString(got) {
			t.Errorf("declared(%q) = %q, want %q", c.in, got, c.want)
		}
		if n := strings.Count(c.want, "*"); len(refs) != n {
			t.Errorf("declared(%q) explains %d names, want %d", c.in, len(refs), n)
		}
	}
	// Names that differ only in what a reference cannot hold stay apart.
	refs := spdxLicenseRefs{}
	if a, b := refs.declared("BSD (new)"), refs.declared("BSD, new"); a == b || len(refs) != 2 {
		t.Errorf("two licenses share %s", a)
	}
}

func TestSPDXDocumentExplainsUnlistedLicenses(t *testing.T) {
	ep := sbomExportEndpoint{Components: []store.SBOMComponentRow{
		{ComponentID: 1, Name: "a", License: "BSD"}, {ComponentID: 2, Name: "b", License: "bsd"}, {ComponentID: 3, Name: "c", License: "MIT"}}}
	doc := buildSPDX("x", []sbomExportEndpoint{ep}, time.Now(), "")
	if len(doc.ExtractedLicenses) != 1 || doc.ExtractedLicenses[0].ExtractedText != "BSD" {
		t.Fatalf("explained: %+v", doc.ExtractedLicenses)
	}
	ref := doc.ExtractedLicenses[0].LicenseID
	if doc.Packages[1].LicenseDeclared != ref || doc.Packages[2].LicenseDeclared != ref || doc.Packages[3].LicenseDeclared != "MIT" {
		t.Errorf("declared: %+v", doc.Packages[1:])
	}
	if raw, _ := json.Marshal(buildSPDX("x", nil, time.Now(), "")); strings.Contains(string(raw), "hasExtractedLicensingInfos") {
		t.Error("an empty list of explained licenses is written")
	}
}

// CycloneDX takes an unlisted license as a name, and only a valid expression
// as an expression.
func TestCycloneDXLicense(t *testing.T) {
	if l := cdxLicenses("(MIT OR Apache-2.0)"); l[0].Expression != "(MIT OR Apache-2.0)" {
		t.Errorf("%+v", l)
	}
	for _, name := range []string{"BSD OR MIT", "BSD", "MIT OR"} {
		if l := cdxLicenses(name); l[0].Expression != "" || l[0].License == nil || l[0].License.Name != name {
			t.Errorf("%s: %+v", name, l)
		}
	}
}

func FuzzSPDXDeclaredLicense(f *testing.F) {
	for _, s := range []string{"MIT", "(BSD OR MIT) AND x", "GPL-2.0-only WITH Classpath-exception-2.0", "((((", ")", "a\x00b", "\xff"} {
		f.Add(s)
	}
	word := regexp.MustCompile(`^LicenseRef-[A-Za-z0-9.-]+$`)
	f.Fuzz(func(t *testing.T, s string) {
		refs := spdxLicenseRefs{}
		got := refs.declared(s)
		if got == "NOASSERTION" {
			return
		}
		used := map[string]bool{}
		for _, tok := range strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(got)) {
			if _, ok := refs[strings.ToLower(tok)]; ok && word.MatchString(tok) {
				used[strings.ToLower(tok)] = true
				continue
			}
			_, license := spdxLicenseID(tok)
			_, exception := spdxExceptionIDs[strings.ToLower(tok)]
			if !license && !exception && tok != "AND" && tok != "OR" && tok != "WITH" {
				t.Fatalf("declared(%q) = %q: %q is not explained", s, got, tok)
			}
		}
		if len(used) != len(refs) {
			t.Fatalf("declared(%q) = %q explains names it does not use", s, got)
		}
	})
}
