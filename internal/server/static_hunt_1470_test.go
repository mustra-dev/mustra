package server

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// Many elements get their display from a class, which beats the browser's own
// rule for the hidden attribute: a form hidden from somebody without the
// permission stayed on screen.
func TestHiddenBeatsEveryDisplayClass(t *testing.T) {
	css, err := staticFS.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), "\n[hidden][hidden] { display: none !important; }\n") {
		t.Error("app.css has no rule that makes hidden win")
	}
	// The other way round: a style set from script no longer shows an element
	// that has the attribute.
	pages, err := fs.Glob(staticFS, "static/*.html")
	if err != nil {
		t.Fatal(err)
	}
	shown := regexp.MustCompile(`\.style\.display = "[^n"]`)
	for _, p := range append(pages, "static/app.js") {
		b, err := staticFS.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if m := shown.Find(b); m != nil {
			t.Errorf("%s shows an element with %s…: set hidden = false", p, m)
		}
	}
}
