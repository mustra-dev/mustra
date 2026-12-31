package server

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"testing"
)

// A report too large to keep loses the last rows of its longest tables: every
// tag is closed and the sections after a long one are still there.
func TestLongReportKeepsEverySection(t *testing.T) {
	section := func(title string, rows int, cell string) string {
		return `<section class="rpt-section"><h2>` + title + `</h2><p class="rpt-meta">m</p><table><thead><tr><th>c</th></tr></thead><tbody>` +
			strings.Repeat(`<tr><td>`+cell+`</td></tr>`, rows) + `</tbody></table></section>`
	}
	text := `<section class="rpt-section"><h2>none</h2><p class="rpt-empty">Nothing matched.</p></section>`
	for _, c := range []struct {
		name  string
		parts []string
		room  int
		cut   int
	}{
		{"fits", []string{section("a", 5, "x"), text}, 4096, 0},
		{"one huge section first", []string{section("a", 5000, "é&lt;/tr&gt;"), section("b", 5, "x"), text}, 8192, 1},
		{"two huge sections", []string{section("a", 5000, "x"), text, section("b", 5000, "y")}, 8192, 2},
		{"one row larger than the report", []string{section("a", 1, strings.Repeat("é", 9000)), section("b", 5, "x")}, 8192, 1},
	} {
		titles := make([]string, len(c.parts))
		for i, p := range c.parts {
			titles[i] = p[:strings.Index(p, "</h2>")]
		}
		fitSections(c.parts, c.room)
		all := strings.Join(c.parts, "")
		if len(all) > c.room {
			t.Errorf("%s: %d bytes, room for %d", c.name, len(all), c.room)
		}
		if n := strings.Count(all, "too long for the report"); n != c.cut {
			t.Errorf("%s: %d sections cut, want %d", c.name, n, c.cut)
		}
		for _, title := range titles {
			if !strings.Contains(all, title) {
				t.Errorf("%s: a section is gone: %s", c.name, title)
			}
		}
		if err := wellFormed(all); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func wellFormed(fragment string) error {
	d := xml.NewDecoder(strings.NewReader("<r>" + fragment + "</r>"))
	for {
		if _, err := d.Token(); err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("not well formed: %w", err)
		}
	}
}
