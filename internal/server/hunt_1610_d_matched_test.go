package server

import (
	"net/http/httptest"
	"testing"
)

func TestMatchedFilterTakesNoForAnAnswer(t *testing.T) {
	for query, want := range map[string]bool{"": false, "?matched=": false, "?matched=0": false, "?matched=false": false,
		"?matched=1": true, "?matched=true": true, "?matched=yes": true} {
		if got := matchedOnly(httptest.NewRequest("GET", "/api/file-events"+query, nil)); got != want {
			t.Errorf("%q: %v, want %v", query, got, want)
		}
	}
}
