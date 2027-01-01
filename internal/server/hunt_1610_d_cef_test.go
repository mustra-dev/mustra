package server

import (
	"testing"
)

func TestCEFLineEscapesOnlyWhatAValueNeeds(t *testing.T) {
	got := cefLine("patches", map[string]any{"patch": "a|b=c", "path": `C:\x`, "detail": "one\ntwo"})
	if want := `CEF:0|mustra|mustra|1.0|patches|patches|3|detail=one\ntwo patch=a|b\=c path=C:\\x`; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
