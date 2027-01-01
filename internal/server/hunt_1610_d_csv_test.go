package server

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestExportedNumbersStayNumbers(t *testing.T) {
	body, _, err := formatRows("csv", []map[string]any{{"signal": "-61", "temp": -4.5, "text": "-1+cmd"}}, store.ExportConfig{})
	if err != nil || string(body) != "signal,temp,text\n-61,-4.5,'-1+cmd\n" {
		t.Errorf("%v %q", err, body)
	}
}
