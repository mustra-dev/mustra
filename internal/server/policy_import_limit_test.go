package server

import (
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// Half a benchmark was imported as if it were the whole.
func TestPolicyImportRefusesAFileOverTheLimit(t *testing.T) {
	s := &Server{logger: slog.Default()}
	body := "checks: []\n#" + strings.Repeat("x", maxPolicyFile)
	admin := &store.User{ID: "u-a", Username: "a", Active: true, IsAdmin: true}
	w := callSaveUser(s.handleImportPolicy, admin, "POST", "/api/compliance/import", body)
	if w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "8 MB") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w = callSaveUser(s.handleImportPolicy, admin, "POST", "/api/compliance/import", "checks: []"); w.Code != http.StatusBadRequest {
		t.Errorf("a small file without checks: %d %s", w.Code, w.Body)
	}
}
