package server

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// Agents before 1.19.0 hand the text to a root shell.
func TestNotificationsCarryNoCommandSubstitution(t *testing.T) {
	n := eunToProto(store.EUNMessage{Title: "a `id`", Body: "/home/x/$(id) costs $5 (net) $((1))"})
	if n.Title != "a 'id'" || n.Body != "/home/x/$ (id) costs $5 (net) $ ((1))" {
		t.Errorf("%q %q", n.Title, n.Body)
	}
}
