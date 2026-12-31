package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// Software on an endpoint that is gone takes no seat. One that is only
// switched off is retired as well, within hours, and keeps its seat.
func TestRetiredEndpointsTakeNoSeats(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	key := idgen.New("seat ")
	for _, id := range f.ids {
		f.exec(`INSERT INTO software_presence (agent_id, product_key, name) VALUES ($1, $2, $2)`, id, key)
	}
	t.Cleanup(func() { f.exec(`DELETE FROM software_presence WHERE product_key = $1`, key) })
	seats := func() int {
		t.Helper()
		rec := httptest.NewRecorder()
		f.server().handleSoftwareInventory(rec, httptest.NewRequest("GET", "/api/software-inventory", nil))
		var out softwareInventoryResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(rec.Code, rec.Body, err)
		}
		for _, p := range out.Products {
			if p.Key == key {
				return p.Installed
			}
		}
		return 0
	}
	retire := func(id, reason, ago string) {
		f.exec(`UPDATE agents SET managed = false, retired_reason = $2, retired_at = now() - $3::interval WHERE agent_id = $1`, id, reason, ago)
	}
	for _, step := range []struct {
		name string
		do   func()
		want int
	}{
		{"all managed", func() {}, 3},
		{"off since yesterday", func() { retire(f.ids[0], "offline", "1 day") }, 3},
		{"off for two months", func() { retire(f.ids[0], "offline", "60 days") }, 2},
		{"retired by hand", func() { retire(f.ids[1], "retired by hand", "1 minute") }, 1},
		{"back again", func() {
			f.exec(`UPDATE agents SET managed = true, retired_at = NULL, retired_reason = '' WHERE agent_id = $1`, f.ids[0])
		}, 2},
	} {
		step.do()
		if got := seats(); got != step.want {
			t.Errorf("%s: %d seats, want %d", step.name, got, step.want)
		}
	}
}
