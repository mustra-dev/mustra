package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// The page's cost tiles added euros to dollars and called the sum USD.
func TestSoftwareCostsAreKeptApartByCurrency(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	inv := func() softwareInventoryResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		f.server().handleSoftwareInventory(rec, httptest.NewRequest("GET", "/api/software-inventory", nil))
		var out softwareInventoryResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(rec.Code, rec.Body, err)
		}
		return out
	}
	costs := func(sum swSummary) map[string]int64 {
		out := map[string]int64{}
		for _, c := range sum.Costs {
			out[c.Currency] = c.AnnualCents
		}
		return out
	}
	before := costs(inv().Summary)
	want := maps.Clone(before)
	for _, c := range []struct {
		currency string
		cents    int64
	}{{"EUR", 100}, {"eur ", 20}, {"USD", 3}} {
		key := idgen.New("currency ")
		f.exec(`INSERT INTO software_presence (agent_id, product_key, name) VALUES ($1, $2, $2)`, f.ids[0], key)
		t.Cleanup(func() { f.exec(`DELETE FROM software_presence WHERE product_key = $1`, key) })
		id := idgen.New("trk-")
		if err := f.st.UpsertTrackedProduct(context.Background(), store.TrackedProduct{ID: id, ProductKey: key, Name: key, Executables: []string{}, Currency: c.currency, CostPerSeatCents: c.cents}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteTrackedProduct(context.Background(), id) })
		want[strings.ToUpper(strings.TrimSpace(c.currency))] += c.cents
	}
	if got := costs(inv().Summary); !maps.Equal(got, want) {
		t.Errorf("costs by currency are %v, want %v", got, want)
	}
	rec := httptest.NewRecorder()
	f.server().handleSoftwareInventory(rec, httptest.NewRequest("GET", "/api/software-inventory?format=csv", nil))
	if head, _, _ := strings.Cut(rec.Body.String(), "\n"); !strings.HasSuffix(strings.TrimSpace(head), ",currency") || !strings.Contains(rec.Body.String(), ",EUR") {
		t.Errorf("the CSV does not say which currency: %s", rec.Body)
	}
}
