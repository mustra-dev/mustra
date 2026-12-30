package server

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// 213,504 days overflow a duration to a few minutes: retired endpoints that
// should have been kept for centuries were deleted.
func TestPurgeAfterHasALimit(t *testing.T) {
	f := newLeftOut(t)
	const route = "POST /api/assets/purge-after"
	t.Cleanup(func() { f.exec(`DELETE FROM settings WHERE key = $1`, assetPurgeAfterSetting) })
	if rec := serveGated(f.s, route, "POST", "/", `{"days":213504}`, f.admin, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("a value that overflows: %d %s", rec.Code, rec.Body)
	}
	if err := f.st.SetSetting(context.Background(), assetPurgeAfterSetting, "213504", "old version"); err != nil {
		t.Fatal(err)
	}
	if got := f.s.purgeAfter(); got != maxPurgeAfterDays*24*time.Hour {
		t.Errorf("a stored one deletes after %v", got)
	}
	f.save(route, "", `{"days":90}`)
	if got := f.s.purgeAfter(); got != 90*24*time.Hour {
		t.Errorf("90 days are %v", got)
	}
}
