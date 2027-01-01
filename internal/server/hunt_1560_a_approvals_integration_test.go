package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Expired requests are swept every five minutes, and until then one could
// still be approved, and ran.
func TestAnExpiredRequestCannotBeApproved(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	who, _ := f.person(nil, auth.PermApprovalsDecide)
	for when, want := range map[time.Duration]int{-time.Minute: http.StatusConflict, time.Hour: http.StatusOK} {
		until := time.Now().Add(when)
		req := store.ApprovalRequest{ID: idgen.New("apr-"), Module: "deploy", Summary: "expiry", Method: "POST", Path: "/x",
			Body: []byte("{}"), RequestedBy: "somebody else", ExpiresAt: &until}
		if err := f.st.CreateApprovalRequest(ctx, req); err != nil {
			t.Fatal(err)
		}
		rec := serveGated(s, "POST /api/approvals/{id}/decide", "POST", "/", `{"decision":"approve"}`, who, map[string]string{"id": req.ID})
		got, err := f.st.GetApprovalRequest(ctx, req.ID)
		if err != nil {
			t.Fatal(err)
		}
		if rec.Code != want || (got.DecidedBy == "") != (want == http.StatusConflict) {
			t.Errorf("expires in %s: %d %s, decided by %q", when, rec.Code, rec.Body, got.DecidedBy)
		}
		if want == http.StatusConflict && !strings.Contains(rec.Body.String(), "expired") {
			t.Errorf("does not say why: %s", rec.Body)
		}
	}
}
