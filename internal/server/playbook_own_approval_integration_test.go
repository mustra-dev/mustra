package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Somebody could approve their own playbook run by starting it with an API
// token of theirs, or by approving with one.
func TestOwnPlaybookRunIsNotApprovedThroughAToken(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermDeployManage, auth.PermApprovalsDecide, auth.PermFleetRead)
	second, _ := f.person(nil, auth.PermDeployManage, auth.PermApprovalsDecide, auth.PermFleetRead)
	asPerson := func(u *store.User) context.Context { return auth.WithUser(ctx, u) }
	asToken := func(u *store.User) context.Context {
		return auth.WithToken(auth.WithUser(ctx, &store.User{ID: auth.APITokenUserID, Username: "token:ci", Active: true}),
			[]string{auth.PermDeployManage, auth.PermApprovalsDecide}, &auth.TokenInfo{ID: "tok-1", Name: "ci", CreatorID: u.ID})
	}
	decide := func(c context.Context, runID string) int {
		r := httptest.NewRequestWithContext(c, "POST", "/", strings.NewReader(`{"approve":true}`))
		r.SetPathValue("id", runID)
		rec := httptest.NewRecorder()
		s.handleDecidePlaybookPause(rec, r)
		return rec.Code
	}
	for name, c := range map[string]struct {
		start, approve context.Context
		want           int
	}{
		"token, then its creator":    {asToken(who), asPerson(who), http.StatusForbidden},
		"person, then their token":   {asPerson(who), asToken(who), http.StatusForbidden},
		"token, then another":        {asToken(who), asPerson(second), http.StatusOK},
		"person, then another's":     {asPerson(who), asToken(second), http.StatusOK},
		"one person, both in person": {asPerson(who), asPerson(who), http.StatusForbidden},
	} {
		pb := f.playbookBy(who.Username, "", `[{"id":"a","kind":"approval"}]`)
		runID, _, err := s.launchPlaybookOn(c.start, pb, auth.CurrentUser(c.start).Username, map[string]bool{f.ids[0]: true})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; ; i++ {
			if p, err := f.st.GetPlaybookPause(ctx, runID); err == nil && p != nil && len(p.AgentIDs) > 0 {
				break
			}
			if i > 200 {
				t.Fatal("the run never waited for its approval")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if got := decide(c.approve, runID); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
}
