package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// rightsFixture is an operator who holds every operational permission, over
// the endpoint mine only.
type rightsFixture struct {
	*mcpFixture
	op                   *store.User
	mine, other          string
	mineGroup, bothGroup string
}

func newRightsFixture(t *testing.T) *rightsFixture {
	t.Helper()
	f := &rightsFixture{mcpFixture: newMCPFixture(t)}
	f.s.runs = newInflight()
	f.mine, f.other = f.online("mine"), f.online("other")
	f.mineGroup, f.bothGroup = f.staticGroup(f.mine), f.staticGroup(f.mine, f.other)
	f.op = f.scopedUser(f.mineGroup, auth.PermFleetRead, auth.PermDeployManage, auth.PermPatchesManage,
		auth.PermSettingsManage, auth.PermAlertsTriage, auth.PermRecoveryKeys)
	return f
}

// send makes the request as the operator. params are path values, in pairs.
func (f *rightsFixture) send(pattern, body string, params ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	method, path, _ := strings.Cut(pattern, " ")
	pv := map[string]string{}
	for i := 0; i+1 < len(params); i += 2 {
		pv[params[i]] = params[i+1]
		path = strings.ReplaceAll(path, "{"+params[i]+"}", params[i+1])
	}
	return serveGated(f.s, pattern, method, path, body, f.op, pv)
}

// refused wants a refusal that names management rights.
func (f *rightsFixture) refused(what, pattern, body string, params ...string) {
	f.t.Helper()
	if w := f.send(pattern, body, params...); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "management rights") {
		f.t.Errorf("%s: %s: %d %.200q, want 403 over management rights", what, pattern, w.Code, w.Body)
	}
}

func (f *rightsFixture) allowed(what, pattern, body string, params ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	w := f.send(pattern, body, params...)
	if w.Code >= 300 {
		f.t.Errorf("%s: %s: %d %.200q, want it done", what, pattern, w.Code, w.Body)
	}
	return w
}

// sql runs one statement; what it leaves is removed with the endpoints.
func (f *rightsFixture) sql(q string, args ...any) {
	f.t.Helper()
	c, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close(f.ctx)
	if _, err := c.Exec(f.ctx, q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *rightsFixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *rightsFixture) after(undo func(context.Context)) {
	f.t.Cleanup(func() { undo(context.Background()) })
}

func (f *rightsFixture) revealRule(groups ...string) store.RevealRule {
	f.t.Helper()
	r := store.RevealRule{ID: idgen.New("rvl-"), Name: "rights", Kind: "rule", Enabled: true, GroupIDs: groups, PatternIDs: []string{"email"},
		Roots: map[string][]string{"linux": {"/home"}}, MinMatches: 1, IntervalHours: 24, MaxSizeBytes: 1 << 20, CreatedBy: f.requester.Username}
	f.must(f.st.UpsertRevealRule(f.ctx, r))
	f.after(func(ctx context.Context) { _ = f.st.DeleteRevealRule(ctx, r.ID) })
	return r
}

// The endpoint page asks this before it offers an action.
func TestMyAccessNamesTheEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	rec := httptest.NewRecorder()
	f.s.handleMyAccess(rec, httptest.NewRequestWithContext(auth.WithUser(f.ctx, f.op), "GET", "/api/access/me", nil))
	var got myAccessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	if got.Unrestricted || got.AgentIDs == nil || !slices.Equal(*got.AgentIDs, []string{f.mine}) {
		t.Errorf("limited to %s, got %s", f.mine, rec.Body)
	}
}
