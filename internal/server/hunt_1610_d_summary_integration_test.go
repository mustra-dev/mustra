package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Whoever approves a deployment saw the package's name and not which version
// of it was asked for.
func TestAnApprovalRequestNamesTheVersion(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx, s := context.Background(), f.server()
	pol := store.ApprovalPolicy{ID: idgen.New("pol-"), Name: idgen.New("all-"), Module: "deploy", GroupIDs: []string{}, Enabled: true, CreatedBy: "test"}
	if err := f.st.UpsertApprovalPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(ctx, pol.ID) })
	pkg, rev := f.publishedPackage()
	f.exec(`UPDATE deploy_revisions SET label = '4.5.6' WHERE id = $1`, rev)
	act := store.ScheduledAction{ID: idgen.New("sch-"), Name: idgen.New("nightly "), PackageID: pkg, Operation: "install", AgentIDs: f.ids[:1], Kind: "daily", TimeOfDay: "03:00", FollowLatest: true, CreatedBy: f.author.Username}
	if _, err := f.st.UpsertScheduledAction(ctx, act); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteScheduledAction(ctx, act.ID) })
	body := `{"package_id":"` + pkg + `","operation":"install","agent_ids":["` + f.ids[0] + `"]}`
	for pattern, pv := range map[string]map[string]string{
		"POST /api/software/deploy":    nil,
		"POST /api/deploy/run":         nil,
		"POST /api/schedules/{id}/run": {"id": act.ID},
	} {
		rec := serveGated(s, pattern, "POST", "/", body, f.author, pv)
		var out struct{ Summary string }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusAccepted || !strings.Contains(out.Summary, "(version 4.5.6)") {
			t.Errorf("%s: %d %q", pattern, rec.Code, out.Summary)
		}
	}
}

func TestAnMCPDeploymentRequestNamesTheVersion(t *testing.T) {
	f := newMCPFixture(t)
	rf := newSoftwareRolloutFixture(t)
	pkg, rev := rf.publishedPackage()
	rf.exec(`UPDATE deploy_revisions SET label = '4.5.6' WHERE id = $1`, rev)
	tok, _ := f.token(f.requester, true, auth.PermFleetRead, auth.PermDeployManage)
	ctx, err := f.s.auth.TokenContext(f.ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	before := f.pending()
	if res := f.call(ctx, "request_package_deployment", `{"package":"`+pkg+`","operation":"install","agent_ids":["`+f.agent+`"]}`); res["isError"] == true {
		t.Fatal(toolText(res))
	}
	for id, r := range f.pending() {
		if _, old := before[id]; !old && !strings.Contains(r.Summary, "(version 4.5.6)") {
			t.Errorf("%q", r.Summary)
		}
	}
}
