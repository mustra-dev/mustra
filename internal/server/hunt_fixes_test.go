package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/backupsrc"
	"github.com/mustra-dev/mustra/internal/store"
)

func callSaveUser(h http.HandlerFunc, u *store.User, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	h(w, r.WithContext(auth.WithUser(r.Context(), u)))
	return w
}

func TestCEFAuditLineKeepsValuesInTheirFields(t *testing.T) {
	line := syslogLine("cef", auditEvent{Action: "a|b", Actor: "alice", Target: `C:\x=1|2`, Outcome: "ok", Severity: "info"}, "filter=a\nb")
	if want := `|a\|b|a\|b|3|suser=alice target=C:\\x\=1|2 outcome=ok msg=filter\=a\nb`; !strings.Contains(line, want) {
		t.Errorf("%q lacks %q", line, want)
	}
	if strings.Contains(line, "\n") {
		t.Error("the event is split over two lines")
	}
	if line := syslogLine("cef", auditEvent{Action: "a", Outcome: "ok"}, ""); !strings.Contains(line, "outcome=ok rt=") || strings.Contains(line, "msg=") {
		t.Errorf("without detail: %q", line)
	}
}

func TestPBSGroupGoesToTheGuestItBacksUp(t *testing.T) {
	at := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	guest := func(name, agent, typ string, last time.Time) backupStatus {
		return backupStatus{BackupGuest: proto.BackupGuest{VMID: 100, Name: name, Type: typ, LastBackup: last.Format(time.RFC3339)}, AgentID: agent}
	}
	web, db := guest("web", "a-web", "qemu", at), guest("db", "a-db", "qemu", at.Add(time.Hour))
	item := func(last time.Time) backupsrc.Item { return backupsrc.Item{Type: "vm", VMID: 100, LastBackup: &last} }
	for _, list := range [][]backupStatus{{web, db}, {db, web}} {
		if g, ok := guestOfBackup(list, item(at)); !ok || g.AgentID != "a-web" {
			t.Errorf("web's backup went to %+v, %v", g, ok)
		}
		// Neither has this backup: both are named, no endpoint is claimed.
		if g, ok := guestOfBackup(list, item(at.Add(9*time.Hour))); !ok || g.AgentID != "" || !strings.Contains(g.Name, "web") || !strings.Contains(g.Name, "db") {
			t.Errorf("undecided: %+v, %v", g, ok)
		}
	}
	if g, ok := guestOfBackup([]backupStatus{web}, item(at.Add(9*time.Hour))); !ok || g.AgentID != "a-web" {
		t.Errorf("the only guest of that number: %+v, %v", g, ok)
	}
	if _, ok := guestOfBackup([]backupStatus{guest("ct", "a-ct", "lxc", at)}, item(at)); ok {
		t.Error("a container was taken for the VM")
	}
}

func TestExpiredExceptionRescoresToday(t *testing.T) {
	f := newMCPFixture(t)
	policy := newID("pol-")
	if err := f.st.UpsertCompliancePolicy(f.ctx, store.CompliancePolicy{ID: policy, Name: policy, OS: "linux", Source: "imported", Checks: []byte("[]")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteCompliancePolicy(context.Background(), policy) })
	if err := f.st.ReplaceComplianceResults(f.ctx, f.agent, policy, []store.ComplianceResult{
		{CheckID: "1", Title: "Ensure one", State: "pass"}, {CheckID: "2", Title: "Ensure two " + policy, State: "fail"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expires := now.Add(-10 * time.Minute)
	exc, err := f.st.CreateComplianceException(f.ctx, store.ComplianceException{ID: newID("exc-"), Title: "Ensure two " + policy, Reason: "test", ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.st.DeleteComplianceException(context.Background(), exc.ID) })
	// As scored while the exception held.
	if err := f.st.RecordComplianceScore(f.ctx, store.ComplianceScore{AgentID: f.agent, PolicyID: policy, Score: 100, Pass: 1}); err != nil {
		t.Fatal(err)
	}
	score := func() float64 {
		t.Helper()
		all, err := f.st.ComplianceScoreHistory(f.ctx, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range all {
			if c.AgentID == f.agent && c.PolicyID == policy {
				return c.Score
			}
		}
		t.Fatal("no score today")
		return 0
	}
	if got := f.s.rescoreExpired(f.ctx, expires, now); !got.Equal(now) || score() != 100 {
		t.Errorf("an exception already seen expired rescored: %v", score())
	}
	if f.s.rescoreExpired(f.ctx, now.Add(-time.Hour), now); score() != 50 {
		t.Errorf("score %v after the exception expired, want 50", score())
	}
}
