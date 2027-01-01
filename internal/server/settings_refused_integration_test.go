package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

// A save that is refused changes nothing. The first field used to be stored
// before the next was checked, and took effect at the next restart.
func TestRefusedAgentSettingsAreNotStored(t *testing.T) {
	f := newMCPFixture(t)
	admin := auth.WithUser(context.Background(), &store.User{ID: f.requester.ID, Username: f.requester.Username, IsAdmin: true})
	keys := []string{settingStaleAfterSeconds, settingOfflineExpirySeconds, settingAgentNATSURL}
	was, err := f.st.GetAllSettings(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, k := range keys {
			_ = f.st.SetSetting(context.Background(), k, was[k], "test")
		}
	})
	for _, k := range keys {
		if err := f.st.SetSetting(f.ctx, k, "", "test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, body := range []string{
		`{"stale_after_seconds":77,"offline_expiry_seconds":10}`,
		`{"stale_after_seconds":77,"offline_expiry_seconds":7777,"agent_nats_url":"http://nats.example.com"}`,
		`{"stale_after_seconds":77,"offline_expiry_seconds":7777,"stream_retention_hours":100000}`,
	} {
		rec := httptest.NewRecorder()
		f.s.handleUpdateSettings(rec, httptest.NewRequestWithContext(admin, "PUT", "/api/admin/settings", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
		now, err := f.st.GetAllSettings(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if now[k] != "" {
				t.Errorf("%s: refused, but %s is now %q", body, k, now[k])
				_ = f.st.SetSetting(f.ctx, k, "", "test")
			}
		}
	}
}

// The form sends the agents' address with every save, so one stored before it
// was checked must not keep the fields next to it from being changed.
func TestAnOldNATSAddressDoesNotBlockOtherSettings(t *testing.T) {
	ten, old, changed := 10, "nats://h:4222?x=1", "nats://h:4222?x=2"
	if err := checkAgentSettings(updateSettingsRequest{StaleAfterSeconds: &ten, AgentNATSURL: &old}, old); err != nil {
		t.Errorf("unchanged: %v", err)
	}
	if checkAgentSettings(updateSettingsRequest{AgentNATSURL: &changed}, old) == nil {
		t.Error("a new address that is not one was accepted")
	}
}

// The limits are checked before they are stored, only an administrator
// changes the audit log's, and nothing is deleted from it until one is set.
func TestRecordRetentionSettings(t *testing.T) {
	f := newMCPFixture(t)
	f.s.js, f.s.scim = noStreams{}, &scim.Server{}
	keys := []string{settingHistoryRetentionDays, settingAuditRetentionDays}
	set := func(k, v string) {
		t.Helper()
		if err := f.st.SetSetting(context.Background(), k, v, "test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, k := range keys {
		set(k, "")
	}
	t.Cleanup(func() {
		for _, k := range keys {
			_ = f.st.SetSetting(context.Background(), k, "", "test")
		}
	})
	save := func(isAdmin bool, body string) int {
		ctx := auth.WithUser(context.Background(), &store.User{ID: f.requester.ID, Username: f.requester.Username, IsAdmin: isAdmin})
		rec := httptest.NewRecorder()
		f.s.handleUpdateSettings(rec, httptest.NewRequestWithContext(ctx, "POST", "/api/admin/settings", strings.NewReader(body)))
		return rec.Code
	}
	stored := func() string {
		t.Helper()
		now, err := f.st.GetAllSettings(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return now[keys[0]] + "/" + now[keys[1]]
	}
	for _, c := range []struct {
		admin bool
		body  string
		code  int
		want  string
	}{
		{true, `{"history_retention_days":89}`, 400, "/"},
		{true, `{"history_retention_days":-1}`, 400, "/"},
		{true, `{"history_retention_days":100,"audit_retention_days":3651}`, 400, "/"},
		{false, `{"history_retention_days":100,"audit_retention_days":100}`, 403, "/"},
		{false, `{"audit_retention_days":0,"history_retention_days":120}`, 200, "120/"},
		{true, `{"audit_retention_days":365}`, 200, "120/365"},
		{false, `{"audit_retention_days":0}`, 403, "120/365"},
		{true, `{"history_retention_days":0,"audit_retention_days":0}`, 200, "0/0"},
	} {
		if code := save(c.admin, c.body); code != c.code || stored() != c.want {
			t.Errorf("%s (administrator: %v): %d, stored %q, want %d and %q", c.body, c.admin, code, stored(), c.code, c.want)
		}
	}

	mark := idgen.New("old-")
	old := func() int {
		return cleanupCount(t, `SELECT (SELECT count(*) FROM audit_events WHERE target = $1) + (SELECT count(*) FROM question_history WHERE text = $1)`, mark)
	}
	cleanupCount(t, `WITH a AS (INSERT INTO audit_events (action, actor, target, at) VALUES ('test','test',$1,now() - interval '30 years') RETURNING 1),
		q AS (INSERT INTO question_history (id, text, asked_at) VALUES ($1,$1,now() - interval '30 years') RETURNING 1) SELECT count(*) FROM a, q`, mark)
	f.s.pruneRecords(f.ctx, time.Now())
	if n := old(); n != 2 {
		t.Errorf("both kept for ever, but %d of 2 are left", n)
	}
	for _, k := range keys {
		set(k, "soon") // not a number: keep, and do not guess
	}
	f.s.pruneRecords(f.ctx, time.Now())
	if n := old(); n != 2 {
		t.Errorf("unreadable limits, but %d of 2 are left", n)
	}
	for _, k := range keys {
		set(k, "")
	}
	f.s.pruneRecords(f.ctx, time.Now())
	if n := old(); n != 1 {
		t.Errorf("by default: %d left, want the audit entry only", n)
	}
	set(settingAuditRetentionDays, "3650")
	was := cleanupCount(t, `SELECT count(*) FROM audit_events WHERE action = 'audit.pruned'`)
	f.s.pruneRecords(f.ctx, time.Now())
	if n := old(); n != 0 {
		t.Errorf("with a limit: %d left", n)
	}
	if n := cleanupCount(t, `SELECT count(*) FROM audit_events WHERE action = 'audit.pruned'`); n != was+1 {
		t.Errorf("%d clean-ups of the audit log are in it, want one more than %d", n, was)
	}
}

// One save may bring several sections, and a refusal in the last used to
// leave the earlier ones stored without a word.
func TestARefusedSectionStoresNoOther(t *testing.T) {
	f := newMCPFixture(t)
	admin := auth.WithUser(context.Background(), &store.User{ID: f.requester.ID, Username: f.requester.Username, IsAdmin: true})
	was, err := f.st.GetAllSettings(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	restore := func() {
		now, _ := f.st.GetAllSettings(context.Background())
		for k, v := range now {
			if v != was[k] {
				_ = f.st.SetSetting(context.Background(), k, was[k], "test")
			}
		}
	}
	t.Cleanup(restore)
	for _, refused := range []string{
		`"macos_mdm_enroll_url":"ftp://x"`,
		`"import_allowed_hosts":"https://a.example/x"`,
		`"webhook_allowed_hosts":"https://a.example/x"`,
		`"sso_allowed_domains":"nodot"`,
		`"scim_token":"short"`,
		`"backdoor_password":"short"`,
		`"backdoor_username":"somebody"`,
		`"mail_host":"a b","mail_from":"a@example.com"`,
		`"fleet_url":"ftp://x"`,
	} {
		body := `{"uninstall_password":"a long enough one","update_repo":"a/b","import_allowed_hosts":"b.example",` + refused + `}`
		rec := httptest.NewRecorder()
		f.s.handleUpdateSettings(rec, httptest.NewRequestWithContext(admin, "POST", "/api/admin/settings", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", refused, rec.Code, rec.Body)
		}
		now, err := f.st.GetAllSettings(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range now {
			if v != was[k] {
				t.Errorf("%s: refused, but %s is stored", refused, k)
			}
		}
		restore()
	}
}
