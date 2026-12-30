package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestExportRunFollowsTheSavedExport(t *testing.T) {
	s, st, _ := rolloutFixture(t)
	ctx := context.Background()
	if err := st.SetSetting(ctx, settingWebhookAllowedHosts, "127.0.0.1", "t"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.SetSetting(context.Background(), settingWebhookAllowedHosts, "", "t") })
	run := func() {
		t.Helper()
		if err := st.RecordPatchJobRun(ctx, store.PatchJobRun{ID: idgen.New("run-"), ScheduleName: "nightly", AgentCount: 1, TriggeredBy: "test"}); err != nil {
			t.Fatal(err)
		}
	}
	run()
	var during func()
	var posts, sent int
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var rows []any
		_ = json.NewDecoder(r.Body).Decode(&rows)
		posts, sent = posts+1, len(rows)
		if during != nil {
			during()
		}
	}))
	defer hook.Close()
	save := func(c store.ExportConfig) store.ExportConfig {
		t.Helper()
		out, err := st.UpsertExportConfig(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteExportConfig(context.Background(), c.ID) })
		return *out
	}
	fresh := func() store.ExportConfig {
		return save(store.ExportConfig{ID: idgen.New("exp-"), Name: "e", Source: string(sourceDeployments), Format: "json",
			Destination: "webhook", Target: hook.URL, IntervalMinutes: 5, Enabled: true})
	}
	press := func(ctx context.Context, id string) int {
		r := httptest.NewRequestWithContext(auth.WithUser(ctx, &store.User{ID: "u", Username: "u", IsAdmin: true}), http.MethodPost, "/", nil)
		r.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.handleRunExport(rec, r)
		return rec.Code
	}
	now := func(id string) store.ExportConfig {
		t.Helper()
		c, err := st.GetExportConfig(ctx, id)
		if err != nil || c == nil {
			t.Fatal(c, err)
		}
		return *c
	}

	// The page is closed while the rows are being delivered.
	c := fresh()
	leaving, leave := context.WithCancel(ctx)
	during = func() { leave(); time.Sleep(50 * time.Millisecond) }
	press(leaving, c.ID)
	during = nil
	if got := now(c.ID); got.LastRunAt == nil || got.LastError != "" || got.LastRowCount != sent || got.Cursor == "" {
		t.Errorf("after the page was closed the export says %+v; %d rows were delivered", got, sent)
	}

	// A second press while the first is still sending sends nothing twice.
	c, posts = fresh(), 0
	second := 0
	during = func() { during = nil; second = press(ctx, c.ID) }
	if code := press(ctx, c.ID); code != 200 || second != http.StatusConflict || posts != 1 {
		t.Errorf("first run %d, second %d, %d deliveries", code, second, posts)
	}

	// The source is changed while the old one is being sent: how far the old
	// one got is not how far the new one is.
	c = fresh()
	during = func() { c.Source = string(sourcePlaybooks); save(c) }
	press(ctx, c.ID)
	during = nil
	if got := now(c.ID); got.Source != string(sourcePlaybooks) || got.Cursor != "" {
		t.Errorf("the new source starts at %q (%s)", got.Cursor, got.Source)
	}

	// Paused, deleted or run by hand after the scheduler listed it.
	c, posts = fresh(), 0
	c.Enabled = false
	save(c)
	gone := fresh()
	_ = st.DeleteExportConfig(ctx, gone.ID)
	ran := fresh()
	_ = st.RecordExportRun(ctx, ran.ID, 0, "")
	for _, id := range []string{c.ID, gone.ID, ran.ID} {
		if _, _, err := s.runExportNow(ctx, id, true); !errors.Is(err, errExportNotDue) {
			t.Errorf("scheduled run: %v", err)
		}
	}
	if posts != 0 {
		t.Errorf("%d exports that were no longer due were sent", posts)
	}
	if code := press(ctx, c.ID); code != 200 || posts != 1 {
		t.Errorf("a paused export run by hand: %d, %d deliveries", code, posts)
	}
}
