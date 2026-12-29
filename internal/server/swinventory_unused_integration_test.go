package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// "Unused" needs somebody watching: only the endpoint that reported process
// starts through the whole window, and none of this product, is offered.
func TestRemoveUnusedNeedsAWatchedEndpoint(t *testing.T) {
	f := newMCPFixture(t)
	c, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(f.ctx)
	key := strings.ReplaceAll(idgen.New("app"), "-", "")
	pkg := store.SoftwarePackage{ID: idgen.New("sw-"), Name: key, Commands: map[string]store.SoftwareOps{"linux": {Remove: "true"}}}
	if _, err := f.st.UpsertSoftwarePackage(f.ctx, pkg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(f.ctx, pkg.ID) })
	day := 24 * time.Hour
	endpoints := map[string]string{}
	for name, x := range map[string]struct {
		started  []int // days ago with any process start
		used     int   // days ago the product ran
		reported int   // days ago the operating system says it was last used
	}{
		"watched":           {started: []int{60, 40, 10, 1}},
		"never watched":     {},
		"watched since":     {started: []int{5, 1}},
		"no longer watched": {started: []int{60, 20}},
		"used":              {started: []int{60, 1}, used: 3},
		"used, says the OS": {reported: 3},
		"old, says the OS":  {reported: 50},
	} {
		id := f.linuxHost("debian", "13")
		endpoints[id] = name
		row := store.PresenceRow{ProductKey: key, Name: key, Executable: key}
		if x.reported > 0 {
			row.LastUsedReported = time.Now().Add(-time.Duration(x.reported) * day)
		}
		if err := f.st.UpsertPresence(f.ctx, id, time.Now(), []store.PresenceRow{row}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(f.ctx, `UPDATE software_presence SET first_seen = now() - interval '90 days' WHERE agent_id = $1`, id); err != nil {
			t.Fatal(err)
		}
		start := func(exe string, ago int) {
			if _, err := c.Exec(f.ctx, `INSERT INTO software_usage_days (agent_id, exe, day, launches) VALUES ($1, $2, (now() AT TIME ZONE 'UTC')::date - $3::int, 1)`, id, exe, ago); err != nil {
				t.Fatal(err)
			}
		}
		for _, ago := range x.started {
			start("sh", ago)
		}
		if x.used > 0 {
			start(key, x.used)
		}
	}
	f.s.invalidateSwinventory()
	user := f.user(auth.PermFleetRead, auth.PermDeployManage)
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"dry_run":true,"unused_days":30,"package_id":"`+pkg.ID+`"}`))
	r.SetPathValue("key", key)
	w := httptest.NewRecorder()
	f.s.handleRemoveUnusedSoftware(w, r.WithContext(auth.WithUser(f.ctx, user)))
	var out removeUnusedSoftwareResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var got []string
	for _, d := range out.Devices {
		got = append(got, endpoints[d.AgentID])
	}
	if slices.Sort(got); !slices.Equal(got, []string{"old, says the OS", "watched"}) {
		t.Errorf("offered to remove from %q", got)
	}
	inv, err := f.s.swinventory(f.ctx, 30)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range inv.byKey[key].devices {
		if name := endpoints[d.AgentID]; name == "never watched" && d.Level != "unknown" {
			t.Errorf("%s: %s", name, d.Level)
		}
	}
}
