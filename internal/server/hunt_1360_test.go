package server

import (
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// Lists that stop at a limit say how many there are, and an enrollment link
// that still works is never the one left out: it could not be revoked.
func TestListsSayHowManyThereAre(t *testing.T) {
	ts := newMDMTestServer(t)
	ts.enrolled(t, mdmUDIDA)
	who := ts.user(t, nil, auth.PermFleetRead, auth.PermDeployManage, auth.PermSettingsManage)
	get := func(pattern, id, body string, out any) {
		t.Helper()
		rec := ts.call(t, who, pattern, id, body)
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s: %d %s", pattern, rec.Code, rec.Body)
		}
	}
	clean := func() {
		mdmTestExec(t, `DELETE FROM mdm_enroll_tokens WHERE id LIKE 'cut-%'`)
		mdmTestExec(t, `DELETE FROM mdm_profile_history WHERE profile_id = 'cut'`)
	}
	clean()
	t.Cleanup(clean)

	mdmTestExec(t, `INSERT INTO mdm_enroll_tokens (id, token_hash, expires_at, created_at)
		VALUES ('cut-usable', 'cut-usable', now() + interval '1 day', now() - interval '9 days')`)
	mdmTestExec(t, `INSERT INTO mdm_enroll_tokens (id, token_hash, expires_at) SELECT 'cut-' || g, 'cut-' || g, now() - interval '1 hour' FROM generate_series(1, 203) g`)
	var toks mdmEnrollTokensResponse
	get("GET /api/mdm/enroll-tokens", "", "", &toks)
	found := false
	for _, k := range toks.Tokens {
		found = found || k.ID == "cut-usable" && k.Usable
	}
	if !found || len(toks.Tokens) != 200 || toks.Total < 204 {
		t.Errorf("%d links of %d, the usable one listed: %v", len(toks.Tokens), toks.Total, found)
	}

	mdmTestExec(t, `INSERT INTO mdm_profile_history (profile_id, action) SELECT 'cut', 'replaced' FROM generate_series(1, 203)`)
	var hist mdmProfileHistoryResponse
	get("GET /api/mdm/profiles/{id}/history", "cut", "", &hist)
	if len(hist.Changes) != 200 || hist.Total != 203 {
		t.Errorf("%d changes of %d, want 200 of 203", len(hist.Changes), hist.Total)
	}
}

// One kind of event filled the 200 places, and the count stopped there.
func TestSignalTestCountsEveryHitAndListsTheNewest(t *testing.T) {
	ts := newMDMTestServer(t)
	who := ts.user(t, nil, auth.PermFleetRead, auth.PermSettingsManage)
	agent := idgen.New("agt-")
	if err := ts.st.UpsertOnRegister(t.Context(), agent, proto.AgentInfo{Hostname: agent, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	clean := func() {
		mdmTestExec(t, `DELETE FROM process_events WHERE agent_id = $1`, agent)
		mdmTestExec(t, `DELETE FROM file_events WHERE agent_id = $1`, agent)
		mdmTestExec(t, `DELETE FROM yara_scans WHERE agent_id = $1`, agent)
		mdmTestExec(t, `DELETE FROM agents WHERE agent_id = $1`, agent)
	}
	t.Cleanup(clean)
	mdmTestExec(t, `INSERT INTO process_events (agent_id, kind, name, pid, at) SELECT $1, 'start', 'hunt1360', g, now() - interval '1 minute' FROM generate_series(1, 250) g`, agent)
	mdmTestExec(t, `INSERT INTO file_events (agent_id, path, op) VALUES ($1, '/hunt1360', 'write')`, agent)
	rec := ts.call(t, who, "POST /api/hunt/signals/test", "", `{"expression":"process.name equals 'hunt1360' OR file.path equals '/hunt1360'"}`)
	var out testSignalResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(out.Hits) != 200 || out.Total != 251 || out.Hits[0].Kind != "file" {
		t.Errorf("%d listed of %d, first %+v; want 200 of 251, the file event first", len(out.Hits), out.Total, out.Hits[0])
	}

	mdmTestExec(t, `INSERT INTO yara_scans (id, agent_id) SELECT 'cut-' || $1 || g, $1 FROM generate_series(1, 60) g`, agent)
	rec = serveGated(ts.s, "GET /api/hunt/rule-scans", "GET", "/api/hunt/rule-scans?limit=50", "", who, nil)
	var scans listYaraScansResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &scans); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(scans.Scans) != 50 || scans.Total < 60 {
		t.Errorf("%d scans of %d", len(scans.Scans), scans.Total)
	}
}

func TestDashboardAlertsNameTheirPanel(t *testing.T) {
	ts := newMDMTestServer(t)
	who := ts.user(t, nil, auth.PermFleetRead, auth.PermSettingsManage)
	clean := func() {
		mdmTestExec(t, `DELETE FROM dashboard_alerts WHERE id LIKE 'al-1360%'`)
		mdmTestExec(t, `DELETE FROM dashboards WHERE id = 'db-1360'`)
	}
	clean()
	t.Cleanup(clean)
	mdmTestExec(t, `INSERT INTO dashboards (id, name, panels) VALUES ('db-1360', 'd', '[{"id":"pn-1","title":"Offline","chart":"number","source":"endpoints"}]')`)
	mdmTestExec(t, `INSERT INTO dashboard_alerts (id, name, dashboard_id, panel_id, condition) VALUES ('al-1360a', 'a', 'db-1360', 'pn-1', '{"op":"zero"}'), ('al-1360b', 'b', 'db-1360', 'pn-gone', '{"op":"zero"}')`)
	rec := ts.call(t, who, "GET /api/dashboard-alerts", "", "")
	var out dashboardAlertsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := map[string]string{"al-1360b": "?"}
	for _, a := range out.Alerts {
		got[a.ID] = a.PanelTitle
	}
	if got["al-1360a"] != "Offline" || got["al-1360b"] != "" {
		t.Errorf("panel titles: %v", got)
	}
}
