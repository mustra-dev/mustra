package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestCMDBItems(t *testing.T) {
	seen := time.Date(2027, 1, 4, 9, 12, 44, 0, time.FixedZone("", 3600))
	ep := func(id, host, os, platform string, online bool, ips ...string) store.AgentRecord {
		return store.AgentRecord{AgentID: id, Hostname: host, OS: os, Platform: platform, PlatformVersion: "1", Managed: true,
			Online: online, LastHeartbeat: &seen, IPs: ips, MemTotalMB: 2048}
	}
	retired := ep("gone", "gone", "linux", "debian", false)
	retired.Managed = false
	items, ambiguous := cmdbItems([]store.AgentRecord{
		ep("srv", "db-1", "linux", "debian", true, "127.0.0.1", "fe80::1", "10.0.0.5/24"),
		ep("lap", "lap-1", "linux", "fedora", true, "10.0.0.6", "172.17.0.1"),
		ep("dc", "DC-1", "windows", "Microsoft Windows Server 2022 Standard", true),
		ep("pc", "pc-1", "windows", "Microsoft Windows 11 Pro", true),
		ep("mac", "mac-1", "darwin", "darwin", true),
		ep("box", "box-1", "linux", "alpine", true),
		// Reinstalled: only the record that is online is the machine.
		ep("old", "WEB", "linux", "debian", false), ep("new", "web", "linux", "debian", true),
		// Two machines that are both there cannot be told apart by name.
		ep("t1", "twin", "linux", "debian", true), ep("t2", "twin", "linux", "debian", true),
		retired,
	}, map[string]proto.HardwareInfo{
		"srv": {Serial: "SN1", Chassis: "virtual"}, "lap": {Serial: "Default string", Chassis: "laptop", CPUCoresPhysical: 4},
		"dc": {Serial: "SAME", Chassis: "server"}, "pc": {Serial: "SAME", Chassis: "desktop"},
		"box": {Chassis: "container"},
	}, "Mustra")
	got := map[string]cmdbItem{}
	for _, it := range items {
		got[it.Source.NativeKey] = it
	}
	for id, class := range map[string]string{"srv": "cmdb_ci_linux_server", "lap": "cmdb_ci_computer", "dc": "cmdb_ci_win_server",
		"pc": "cmdb_ci_computer", "mac": "cmdb_ci_computer", "new": "cmdb_ci_linux_server"} {
		if got[id].ClassName != class {
			t.Errorf("%s is %q, want %q", id, got[id].ClassName, class)
		}
	}
	if len(got) != 6 {
		t.Errorf("sent %d items: %v", len(got), got)
	}
	if strings.Join(ambiguous, ",") != "twin,twin" {
		t.Errorf("left out: %v", ambiguous)
	}
	srv, lap := got["srv"], got["lap"]
	if srv.Values["serial_number"] != "SN1" || srv.Values["ip_address"] != "10.0.0.5" || srv.Values["virtual"] != "true" ||
		srv.Values["os"] != "Linux debian" || srv.Values["ram"] != "2048" || srv.Source.Recency != "2027-01-04 08:12:44" {
		t.Errorf("server item: %+v", srv)
	}
	for _, k := range []string{"serial_number", "ip_address"} {
		if v, ok := lap.Values[k]; ok {
			t.Errorf("a %s that identifies nothing was sent: %q", k, v)
		}
	}
	if lap.Values["cpu_core_count"] != "4" || lap.Values["virtual"] != "false" {
		t.Errorf("laptop item: %+v", lap)
	}
	if _, ok := got["mac"].Values["virtual"]; ok {
		t.Error("said whether a machine is virtual without knowing")
	}
	if got["dc"].Values["serial_number"] != "" || got["pc"].Values["serial_number"] != "" {
		t.Error("a serial number two machines share was sent")
	}
	if !srv.Settings.WithoutDowngrade || !srv.Settings.WithoutSwitch {
		t.Error("an item could change class")
	}
}

func TestSendCMDBReadsEveryItem(t *testing.T) {
	const ok = `"sysId":"0123456789abcdef0123456789abcdef","operation":"INSERT","errorCount":0`
	batch := make([]cmdbItem, 3)
	for name, c := range map[string]struct {
		status  int
		body    string
		refused string
		err     string
	}{
		"all taken": {200, `{"result":{"items":[{` + ok + `,"inputIndices":[1]},{` + ok + `,"inputIndices":[0,2]}]}}`, "map[]", ""},
		"in order":  {200, `{"result":{"items":[{` + ok + `},{` + ok + `},{` + ok + `}]}}`, "map[]", ""},
		"one refused": {200, `{"result":{"items":[{` + ok + `,"inputIndices":[0]},{` + ok + `,"inputIndices":[2]},{"sysId":"Unknown","inputIndices":[1],"errorCount":1,"errors":[{"error":"ABANDONED","message":"too many"}]}]}}`,
			"map[1:ABANDONED too many]", ""},
		"unidentified":     {200, `{"result":{"items":[{` + ok + `,"inputIndices":[0,1]},{"sysId":"Unknown","inputIndices":[2]}]}}`, "map[2:ServiceNow could not identify it]", ""},
		"not all answered": {200, `{"result":{"items":[{` + ok + `,"inputIndices":[0,1,9]}]}}`, "map[2:ServiceNow did not say what became of it]", ""},
		"no access":        {401, `{"error":{"message":"User Not Authenticated"}}`, "map[]", "401"},
		"not JSON":         {200, `<html>sign in</html>`, "map[]", "could not be read"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(c.status)
			fmt.Fprint(w, c.body)
		}))
		refused, err := snowClient{base: srv.URL}.sendCMDB(context.Background(), "Mustra", batch)
		srv.Close()
		if fmt.Sprint(refused) != c.refused || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: refused %v, error %v", name, refused, err)
		}
	}
}

func TestCMDBExportRun(t *testing.T) {
	f := newMCPFixture(t)
	// The run sends every endpoint and refuses two of one name, which other
	// tests leave in the database.
	if _, err := f.sql(t).Exec(f.ctx, `UPDATE agents SET hostname = agent_id WHERE lower(hostname) IN
		(SELECT lower(hostname) FROM agents GROUP BY 1 HAVING count(*) > 1)`); err != nil {
		t.Fatal(err)
	}
	key, _ := vault.GenerateKey()
	v, err := vault.New(f.st, key)
	if err != nil {
		t.Fatal(err)
	}
	f.s.vault = v
	admin := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	save := func(body string) *httptest.ResponseRecorder {
		return f.route(admin, "POST /api/connect/exports", "", body)
	}
	if w := save(`{"name":"x","source":"findings","destination":"servicenow_cmdb"}`); w.Code != 400 {
		t.Fatalf("findings to the CMDB: %d", w.Code)
	}
	w := save(`{"name":"cmdb","source":"endpoints","destination":"servicenow_cmdb"}`)
	var cfg exportView
	if err := json.Unmarshal(w.Body.Bytes(), &cfg); err != nil || w.Code != 200 || cfg.Target != "Mustra" {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	t.Cleanup(func() { _ = f.st.DeleteExportConfig(context.Background(), cfg.ID) })

	refuse := ""
	var names []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		if r.URL.Path != "/api/now/identifyreconcile" || r.URL.Query().Get("sysparm_data_source") != "Mustra" || user != "svc" || pass != "p:w" {
			t.Errorf("unexpected request: %s %s as %q", r.Method, r.URL, user)
		}
		var in struct{ Items []cmdbItem }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.Items) > cmdbBatch {
			t.Errorf("body: %v, %d items", err, len(in.Items))
		}
		var out []map[string]any
		for i, it := range in.Items {
			names = append(names, it.Values["name"])
			one := map[string]any{"inputIndices": []int{i}, "sysId": strings.Repeat("a", 32), "errorCount": 0}
			if it.Values["name"] == refuse {
				one["sysId"], one["errorCount"], one["errors"] = "Unknown", 1, []map[string]string{{"error": "NO_CLASS", "message": "nope"}}
			}
			out = append(out, one)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{"items": out}})
	}))
	defer srv.Close()

	run := func() (*httptest.ResponseRecorder, store.ExportConfig) {
		t.Helper()
		names = nil
		w := f.route(admin, "POST /api/connect/exports/{id}/run", cfg.ID, "")
		got, err := f.st.GetExportConfig(f.ctx, cfg.ID)
		if err != nil {
			t.Fatal(err)
		}
		return w, *got
	}
	if w, got := run(); w.Code != 500 || !strings.Contains(got.LastError, "no ServiceNow integration") {
		t.Fatalf("without an integration: %d %q", w.Code, got.LastError)
	}
	in := store.Integration{ID: idgen.New("int-"), Kind: "servicenow", Name: "SN", Enabled: true, Events: []string{}, Config: map[string]string{"url": srv.URL}}
	sealed, err := f.s.sealSetting("integration/"+in.ID, "svc:p:w")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SaveIntegration(f.ctx, in, &sealed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteIntegration(context.Background(), in.ID) })
	for range cmdbBatch + 2 {
		f.online("cmdb")
	}
	w, got := run()
	if w.Code != 200 || got.LastError != "" || got.LastRowCount != len(names) || len(names) < cmdbBatch+3 {
		t.Fatalf("run: %d %s, %d sent, recorded %d %q", w.Code, w.Body, len(names), got.LastRowCount, got.LastError)
	}
	refuse = f.host
	if w, got := run(); w.Code != 500 || got.LastRowCount != len(names)-1 || !strings.Contains(got.LastError, f.host+": NO_CLASS nope") {
		t.Fatalf("one refused: %d, recorded %d of %d, %q", w.Code, got.LastRowCount, len(names), got.LastError)
	}
}
