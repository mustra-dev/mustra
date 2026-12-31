package server

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	gonats "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sensorbuild"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

// noStream is a broker that cannot be reached, which the settings page takes.
type noStream struct{ jetstream.JetStream }

func (noStream) Stream(context.Context, string) (jetstream.Stream, error) {
	return nil, errors.New("no broker")
}

// sql runs a statement on the test database.
func (f *leftOutFixture) sql(q string, args ...any) {
	f.t.Helper()
	conn, err := pgx.Connect(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}

// away makes one table unreadable for the rest of the test.
func (f *leftOutFixture) away(table string) {
	f.t.Helper()
	f.sql(`ALTER TABLE ` + table + ` RENAME TO ` + table + `_away`)
	f.t.Cleanup(func() { f.sql(`ALTER TABLE ` + table + `_away RENAME TO ` + table) })
}

// A console page left open on a record somebody deleted brought it back.
func TestUpdateOfADeletedRecordMakesNone(t *testing.T) {
	f := newLeftOutFixture(t)
	for _, pattern := range slices.Sorted(maps.Keys(bodyExamples)) {
		method, path, _ := strings.Cut(pattern, " ")
		if method != "PUT" || !strings.Contains(path, "{id}") {
			continue
		}
		rec := f.call(f.root, method, strings.ReplaceAll(path, "{id}", "gone-"+f.tag), bodyExamples[pattern])
		if rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("%s of an ID that is not there: %d %s", pattern, rec.Code, rec.Body)
		}
	}
	for _, path := range []string{"/api/groups/", "/api/hunt/iocs/", "/api/hunt/signals/", "/api/reports/", "/api/software/", "/api/sensors/custom/", "/api/admin/oidc-providers/"} {
		if rec := f.call(f.root, "PUT", path+"gone-"+f.tag, bodyExamples["PUT "+path+"{id}"]); rec.Code != http.StatusNotFound {
			t.Errorf("PUT %s: %d %s, want 404", path, rec.Code, rec.Body)
		}
	}
}

// What was found for an indicator's old value is no finding of the new one,
// and must not keep the new one from being announced.
func TestIndicatorThatLooksForSomethingElseStartsAfresh(t *testing.T) {
	f := newLeftOutFixture(t)
	value := "evil-" + f.tag
	id := f.create("/api/hunt/iocs", `{"name":"i `+f.tag+`","kind":"process_name","value":"`+value+`","severity":"warning"}`)
	record := func() bool {
		t.Helper()
		isNew, err := f.st.RecordIOCFinding(f.ctx, store.IOCFinding{ID: idgen.New("ioc-f-"), IOCID: id, AgentID: f.agent, MatchedValue: "m"})
		if err != nil {
			t.Fatal(err)
		}
		return isNew
	}
	put := func(body string) {
		t.Helper()
		if rec := f.call(f.root, "PUT", "/api/hunt/iocs/"+id, body); rec.Code != http.StatusOK {
			t.Fatalf("PUT %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if !record() {
		t.Fatal("the first sighting is not new")
	}
	put(`{"name":"renamed ` + f.tag + `","severity":"critical","value":"` + strings.ToUpper(value) + `"}`)
	if record() {
		t.Error("a new name, severity and spelling lost the findings")
	}
	put(`{"value":"other-` + f.tag + `"}`)
	if !record() {
		t.Error("the finding of the old value still stands for the new one")
	}
}

func TestAcknowledgingAnUnknownSignalFinding(t *testing.T) {
	f := newLeftOutFixture(t)
	id := "sig-f-gone-" + f.tag
	if rec := f.call(f.root, "POST", "/api/hunt/signal-findings/"+id+"/ack", ""); rec.Code != http.StatusNotFound {
		t.Errorf("acknowledging a finding that is not there: %d %s", rec.Code, rec.Body)
	}
	if hasAudit(t, f.s, "hunt.signal.acknowledge", id) {
		t.Error("it is in the audit log as acknowledged")
	}
	name := "signal " + f.tag
	sig := f.create("/api/hunt/signals", `{"name":"`+name+`","expression":"process.name equals 'x'","severity":"info"}`)
	finding := idgen.New("sig-f-")
	if _, err := f.st.RecordSignalFinding(f.ctx, store.SignalFinding{ID: finding, SignalID: sig, AgentID: f.agent, Kind: "process", Summary: "x"}); err != nil {
		t.Fatal(err)
	}
	if rec := f.call(f.root, "POST", "/api/hunt/signal-findings/"+finding+"/ack", ""); rec.Code != http.StatusNoContent {
		t.Errorf("acknowledging: %d %s", rec.Code, rec.Body)
	}
	if !hasAudit(t, f.s, "hunt.signal.acknowledge", name) {
		t.Error("the audit log does not name the signal")
	}
}

// Without its exceptions, a check somebody decided to leave alone reads as
// failing: in the scores, the reports and the drift alerts.
func TestComplianceSaysWhenExceptionsCannotBeRead(t *testing.T) {
	f := newLeftOutFixture(t)
	policy := store.CompliancePolicy{ID: "pol-" + f.tag, Name: "exceptions " + f.tag, OS: "linux", Source: "imported", Checks: json.RawMessage(`[]`)}
	if err := f.st.UpsertCompliancePolicy(f.ctx, policy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.sql(`DELETE FROM compliance_policies WHERE id = $1`, policy.ID) })
	if err := f.st.ReplaceComplianceResults(f.ctx, f.agent, policy.ID, []store.ComplianceResult{
		{AgentID: f.agent, PolicyID: policy.ID, CheckID: "1", Title: "left alone " + f.tag, Severity: "medium", State: "fail"}}); err != nil {
		t.Fatal(err)
	}
	f.away("compliance_exceptions")
	for _, path := range []string{"/api/compliance/results", "/api/compliance/scores", "/api/compliance/report.csv", "/api/compliance/controls?framework=cis_csc_v8"} {
		if rec := f.call(f.root, "GET", path, ""); rec.Code != http.StatusInternalServerError {
			t.Errorf("GET %s: %d, want an error rather than failing checks", path, rec.Code)
		}
	}
	since := time.Now().Add(-time.Hour)
	if got := f.s.rescoreExpired(f.ctx, since, time.Now()); !got.Equal(since) {
		t.Error("the scores that could not be recorded are not tried again")
	}
}

func TestSBOMSummaryLeavesOutRetiredEndpoints(t *testing.T) {
	f := newLeftOutFixture(t)
	summary := func(query string) sbomFleetSummary {
		t.Helper()
		rec := f.call(f.root, "GET", "/api/sbom/components"+query, "")
		var out sbomSearchResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out.Summary
	}
	id := f.newAgent()
	if err := f.st.ReplaceAgentSBOM(f.ctx, store.SBOMScan{AgentID: id, ScannedAt: time.Now()}, []store.SBOMComponentRow{
		{Ecosystem: "npm", Name: "retired-" + f.tag, Version: "1.0.0", PURL: "pkg:npm/retired-" + f.tag + "@1.0.0", Path: "/srv/app"}}); err != nil {
		t.Fatal(err)
	}
	before := summary("")
	if err := f.st.SetAgentManaged(f.ctx, id, false, "test"); err != nil {
		t.Fatal(err)
	}
	after := summary("")
	if after.Endpoints != before.Endpoints-1 || after.EndpointsScanned != before.EndpointsScanned-1 || after.Places != before.Places-1 || after.Identities != before.Identities-1 {
		t.Errorf("retiring an endpoint with one component: %+v, before %+v", after, before)
	}
}

// An answer that does not come in time says nothing about whether the command
// arrived, and an endpoint that was away for hours still holds what it
// collected: neither may have its evidence refused.
func TestEvidenceIsTakenFromAnEndpointThatWasGivenUp(t *testing.T) {
	f := newLeftOutFixture(t)
	t.Setenv("MUSTRA_EVIDENCE_DIR", t.TempDir())
	var job proto.EvidenceJob
	f.s.agentRequest = func(_ context.Context, _ string, payload []byte) ([]byte, error) {
		var cmd proto.AgentCommand
		_ = json.Unmarshal(payload, &cmd)
		job = *cmd.Evidence
		return nil, context.DeadlineExceeded
	}
	collect := func() {
		t.Helper()
		rec := f.call(f.root, "POST", "/api/agents/"+f.agent+"/evidence", `{"kind":"files","paths":["/var/log/auth.log"],"reason":"INC-3"}`)
		if rec.Code != http.StatusGatewayTimeout || job.ID == "" {
			t.Fatalf("collect: %d %s", rec.Code, rec.Body)
		}
	}
	state := func() *store.Evidence {
		t.Helper()
		ev, err := f.st.GetEvidence(f.ctx, job.ID)
		if err != nil || ev == nil {
			t.Fatal(ev, err)
		}
		return ev
	}
	content := []byte("one\ntwo\n")
	sum := sha256.Sum256(content)
	send := func(up proto.EvidenceUpload) proto.EvidenceUploadReply {
		t.Helper()
		up.ID, up.Token = job.ID, job.Token
		b, _ := json.Marshal(up)
		return f.s.handleEvidenceUpload(f.ctx, f.agent, b)
	}
	begin := proto.EvidenceUpload{Op: "begin", Name: "auth.log", Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}
	upload := func() {
		t.Helper()
		for _, up := range []proto.EvidenceUpload{begin, {Op: "chunk", Data: content}, {Op: "finish"}} {
			if reply := send(up); !reply.OK {
				t.Fatalf("%s: %+v", up.Op, reply)
			}
		}
		if ev := state(); ev.State != store.EvidenceUploaded || ev.Failure != "" {
			t.Fatalf("after the upload: %s %q", ev.State, ev.Failure)
		}
	}
	stall := func() {
		t.Helper()
		f.sql(`UPDATE evidence SET updated_at = now() - interval '7 hours' WHERE id = $1`, job.ID)
		f.s.evidenceRetentionPass(f.ctx)
		ev := state()
		if ev.State != store.EvidenceFailed {
			t.Fatalf("after 7 hours of nothing: %s", ev.State)
		}
		if a, err := f.st.GetAgentAction(f.ctx, ev.ActionID); err != nil || a == nil || a.Status != "failed" {
			t.Errorf("its action: %+v %v", a, err)
		}
	}

	collect()
	if ev := state(); ev.State != store.EvidencePending {
		t.Fatalf("an endpoint that may have the command: %s %q", ev.State, ev.Failure)
	}
	upload()

	collect()
	stall()
	upload()

	// Away in the middle of the upload: it goes on with a chunk, and is told to
	// begin again rather than to throw the evidence away.
	collect()
	if reply := send(begin); !reply.OK {
		t.Fatal(reply)
	}
	stall()
	if reply := send(proto.EvidenceUpload{Op: "finish"}); reply.OK || reply.Abort {
		t.Errorf("finish after a stall: %+v", reply)
	}
	if reply := send(proto.EvidenceUpload{Op: "chunk", Data: content}); reply.OK || reply.Abort || reply.Offset != 0 {
		t.Errorf("chunk after a stall: %+v", reply)
	}
	upload()

	// What the endpoint itself reported as failed stays failed.
	collect()
	send(proto.EvidenceUpload{Op: "fail", Name: "disk full"})
	if reply := send(begin); !reply.Abort {
		t.Errorf("begin after a failure: %+v", reply)
	}

	f.s.agentRequest = func(context.Context, string, []byte) ([]byte, error) { return nil, gonats.ErrNoResponders }
	rec := f.call(f.root, "POST", "/api/agents/"+f.agent+"/evidence", `{"kind":"triage","reason":"INC-4"}`)
	list, err := f.st.ListEvidence(f.ctx, f.agent, nil, 1)
	if err != nil || len(list) != 1 || rec.Code != http.StatusGatewayTimeout || list[0].State != store.EvidenceFailed {
		t.Errorf("an endpoint that is not connected: %d %s %+v %v", rec.Code, rec.Body, list, err)
	}
}

// A backup without the package files does not carry the builds of Go sensors,
// so a restored server makes them again.
func TestMissingGoBuildsAreMadeAgain(t *testing.T) {
	f := newLeftOutFixture(t)
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", t.TempDir())
	// The script tools start beside the server, and may answer later than it.
	up, asked := false, map[string]int{}
	tools := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req sensorbuild.Request
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !up {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		asked[req.Source]++
		res := sensorbuild.Result{Data: []byte("built for " + req.OS + "/" + req.Arch)}
		if strings.Contains(req.Source, "broken") {
			res = sensorbuild.Result{Error: "undefined: broken"}
		}
		_ = json.NewEncoder(w).Encode(res)
	}))
	t.Cleanup(tools.Close)
	f.s.cfg.ScriptToolsURL = tools.URL
	sensor := func(name, source string) store.CustomSensor {
		t.Helper()
		c, err := f.st.UpsertCustomSensor(f.ctx, store.CustomSensor{ID: idgen.New("csn-"), Name: name + f.tag, Enabled: true,
			Commands: map[string]string{"linux": source}, Platforms: map[string]proto.SensorPlatform{"linux": {Language: "go"}},
			IntervalSeconds: 3600, TimeoutSeconds: 30})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteCustomSensor(context.Background(), c.ID) })
		return *c
	}
	broken := sensor("a broken ", "package main; func main(){ broken() } // "+f.tag)
	good := sensor("b good ", "package main; func main(){} // "+f.tag)

	if f.s.rebuildGoArtifacts(f.ctx) {
		t.Error("done while the script tools do not answer")
	}
	up = true
	if !f.s.rebuildGoArtifacts(f.ctx) {
		t.Error("not done after a pass that tried everything")
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if b, err := readGoArtifact(sensorbuild.Key(goRequest(good, "linux", arch))); err != nil || string(b) != "built for linux/"+arch {
			t.Errorf("%s: %q %v", arch, b, err)
		}
		if _, err := readGoArtifact(sensorbuild.Key(goRequest(broken, "linux", arch))); err == nil {
			t.Errorf("%s: a build of what does not compile", arch)
		}
	}
	if !f.s.rebuildGoArtifacts(f.ctx) || asked[good.Commands["linux"]] != 2 {
		t.Errorf("built again though it was there: %v", asked)
	}
}

// Settings that could not be read were answered as the defaults, and a
// backup taken then kept seven for an operator who keeps thirty.
func TestBackupSettingsThatCannotBeReadAreNotTheDefaults(t *testing.T) {
	t.Setenv("MUSTRA_BACKUP_DIR", t.TempDir())
	f := newLeftOutFixture(t)
	f.away("settings")
	if rec := f.call(f.root, "GET", "/api/backups", ""); rec.Code != http.StatusInternalServerError {
		t.Errorf("the page shows a schedule nobody chose: %d %s", rec.Code, rec.Body)
	}
	if rec := f.call(f.root, "PUT", "/api/backups/settings", `{"hour_utc":4}`); rec.Code != http.StatusInternalServerError {
		t.Errorf("saved over settings it could not read: %d %s", rec.Code, rec.Body)
	}
}

// A name in use answered the database's own error, after the audit log had
// recorded an account, group or role that was never made.
func TestNamesInUseAreRefused(t *testing.T) {
	f := newLeftOutFixture(t)
	user := func(name string) string {
		return `{"username":"` + name + `","password":"a-long-enough-password"}`
	}
	for _, c := range []struct{ path, action, first, second string }{
		{"/api/admin/users", "users.create", user("dup-" + f.tag), user(" dup-" + f.tag + " ")},
		{"/api/admin/groups", "groups.create", `{"display_name":"dup-` + f.tag + `"}`, `{"display_name":"dup-` + f.tag + `"}`},
		{"/api/admin/roles", "roles.create", `{"name":"dup-` + f.tag + `"}`, `{"name":"dup-` + f.tag + `"}`},
	} {
		if rec := f.call(f.root, "POST", c.path, c.first); rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.path, rec.Code, rec.Body)
		}
		rec := f.call(f.root, "POST", c.path, c.second)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "dup-"+f.tag) {
			t.Errorf("%s twice: %d %s", c.path, rec.Code, rec.Body)
		}
		if n := len(f.audited(c.action, "dup-"+f.tag)); n != 1 {
			t.Errorf("%s is in the audit log %d times for one that was made", c.action, n)
		}
	}
	other := f.create("/api/admin/roles", `{"name":"other-`+f.tag+`"}`)
	if rec := f.call(f.root, "PUT", "/api/admin/roles/"+other, `{"name":"dup-`+f.tag+`"}`); rec.Code != http.StatusConflict {
		t.Errorf("renamed to a role in use: %d %s", rec.Code, rec.Body)
	}
	if rec := f.call(f.root, "PUT", "/api/admin/roles/"+other, `{"name":"other-`+f.tag+`","description":"same name"}`); rec.Code != http.StatusOK {
		t.Errorf("saved under its own name: %d %s", rec.Code, rec.Body)
	}
	if u, err := f.st.GetUserByUsername(f.ctx, "dup-"+f.tag); err != nil || u == nil {
		t.Errorf("the account: %v %v", u, err)
	}
	if rec := f.call(f.root, "POST", "/api/admin/users", user(" spaced-"+f.tag+" ")); rec.Code != http.StatusOK {
		t.Errorf("spaces around a name: %d %s", rec.Code, rec.Body)
	}
	if u, err := f.st.GetUserByUsername(f.ctx, "spaced-"+f.tag); err != nil || u == nil {
		t.Errorf("stored with its spaces, so nobody can sign in with it: %v %v", u, err)
	}
}

// The password hash takes 72 bytes; a longer one was a server error.
func TestPasswordsTooLongToStoreAreRefused(t *testing.T) {
	f := newLeftOutFixture(t)
	long := strings.Repeat("é", 37)
	for path, body := range map[string]string{
		"/api/admin/users":    `{"username":"long-` + f.tag + `","password":"` + long + `"}`,
		"/api/admin/settings": `{"uninstall_password":"` + long + `"}`,
	} {
		if rec := f.call(f.root, "POST", path, body); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "72 bytes") {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if rec := f.call(f.root, "POST", "/api/admin/settings", `{"backdoor_password":"`+long+`"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("the break-glass password: %d %s", rec.Code, rec.Body)
	}
	if len(f.audited("users.create", "long-"+f.tag)) != 0 {
		t.Error("the audit log records an account that was refused")
	}
}

// settingsFixture can also answer a settings save, and puts back what the
// given settings were.
func settingsFixture(t *testing.T, keys ...string) *leftOutFixture {
	f := newLeftOutFixture(t)
	f.s.js, f.s.scim = noStream{}, scim.New(f.st, "", slog.Default())
	was, err := f.st.GetAllSettings(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, k := range keys {
			_ = f.st.SetSetting(context.Background(), k, was[k], "test")
		}
	})
	return f
}

// Giving the break-glass account the name of a colleague took over the
// colleague's account: its password, and administrator rights for it.
func TestBreakGlassDoesNotTakeOverAnAccount(t *testing.T) {
	f := settingsFixture(t, settingBackdoorUsername, settingBackdoorPasswordHash)
	first, second, colleague := "bg1-"+f.tag, "bg2-"+f.tag, "colleague-"+f.tag
	save := func(body string) *httptest.ResponseRecorder {
		return f.call(f.root, "POST", "/api/admin/settings", body)
	}
	if rec := save(`{"backdoor_username":"` + first + `","backdoor_password":"the-first-password"}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	made, err := f.st.CreateLocalUser(f.ctx, idgen.New("usr-"), colleague, "their-hash", colleague)
	if err != nil {
		t.Fatal(err)
	}
	if rec := save(`{"backdoor_username":"` + colleague + `"}`); rec.Code != http.StatusConflict {
		t.Errorf("the name of somebody's account: %d %s", rec.Code, rec.Body)
	}
	if now, err := f.st.GetUserByID(f.ctx, made.ID); err != nil || now.IsAdmin || now.PasswordHash != "their-hash" {
		t.Errorf("the colleague's account was taken over: %+v %v", now, err)
	}
	// Renaming, and changing one's mind, still work.
	for _, name := range []string{second, first} {
		if rec := save(`{"backdoor_username":"` + name + `"}`); rec.Code != http.StatusOK {
			t.Errorf("renamed to %s: %d %s", name, rec.Code, rec.Body)
		}
		if u, err := f.st.GetUserByUsername(f.ctx, name); err != nil || u == nil || !u.Active || !u.IsAdmin {
			t.Errorf("%s cannot sign in: %+v %v", name, u, err)
		}
	}
}

// When endpoints count as offline, and where updates are looked for, changed
// without a word in the audit log.
func TestAgentTimeoutsAndUpdateRepoAreInTheAuditLog(t *testing.T) {
	f := settingsFixture(t, settingStaleAfterSeconds, settingOfflineExpirySeconds, settingUpdateRepo)
	repo := "example/" + f.tag
	count := func() (int, int) {
		return len(f.audited("settings.agent_timeouts", "agent timeouts")), len(f.audited("settings.update_repo", repo))
	}
	body := `{"stale_after_seconds":61,"offline_expiry_seconds":7261,"update_repo":"` + repo + `"}`
	before, _ := count()
	for range 2 { // the second changes nothing, and is no change to list
		if rec := f.call(f.root, "POST", "/api/admin/settings", body); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		if timeouts, repos := count(); timeouts != before+1 || repos != 1 {
			t.Errorf("audited: %d timeouts and %d repositories, want one each", timeouts-before, repos)
		}
	}
}

// Removing something that is not there answered success and was recorded as
// done, and what was deleted was listed under an ID nobody can look up.
func TestRemovalsNameWhatTheyRemoved(t *testing.T) {
	f := newLeftOutFixture(t)
	gone := "gone-" + f.tag
	user := f.create("/api/admin/users", `{"username":"u-`+f.tag+`","password":"a-long-enough-password"}`)
	group := f.create("/api/admin/groups", `{"display_name":"team-`+f.tag+`"}`)
	role := f.create("/api/admin/roles", `{"name":"role-`+f.tag+`","permissions":[]}`)
	for _, c := range []struct{ method, path, body string }{
		{"DELETE", "/api/admin/groups/" + gone, ""},
		{"POST", "/api/admin/groups/" + gone + "/members", `{"user_id":"` + user + `"}`},
		{"DELETE", "/api/admin/groups/" + gone + "/members/" + user, ""},
		{"DELETE", "/api/admin/groups/" + group + "/members/" + gone, ""},
		{"POST", "/api/admin/groups/" + gone + "/roles", `{"role_id":"` + role + `"}`},
		{"DELETE", "/api/admin/groups/" + gone + "/roles/" + role, ""},
		{"DELETE", "/api/admin/roles/" + gone, ""},
		{"DELETE", "/api/admin/users/" + gone + "/roles/" + role, ""},
		{"DELETE", "/api/admin/oidc-providers/" + gone, ""},
		{"POST", "/api/admin/oidc-providers/" + gone + "/enabled", `{"enabled":true}`},
		{"DELETE", "/api/ai/connections/" + gone, ""},
	} {
		if rec := f.call(f.root, c.method, c.path, c.body); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d %s", c.method, c.path, rec.Code, rec.Body)
		}
	}
	for _, action := range []string{"groups.delete", "groups.remove_member", "roles.delete", "users.remove_role", "sso.provider_delete", "sso.provider_enabled", "settings.ai_connection_delete"} {
		if evs := f.audited(action, gone); len(evs) != 0 {
			t.Errorf("%s is recorded for something that is not there: %+v", action, evs)
		}
	}
	token := f.create("/api/admin/tokens", `{"name":"token-`+f.tag+`","permissions":["audit.read"]}`)
	for _, c := range []struct{ method, path, body, action, name string }{
		{"POST", "/api/admin/groups/" + group + "/members", `{"user_id":"` + user + `"}`, "groups.add_member", "team-"},
		{"DELETE", "/api/admin/groups/" + group + "/members/" + user, "", "groups.remove_member", "team-"},
		{"POST", "/api/admin/groups/" + group + "/roles", `{"role_id":"` + role + `"}`, "groups.assign_role", "team-"},
		{"DELETE", "/api/admin/groups/" + group + "/roles/" + role, "", "groups.remove_role", "team-"},
		{"DELETE", "/api/admin/groups/" + group, "", "groups.delete", "team-"},
		{"DELETE", "/api/admin/roles/" + role, "", "roles.delete", "role-"},
		{"POST", "/api/admin/tokens/" + token + "/revoke", "", "tokens.revoke", "token-"},
		{"DELETE", "/api/admin/tokens/" + token, "", "tokens.delete", "token-"},
	} {
		if rec := f.call(f.root, c.method, c.path, c.body); rec.Code != http.StatusNoContent {
			t.Errorf("%s %s: %d %s", c.method, c.path, rec.Code, rec.Body)
		}
		if !hasAudit(t, f.s, c.action, c.name+f.tag) {
			t.Errorf("%s is not listed under the name %s%s", c.action, c.name, f.tag)
		}
	}
}

// A body without the field was read as false, which switches everybody's
// sign-in through the provider off.
func TestProviderIsNotSwitchedOffByAnEmptyBody(t *testing.T) {
	f := newLeftOutFixture(t)
	id := "idp-" + f.tag
	if _, err := f.st.UpsertOIDCProvider(f.ctx, store.OIDCProviderRow{ID: id, Label: "Test", Kind: "generic", IssuerURL: "https://idp.invalid", ClientID: "c", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteOIDCProvider(context.Background(), id) })
	if rec := f.call(f.root, "POST", "/api/admin/oidc-providers/"+id+"/enabled", `{}`); rec.Code != http.StatusBadRequest {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
	if p, err := f.st.GetOIDCProvider(f.ctx, id); err != nil || p == nil || !p.Enabled {
		t.Errorf("the provider: %+v %v", p, err)
	}
}

// onWrite calls itself before each write of an archive.
type onWrite func()

func (f onWrite) Write(p []byte) (int, error) { f(); return len(p), nil }

// A package deleted, or still being uploaded, while the backup was written
// failed the whole backup.
func TestBackupWhilePackagesChange(t *testing.T) {
	root := t.TempDir()
	at := func(name string) string { return filepath.Join(root, name) }
	for _, name := range []string{"a", "b", "c"} {
		if err := os.WriteFile(at(name), []byte("package "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest := newTreeDigest()
	tw := tar.NewWriter(onWrite(func() {
		_ = os.Remove(at("b"))
		if c, err := os.OpenFile(at("c"), os.O_APPEND|os.O_WRONLY, 0); err == nil {
			_, _ = c.WriteString("more")
			c.Close()
		}
	}))
	if err := addTreeToTar(tw, root, backupPackageDir, digest); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Error(err)
	}
}

// A request that could not be read took a backup without the evidence or the
// package files it asked for.
func TestBackupRequestThatCannotBeRead(t *testing.T) {
	t.Setenv("MUSTRA_BACKUP_DIR", t.TempDir())
	f := newLeftOutFixture(t)
	for _, body := range []string{`{"include_package_files":"yes"}`, `{"include_package_files":true`} {
		if rec := f.call(f.root, "POST", "/api/backups", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
	}
	// No body stays a plain backup; without a database address it gets as
	// far as pg_dump.
	if rec := f.call(f.root, "POST", "/api/backups", ""); rec.Code == http.StatusBadRequest {
		t.Errorf("no body: %d %s", rec.Code, rec.Body)
	}
}
