package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// updatesFixture is three enrolled Macs, A and B linked to endpoints in one
// group and C to none, and a Mac of the group that never enrolled.
type updatesFixture struct {
	*mdmTestServer
	macs           map[string]*fakeMac
	agentA, agentB string
	group          string
	op             *store.User
}

func newUpdatesFixture(t *testing.T) *updatesFixture {
	f := &updatesFixture{mdmTestServer: newMDMTestServer(t), macs: map[string]*fakeMac{}}
	ctx := context.Background()
	for _, u := range []string{mdmUDIDA, mdmUDIDB, mdmUDIDC} {
		f.macs[u] = f.enrolled(t, u)
		f.macs[u].drain(t, f.mdmTestServer, "none")
		mdmTestExec(t, `UPDATE mdm_devices SET device_name = 'mac-' || right(udid, 1), os_version = '27.0', device_info = '{"IsSupervised": true, "SoftwareUpdateDeviceID": "J314sAP"}' WHERE udid = $1`, u)
	}
	mdmTestExec(t, `DELETE FROM settings WHERE key = $1`, mdmVersionsSetting)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM settings WHERE key = $1`, mdmVersionsSetting) })
	agent := func(name, zone string) string {
		id := idgen.New("agt-")
		mdmTestExec(t, `INSERT INTO agents (agent_id, hostname, os, arch, site, timezone) VALUES ($1, $2, 'darwin', 'arm64', '', $3)`, id, name, zone)
		t.Cleanup(func() { mdmTestExec(t, `DELETE FROM agents WHERE agent_id = $1`, id) })
		return id
	}
	f.agentA, f.agentB = agent("mac-a", "America/Los_Angeles"), agent("mac-b", "Asia/Tokyo")
	_ = f.st.SetMDMDeviceAgent(ctx, mdmUDIDA, f.agentA)
	_ = f.st.SetMDMDeviceAgent(ctx, mdmUDIDB, f.agentB)
	f.group = f.newGroup(t, f.agentA, f.agentB, agent("mac-never", ""))
	f.op = f.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	return f
}

func (f *updatesFixture) newGroup(t *testing.T, members ...string) string {
	t.Helper()
	id := idgen.New("grp-")
	if _, err := f.st.UpsertComputerGroup(context.Background(), store.ComputerGroup{ID: id, Name: id, Kind: "static", MemberIDs: members}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = f.st.DeleteComputerGroupAndOrphans(context.Background(), id) })
	f.s.invalidateAccess()
	return id
}

func (f *updatesFixture) policy(t *testing.T, p store.ApprovalPolicy) {
	t.Helper()
	p.ID, p.Name, p.Module, p.Enabled = idgen.New("apl-"), idgen.New("mdm test "), "mdm", true
	if err := f.st.UpsertApprovalPolicy(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(context.Background(), p.ID) })
}

func (f *updatesFixture) ask(t *testing.T, route, body string) mdmUpdatesResponse {
	t.Helper()
	rec := f.call(t, f.op, route, "", body)
	var out mdmUpdatesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%s %s: %d %s", route, body, rec.Code, rec.Body)
	}
	return out
}

func (f *updatesFixture) current(udid string) string {
	u, _ := f.st.CurrentMDMOSUpdate(context.Background(), udid)
	if u == nil {
		return ""
	}
	return u.TargetVersion
}

func macStates(o mdmUpdatesResponse) map[string]string {
	out := map[string]string{}
	for _, m := range o.Macs {
		out[m.DeviceName] = m.State + " " + m.Reason
	}
	return out
}

func namedMacs(udids ...string) string {
	b, _ := json.Marshal(udids)
	return `"udids":` + string(b)
}

func deadlineBody(version string, in time.Duration, rest string) string {
	return `{"action":"set_deadline","update":{"target_version":"` + version + `","deadline":"` + time.Now().UTC().Add(in).Format(mdm.LocalTimeLayout) + `"},` + rest + `}`
}

func TestMDMGroupDeadlines(t *testing.T) {
	f := newUpdatesFixture(t)
	const day = 24 * time.Hour
	byGroup := `"group_id":"` + f.group + `"`
	all := namedMacs(mdmUDIDA, mdmUDIDB, mdmUDIDC)

	for name, c := range map[string]struct {
		route, body string
		code        int
	}{
		"not JSON":             {mdmUpdatesRoute, `{`, 400},
		"no action":            {mdmUpdatesRoute, `{` + all + `}`, 400},
		"another action":       {mdmUpdatesRoute, `{"action":"erase",` + all + `}`, 400},
		"no update":            {mdmUpdatesRoute, `{"action":"set_deadline",` + all + `}`, 400},
		"no settings":          {mdmUpdatesRoute, `{"action":"set_settings",` + all + `}`, 400},
		"empty settings":       {mdmUpdatesRoute, `{"action":"set_settings","settings":{},` + all + `}`, 400},
		"nobody":               {mdmUpdatesRoute, deadlineBody("27.1", 3*day, `"udids":[]`), 400},
		"nobody, preview":      {mdmUpdatesPreviewRoute, deadlineBody("27.1", 3*day, `"udids":[" "]`), 400},
		"a group, unpreviewed": {mdmUpdatesRoute, deadlineBody("27.1", 3*day, byGroup), 400},
		"a group and Macs":     {mdmUpdatesRoute, deadlineBody("27.1", 3*day, byGroup+","+all), 400},
		"a deleted group":      {mdmUpdatesPreviewRoute, deadlineBody("27.1", 3*day, `"group_id":"grp-gone"`), 404},
		"a group without Macs": {mdmUpdatesPreviewRoute, deadlineBody("27.1", 3*day, `"group_id":"`+f.newGroup(t)+`"`), 409},
	} {
		if rec := f.call(t, f.op, c.route, "", c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.code)
		}
	}

	// The preview: the group's Macs, not C, with their own clocks, and
	// nothing is set by it.
	p := f.ask(t, mdmUpdatesPreviewRoute, deadlineBody("27.1", 3*day, byGroup))
	if s := macStates(p); len(s) != 3 || p.Ready != 2 || p.LeftOut != 1 || s["mac-never"] != "left_out not enrolled in Apple MDM" || p.VersionsCheckedAt != nil {
		t.Fatalf("preview: %+v", p)
	}
	at := map[string]*mdmUpdateMac{}
	for i := range p.Macs {
		at[p.Macs[i].UDID] = &p.Macs[i]
	}
	a, b := at[mdmUDIDA], at[mdmUDIDB]
	if a.TimeZone != "America/Los_Angeles" || b.TimeZone != "Asia/Tokyo" || a.LocalTime >= b.LocalTime || !a.DeadlineAt.After(b.DeadlineAt.Add(15*time.Hour)) || a.Availability != mdm.OfferUnchecked {
		t.Errorf("clocks: %+v %+v", a, b)
	}
	if f.current(mdmUDIDA)+f.current(mdmUDIDB) != "" {
		t.Fatal("a preview set a deadline")
	}
	// Three hours ahead in UTC is past in Tokyo.
	if s := macStates(f.ask(t, mdmUpdatesPreviewRoute, deadlineBody("27.1", 3*time.Hour, byGroup))); !strings.HasPrefix(s["mac-A"], "ready") || !strings.Contains(s["mac-B"], "at least an hour") {
		t.Errorf("a deadline past for one of them: %v", s)
	}

	// B has one of its own, C is too old, and one Mac is unknown.
	if rec := f.call(t, f.op, mdmDeclareRoute, mdmUDIDB, `{"target_version":"27.2","deadline":"`+time.Now().UTC().Add(5*day).Format(mdm.LocalTimeLayout)+`"}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '13.6' WHERE udid = $1`, mdmUDIDC)
	body := deadlineBody("27.1", 3*day, namedMacs(mdmUDIDA, mdmUDIDB, mdmUDIDC, "0000FE00-EEEE-4000-8000-00000000000E"))
	out := f.ask(t, mdmUpdatesRoute, body)
	if s := macStates(out); out.Done != 1 || out.LeftOut != 3 || s["mac-A"] != "done " || !strings.Contains(s["mac-B"], "another deadline is in force: macOS 27.2") ||
		!strings.Contains(s["mac-C"], "macOS 14") || !strings.Contains(s["0000FE00-EEEE-4000-8000-00000000000E"], "no such device") {
		t.Fatalf("set: %+v", out)
	}
	if f.current(mdmUDIDA) != "27.1" || f.current(mdmUDIDB) != "27.2" || f.current(mdmUDIDC) != "" {
		t.Fatal("the wrong Macs were told")
	}
	if d := f.macs[mdmUDIDA].declarations(t, f.mdmTestServer)[testUpdateDecl]; d.Payload["TargetOSVersion"] != "27.1" {
		t.Fatalf("the Mac is told %+v", d)
	}
	if s := macStates(f.ask(t, mdmUpdatesRoute, body)); !strings.Contains(s["mac-A"], "this deadline already") {
		t.Errorf("asked twice: %v", s)
	}
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.1' WHERE udid = $1`, mdmUDIDA)
	if s := macStates(f.ask(t, mdmUpdatesPreviewRoute, body)); !strings.Contains(s["mac-A"], "already runs macOS 27.1") {
		t.Errorf("a Mac that has it: %v", s)
	}
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.0' WHERE udid = $1`, mdmUDIDA)

	// Change them all, then withdraw.
	out = f.ask(t, mdmUpdatesRoute, deadlineBody("27.3", 4*day, `"replace":true,`+namedMacs(mdmUDIDA, mdmUDIDB)))
	if out.Done != 2 || out.Macs[1].InForce == nil || out.Macs[1].InForce.TargetVersion != "27.2" || f.current(mdmUDIDA)+f.current(mdmUDIDB) != "27.327.3" {
		t.Fatalf("change: %+v", out)
	}
	if p := f.ask(t, mdmUpdatesPreviewRoute, `{"action":"withdraw_deadline",`+byGroup+`}`); p.Ready != 2 || f.current(mdmUDIDA) == "" {
		t.Fatalf("withdraw, preview: %+v", p)
	}
	out = f.ask(t, mdmUpdatesRoute, `{"action":"withdraw_deadline",`+all+`}`)
	if s := macStates(out); out.Done != 2 || !strings.Contains(s["mac-C"], "no update deadline") || f.current(mdmUDIDA)+f.current(mdmUDIDB) != "" {
		t.Fatalf("withdraw: %+v", out)
	}

	// A Mac that left.
	f.macs[mdmUDIDB].send(t, f.mdmTestServer, "/mdm/checkin", checkinPlist("CheckOut", mdmUDIDB, ""))
	if s := macStates(f.ask(t, mdmUpdatesRoute, deadlineBody("27.1", 3*day, namedMacs(mdmUDIDA, mdmUDIDB)))); !strings.Contains(s["mac-B"], "not enrolled") {
		t.Errorf("a Mac that left: %v", s)
	}
}

// Rights, the action group and approval policies hold for every Mac of a
// request, and an approval is for the Macs it names.
func TestMDMGroupDeadlineAccess(t *testing.T) {
	f := newUpdatesFixture(t)
	ctx := context.Background()
	const day = 24 * time.Hour
	limited := f.user(t, []string{f.newGroup(t, f.agentA)}, auth.PermDeployManage, auth.PermFleetRead)
	viewer := f.user(t, nil, auth.PermFleetRead)
	for _, route := range []string{mdmUpdatesRoute, mdmUpdatesPreviewRoute} {
		for name, c := range map[string]struct {
			u      *store.User
			action string
			macs   string
			code   int
		}{
			"a viewer":               {viewer, "", namedMacs(mdmUDIDA), 403},
			"B is out of reach":      {limited, "", namedMacs(mdmUDIDA, mdmUDIDB), 403},
			"C is in no group":       {limited, "", namedMacs(mdmUDIDA, mdmUDIDC), 403},
			"withdrawing from B":     {limited, `{"action":"withdraw_deadline",`, namedMacs(mdmUDIDB), 403},
			"settings for B":         {limited, `{"action":"set_settings","settings":{"download":"AlwaysOn"},`, namedMacs(mdmUDIDB), 403},
			"clearing settings of C": {limited, `{"action":"clear_settings",`, namedMacs(mdmUDIDC), 403},
		} {
			body := deadlineBody("27.1", 3*day, c.macs)
			if c.action != "" {
				body = c.action + c.macs + `}`
			}
			if rec := f.call(t, c.u, route, "", body); rec.Code != c.code {
				t.Errorf("%s, %s: %d %s", route, name, rec.Code, rec.Body)
			}
		}
	}
	if rec := f.call(t, limited, mdmUpdatesPreviewRoute, "", deadlineBody("27.1", 3*day, `"group_id":"`+f.group+`"`)); rec.Code != http.StatusForbidden {
		t.Errorf("a group with B in it: %d", rec.Code)
	}
	if rec := f.call(t, limited, mdmUpdatesRoute, "", deadlineBody("27.1", 3*day, namedMacs(mdmUDIDA))); rec.Code != http.StatusOK || f.current(mdmUDIDA) != "27.1" {
		t.Errorf("within reach: %d %s", rec.Code, rec.Body)
	}
	f.ask(t, mdmUpdatesRoute, `{"action":"withdraw_deadline",`+namedMacs(mdmUDIDA)+`}`)

	// The module's action group binds everybody, also for a Mac in no group.
	if _, err := f.st.UpsertActionGroup(ctx, store.ActionGroup{Module: "mdm", GroupIDs: []string{f.newGroup(t, f.agentA)}, Enabled: true, UpdatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	for _, u := range []string{mdmUDIDB, mdmUDIDC} {
		if rec := f.call(t, f.op, mdmUpdatesRoute, "", deadlineBody("27.1", 3*day, namedMacs(mdmUDIDA, u))); rec.Code != http.StatusForbidden || f.current(mdmUDIDA) != "" {
			t.Errorf("outside the action group: %d", rec.Code)
		}
	}
	_ = f.st.DeleteActionGroup(ctx, "mdm")
	f.s.invalidateAccess()

	// A policy that starts at three Macs counts the one in no group.
	f.policy(t, store.ApprovalPolicy{MinDevices: 3})
	if rec := f.call(t, f.op, mdmUpdatesRoute, "", deadlineBody("27.1", 3*day, namedMacs(mdmUDIDA, mdmUDIDB, mdmUDIDC))); rec.Code != http.StatusAccepted {
		t.Fatalf("three Macs: %d %s", rec.Code, rec.Body)
	}
	// A policy on B's group holds the whole request.
	f.policy(t, store.ApprovalPolicy{GroupIDs: []string{f.newGroup(t, f.agentB)}})
	if rec := f.call(t, f.op, mdmUpdatesRoute, "", deadlineBody("27.1", 3*day, namedMacs(mdmUDIDA))); rec.Code != http.StatusOK {
		t.Errorf("a Mac no policy covers: %d", rec.Code)
	}
	f.ask(t, mdmUpdatesRoute, `{"action":"withdraw_deadline",`+namedMacs(mdmUDIDA)+`}`)
	if p := f.ask(t, mdmUpdatesPreviewRoute, deadlineBody("27.1", 3*day, `"group_id":"`+f.group+`"`)); p.Ready != 2 {
		t.Errorf("a preview waits for approval: %+v", p)
	}
	rec := f.call(t, f.op, mdmUpdatesRoute, "", deadlineBody("27.1", 3*day, `"replace":true,`+namedMacs(mdmUDIDA, mdmUDIDB)))
	var parked struct {
		ID string `json:"request_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &parked)
	ar, err := f.st.GetApprovalRequest(ctx, parked.ID)
	if err != nil || ar == nil || rec.Code != http.StatusAccepted || f.current(mdmUDIDA)+f.current(mdmUDIDB) != "" {
		t.Fatalf("not parked: %d %s %v", rec.Code, rec.Body, err)
	}
	if !strings.Contains(ar.Summary, "Install macOS 27.1 by ") || !strings.Contains(ar.Summary, "mac-A") || !strings.Contains(ar.Summary, "mac-B") || ar.DeviceCount != 2 {
		t.Errorf("the approver is shown %q", ar.Summary)
	}
	// While it waits C joins the group, the group is deleted, and B is given
	// another deadline.
	_ = f.st.SetMDMDeviceAgent(ctx, mdmUDIDC, idgen.New("agt-"))
	_, _, _ = f.st.DeleteComputerGroupAndOrphans(ctx, f.group)
	f.s.invalidateAccess()
	if err := f.st.DeclareMDMOSUpdate(ctx, store.MDMOSUpdate{ID: idgen.New("mdmu-"), UDID: mdmUDIDB, TargetVersion: "27.2", Deadline: "2027-01-15T18:00:00"}, ""); err != nil {
		t.Fatal(err)
	}
	approveAndRun(t, f.s, *ar)
	ar, _ = f.st.GetApprovalRequest(ctx, parked.ID)
	if ar.State != "approved" || !strings.Contains(ar.Outcome, "Done for 1 of 2") || f.current(mdmUDIDA) != "27.1" || f.current(mdmUDIDB) != "27.2" || f.current(mdmUDIDC) != "" {
		t.Fatalf("approved: %s %s; A %q B %q C %q", ar.State, ar.Outcome, f.current(mdmUDIDA), f.current(mdmUDIDB), f.current(mdmUDIDC))
	}
	// An approval none of whose Macs could be changed reads as failed.
	approveAndRun(t, f.s, *ar)
	if ar, _ = f.st.GetApprovalRequest(ctx, parked.ID); ar.State != "failed" {
		t.Errorf("nothing done: %s %s", ar.State, ar.Outcome)
	}
	// Withdrawing waits for nobody.
	if out := f.ask(t, mdmUpdatesRoute, `{"action":"withdraw_deadline",`+namedMacs(mdmUDIDA, mdmUDIDB)+`}`); out.Done != 2 {
		t.Errorf("withdraw: %+v", out)
	}
	if rec := f.call(t, f.op, mdmUpdatesRoute, "", `{"action":"set_settings","settings":{"download":"AlwaysOn"},`+namedMacs(mdmUDIDB)+`}`); rec.Code != http.StatusAccepted {
		t.Errorf("settings skip approval: %d", rec.Code)
	}
}

func TestMDMUpdateSettings(t *testing.T) {
	f := newUpdatesFixture(t)
	const decl = "com.mustra.mdm.update-settings"
	set := func(settings, rest string) string {
		return `{"action":"set_settings","settings":` + settings + `,` + rest + `}`
	}
	view := func() mdmDeclarativeView {
		t.Helper()
		rec := f.call(t, f.op, "GET /api/mdm/devices/{id}", mdmUDIDA, "")
		var v mdmDeviceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatal(rec.Code, err)
		}
		return v.Updates.Declarative
	}
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '14.8' WHERE udid = $1`, mdmUDIDC)
	out := f.ask(t, mdmUpdatesRoute, set(`{"major_deferral_days":30,"download":"AlwaysOn"}`, namedMacs(mdmUDIDA, mdmUDIDB, mdmUDIDC)))
	if s := macStates(out); out.Done != 2 || !strings.Contains(s["mac-C"], "macOS 15") {
		t.Fatalf("%+v", out)
	}
	mac := f.macs[mdmUDIDA]
	d := mac.declarations(t, f.mdmTestServer)
	if len(d) != 4 || fmt.Sprint(d[decl].Payload["Deferrals"]) != "map[MajorPeriodInDays:30]" || !view().Fetched {
		t.Fatalf("%+v", d)
	}
	mac.status(t, f.mdmTestServer, declaredStatus(d[decl], "valid", ""))
	if v := view().Settings; v == nil || v.Acceptance != mdm.DeclarationAccepted || v.SetBy != f.op.Username || v.MajorDeferralDays != 30 {
		t.Fatalf("%+v", v)
	}
	// Beside a deadline, each keeps to itself.
	f.ask(t, mdmUpdatesRoute, deadlineBody("27.1", 72*time.Hour, namedMacs(mdmUDIDA)))
	if v := view(); v.Fetched || v.Settings.Acceptance != mdm.DeclarationAccepted {
		t.Errorf("a deadline changed the settings: %+v", v)
	}
	if d := mac.declarations(t, f.mdmTestServer); len(d) != 6 || !view().Fetched {
		t.Fatalf("both: %+v", d)
	}
	same, other := set(`{"download":"AlwaysOn","major_deferral_days":30}`, namedMacs(mdmUDIDA)), `{"notifications":false}`
	if s := macStates(f.ask(t, mdmUpdatesRoute, same)); !strings.Contains(s["mac-A"], "these settings already") {
		t.Errorf("the same: %v", s)
	}
	if s := macStates(f.ask(t, mdmUpdatesRoute, set(other, namedMacs(mdmUDIDA)))); !strings.Contains(s["mac-A"], "other update settings") {
		t.Errorf("others: %v", s)
	}
	if out := f.ask(t, mdmUpdatesRoute, set(other, `"replace":true,`+namedMacs(mdmUDIDA))); out.Done != 1 || view().Settings.MajorDeferralDays != 0 {
		t.Errorf("replaced: %+v", out)
	}
	if rec := f.call(t, f.op, mdmWithdrawRoute, mdmUDIDA, ""); rec.Code != http.StatusOK || view().Settings == nil {
		t.Error("withdrawing the deadline took the settings along")
	}
	if out := f.ask(t, mdmUpdatesRoute, `{"action":"clear_settings",`+namedMacs(mdmUDIDA, mdmUDIDC)+`}`); out.Done != 1 || out.LeftOut != 1 || view().Settings != nil {
		t.Errorf("cleared: %+v", out)
	}
	if d := mac.declarations(t, f.mdmTestServer); len(d) != 2 || !view().Fetched {
		t.Errorf("still told %+v", d)
	}
	// A new enrollment inherits nothing.
	f.macs[mdmUDIDB].send(t, f.mdmTestServer, "/mdm/checkin", checkinPlist("CheckOut", mdmUDIDB, ""))
	if dev, _ := f.st.GetMDMDevice(context.Background(), mdmUDIDB); dev.DDMSettings != nil {
		t.Error("the settings outlived the enrollment")
	}
}

func TestMDMOfferedVersions(t *testing.T) {
	f := newUpdatesFixture(t)
	ctx := context.Background()
	asked, status := 0, http.StatusOK
	list := func(versions ...string) string {
		var e []string
		for i, v := range versions {
			e = append(e, fmt.Sprintf(`{"ProductVersion":"%s","Build":"26B%d","ExpirationDate":"2099-01-01","SupportedDevices":["J314sAP"]}`, v, i+1))
		}
		return `{"AssetSets":{"macOS":[` + strings.Join(e, ",") + `]}}`
	}
	body := list("27.1", "27.2")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	f.s.mdmRT.versionsURL, f.s.mdmRT.versionsClient = srv.URL, srv.Client()
	yesterday := func() {
		l := f.s.mdmLoadVersions(ctx)
		l.TriedAt = l.TriedAt.Add(-mdmVersionsEvery)
		b, _ := json.Marshal(l)
		if err := f.st.SetSetting(ctx, mdmVersionsSetting, string(b), "test"); err != nil {
			t.Fatal(err)
		}
	}

	// Once a day, whether it works or not.
	status = http.StatusServiceUnavailable
	f.s.mdmRefreshVersions(ctx)
	f.s.mdmRefreshVersions(ctx)
	if l := f.s.mdmVersions(ctx); asked != 1 || l.FetchedAt != nil || l.Error == "" {
		t.Fatalf("asked %d times: %+v", asked, l)
	}
	declare := func(udid, version, rest string) *httptest.ResponseRecorder {
		return f.call(t, f.op, mdmDeclareRoute, udid, `{"target_version":"`+version+`","deadline":"`+time.Now().UTC().Add(72*time.Hour).Format(mdm.LocalTimeLayout)+`"`+rest+`}`)
	}
	// Without a list a deadline can be set, and that it was not checked is said.
	if rec := declare(mdmUDIDA, "27.9", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "not checked") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	yesterday()
	status = http.StatusOK
	f.s.mdmRefreshVersions(ctx)
	f.s.mdmRefreshVersions(ctx)
	if asked != 2 {
		t.Fatalf("asked %d times", asked)
	}

	devices := func() mdmDevicesResponse {
		rec := f.call(t, f.op, "GET /api/mdm/devices", "", "")
		var v mdmDevicesResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatal(rec.Code, err)
		}
		return v
	}
	view := func(udid string) mdmDeclarativeView {
		dev, _ := f.st.GetMDMDevice(ctx, udid)
		v, err := f.s.mdmUpdatesView(ctx, dev)
		if err != nil {
			t.Fatal(err)
		}
		return v.Declarative
	}
	// The deadline set unchecked is marked, and stays.
	if v := view(mdmUDIDA); v.Declared == nil || v.Declared.Availability != mdm.OfferNo || !slices.Equal(v.Versions, []string{"27.2", "27.1"}) || v.VersionsCheckedAt == nil {
		t.Errorf("%+v", v)
	}
	if d := devices(); len(d.Deadlines) != 1 || d.Deadlines[0].Availability != mdm.OfferNo || !slices.Equal(d.OfferedVersions, []string{"27.2", "27.1"}) {
		t.Errorf("%+v", d)
	}
	if rec := declare(mdmUDIDB, "27.9", ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Apple does not offer") {
		t.Errorf("a version not offered: %d %s", rec.Code, rec.Body)
	}
	if rec := declare(mdmUDIDB, "27.9", `,"allow_unlisted":true`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "unless Apple does") {
		t.Errorf("allowed: %d %s", rec.Code, rec.Body)
	}
	// B is another model, C has not said which it is.
	mdmTestExec(t, `UPDATE mdm_devices SET ddm_status = '{"device_id":"J700AP"}' WHERE udid = $1`, mdmUDIDB)
	mdmTestExec(t, `UPDATE mdm_devices SET device_info = '{}' WHERE udid = $1`, mdmUDIDC)
	out := f.ask(t, mdmUpdatesPreviewRoute, deadlineBody("27.1", 72*time.Hour, `"replace":true,`+namedMacs(mdmUDIDA, mdmUDIDB, mdmUDIDC)))
	if s := macStates(out); s["mac-A"] != "ready " || !strings.Contains(s["mac-B"], "Apple does not offer") || s["mac-C"] != "ready " ||
		out.Macs[0].Availability != mdm.OfferYes || out.Macs[2].Availability != mdm.OfferUnknownModel || out.VersionsCheckedAt == nil {
		t.Errorf("%+v", out)
	}
	if rec := declare(mdmUDIDC, "27.1", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "which model") {
		t.Errorf("an unknown model: %d %s", rec.Code, rec.Body)
	}

	// Apple drops 27.1: C's deadline is marked and not withdrawn. A list that
	// cannot be read does not replace the good one, until that is too old.
	yesterday()
	body = list("27.2")
	f.s.mdmRefreshVersions(ctx)
	if v := view(mdmUDIDC); v.Declared == nil || v.Declared.Availability != mdm.OfferNo {
		t.Errorf("%+v", v.Declared)
	}
	yesterday()
	body = `{"AssetSets":{}}`
	f.s.mdmRefreshVersions(ctx)
	if l := f.s.mdmVersions(ctx); asked != 4 || l.Error == "" || len(l.Versions) != 1 {
		t.Errorf("asked %d: %+v", asked, l)
	}
	l := f.s.mdmLoadVersions(ctx)
	old := l.FetchedAt.Add(-mdmVersionsKeep)
	l.FetchedAt = &old
	b, _ := json.Marshal(l)
	_ = f.st.SetSetting(ctx, mdmVersionsSetting, string(b), "test")
	if v := view(mdmUDIDC); v.Declared.Availability != mdm.OfferUnchecked || v.VersionsCheckedAt != nil {
		t.Errorf("an old list is still used: %+v", v)
	}
}
