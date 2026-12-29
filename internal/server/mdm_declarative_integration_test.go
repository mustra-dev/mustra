package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func declarativePlist(udid, endpoint, status string) string {
	extra := `<key>Endpoint</key><string>` + endpoint + `</string>`
	if status != "" {
		extra += `<key>Data</key><data>` + base64.StdEncoding.EncodeToString([]byte(status)) + `</data>`
	}
	return checkinPlist("DeclarativeManagement", udid, extra)
}

// declarations fetches the manifest as the Mac and then each declaration,
// by identifier.
func (m *fakeMac) declarations(t *testing.T, ts *mdmTestServer) map[string]mdm.Declaration {
	t.Helper()
	get := func(endpoint string, into any) {
		t.Helper()
		rec := m.send(t, ts, "/mdm/checkin", declarativePlist(m.udid, endpoint, ""))
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s: %d %s", endpoint, rec.Code, rec.Body)
		}
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
			t.Fatal(err)
		}
	}
	var tokens struct {
		SyncTokens struct{ DeclarationsToken, Timestamp string }
	}
	var items struct {
		DeclarationsToken string
		Declarations      map[string][]struct{ Identifier, ServerToken string }
	}
	get("tokens", &tokens)
	get("declaration-items", &items)
	if items.DeclarationsToken == "" || items.DeclarationsToken != tokens.SyncTokens.DeclarationsToken {
		t.Fatalf("tokens %q, items %q", tokens.SyncTokens.DeclarationsToken, items.DeclarationsToken)
	}
	out := map[string]mdm.Declaration{}
	for list, kind := range map[string]string{"Activations": "activation", "Configurations": "configuration"} {
		for _, it := range items.Declarations[list] {
			var d mdm.Declaration
			get("declaration/"+kind+"/"+it.Identifier, &d)
			if d.Identifier != it.Identifier || d.ServerToken != it.ServerToken {
				t.Fatalf("%+v is not what the manifest lists: %+v", d, it)
			}
			out[d.Identifier] = d
		}
	}
	return out
}

func (m *fakeMac) status(t *testing.T, ts *mdmTestServer, items string) int {
	t.Helper()
	return m.send(t, ts, "/mdm/checkin", declarativePlist(m.udid, "status", `{"StatusItems":`+items+`,"Errors":[]}`)).Code
}

const testUpdateDecl = "com.mustra.mdm.update"

func declaredStatus(d mdm.Declaration, valid, reasons string) string {
	return `{"management":{"declarations":{"activations":[],"assets":[],"management":[],"configurations":[{"identifier":"` + d.Identifier +
		`","server-token":"` + d.ServerToken + `","active":true,"valid":"` + valid + `"` + reasons + `}]}}}`
}

func TestMDMUpdateDeadline(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid = mdmUDIDA
	const command = "POST /api/mdm/devices/{id}/commands"
	mac, other := ts.enrolled(t, udid), ts.enrolled(t, mdmUDIDB)
	mac.drain(t, ts, "none")
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.0', build_version = '26A400', device_info = '{"IsSupervised": true}' WHERE udid = $1`, udid)
	op, viewer := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead), ts.user(t, nil, auth.PermFleetRead)
	view := func() mdmUpdatesView {
		t.Helper()
		rec := ts.call(t, viewer, "GET /api/mdm/devices/{id}", udid, "")
		var v mdmDeviceResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %v", rec.Code, err)
		}
		return v.Updates
	}
	in := func(d time.Duration) string { return time.Now().UTC().Add(d).Format(mdm.LocalTimeLayout) }
	body := func(version, deadline string) string {
		return `{"target_version":"` + version + `","deadline":"` + deadline + `"}`
	}
	deadline := in(72 * time.Hour)
	good := body("27.1", deadline)

	// Never turned on: offered, and told apart from unsupported and failed.
	if v := view(); v.Offer != mdmOfferDeadline || v.Supported || v.Declarative.State != ddmOff || v.Declarative.Declared != nil {
		t.Fatalf("before: %+v", v)
	}
	for name, c := range map[string]struct {
		u    *store.User
		body string
		code int
	}{
		"a viewer": {viewer, good, 403}, "not JSON": {op, `{`, 400}, "nothing": {op, `{}`, 400}, "no minor version": {op, body("28", deadline), 400},
		"the installed version": {op, body("27.0", deadline), 409}, "an older version": {op, body("26.4", deadline), 409},
		"a deadline gone by": {op, body("27.1", in(-24*time.Hour)), 400},
		// Two hours on in UTC is past already in the zones furthest ahead.
		"a deadline past somewhere": {op, body("27.1", in(2*time.Hour)), 400}, "next year": {op, body("27.1", in(200*24*time.Hour)), 400},
	} {
		if rec := ts.call(t, c.u, mdmDeclareRoute, udid, c.body); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.code)
		}
	}
	if rec := ts.call(t, op, mdmDeclareRoute, mdmUDIDC, good); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown Mac: %d", rec.Code)
	}
	if rec := ts.call(t, op, mdmWithdrawRoute, udid, ""); rec.Code != http.StatusNotFound {
		t.Errorf("withdrawing nothing: %d", rec.Code)
	}
	for col, why := range map[string]string{`os_version = '13.6'`: "macOS 14", `os_version = ''`: "not reported", `device_info = '{"IsSupervised": false}'`: "not supervised",
		`ddm_status = '{"can_enforce": false}'`: "does not support"} {
		mdmTestExec(t, `UPDATE mdm_devices SET `+col+` WHERE udid = $1`, udid)
		if rec := ts.call(t, op, mdmDeclareRoute, udid, good); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), why) {
			t.Errorf("%s: %d %s", col, rec.Code, rec.Body)
		}
		if v := view().Declarative; v.State != ddmUnsupported || !strings.Contains(v.Reason, why) {
			t.Errorf("%s: %+v", col, v)
		}
		mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.0', device_info = '{"IsSupervised": true}', ddm_status = '{}' WHERE udid = $1`, udid)
	}
	if cur, _ := ts.st.CurrentMDMOSUpdate(ctx, udid); cur != nil {
		t.Fatal("a refused request declared an update")
	}

	// Set it. The Mac refuses to turn declarative management on; then it does.
	if rec := ts.call(t, op, mdmDeclareRoute, udid, good); rec.Code != http.StatusOK {
		t.Fatalf("declare: %d %s", rec.Code, rec.Body)
	}
	if v := view(); v.Declarative.State != ddmWaiting || len(v.Requested) != 1 || v.Requested[0].State != mdm.UpdateWaiting || v.Requested[0].Deadline != deadline {
		t.Fatalf("declared: %+v", v)
	}
	uuid, cmd := mac.drain(t, ts, mdm.CmdDeclarativeManagement)
	if uuid == "" || cmd["Data"] != nil {
		t.Fatalf("the Mac was told %v", cmd)
	}
	mac.send(t, ts, "/mdm/connect", reportPlist(udid, "Error", uuid, `<key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>1</integer><key>LocalizedDescription</key><string>not today</string></dict></array>`))
	if v := view(); v.Declarative.State != ddmFailed || v.Declarative.Reason != "not today" || v.Requested[0].State != mdm.UpdateFailed {
		t.Fatalf("refused: %+v", v)
	}
	if rec := ts.call(t, op, command, udid, `{"request_type":"DeclarativeManagement"}`); rec.Code != http.StatusOK {
		t.Fatalf("again: %d %s", rec.Code, rec.Body)
	}
	uuid, _ = mac.drain(t, ts, mdm.CmdDeclarativeManagement)
	mac.send(t, ts, "/mdm/connect", reportPlist(udid, "Acknowledged", uuid, ""))
	if v := view().Declarative; v.State != ddmOn || v.Fetched || v.Declared.Acceptance != mdm.DeclarationUnknown {
		t.Fatalf("turned on: %+v", v)
	}

	// The Mac fetches it. Nobody else can, and nothing else is there.
	decls := mac.declarations(t, ts)
	upd := decls[testUpdateDecl]
	if len(decls) != 4 || upd.Payload["TargetOSVersion"] != "27.1" || upd.Payload["TargetLocalDateTime"] != deadline || !view().Declarative.Fetched {
		t.Fatalf("%+v", decls)
	}
	if got := other.declarations(t, ts); len(got) != 2 {
		t.Fatalf("another Mac is told %+v", got)
	}
	for _, e := range []string{"tokens", "declaration-items", "status", "declaration/configuration/" + testUpdateDecl} {
		if rec := other.send(t, ts, "/mdm/checkin", declarativePlist(udid, e, `{"StatusItems":{}}`)); rec.Code != http.StatusUnauthorized {
			t.Errorf("another Mac, %s: %d", e, rec.Code)
		}
	}
	if rec := mac.send(t, ts, "/mdm/checkin", declarativePlist(udid, "declaration/configuration/com.example.none", "")); rec.Code != http.StatusNotFound {
		t.Errorf("a declaration there is not: %d", rec.Code)
	}
	if rec := mac.send(t, ts, "/mdm/checkin", checkinPlist("DeclarativeManagement", udid, `<key>Endpoint</key><string>tokens</string><key>UserID</key><string>`+mdmTestUserA+`</string>`)); rec.Code != http.StatusGone {
		t.Errorf("a user's channel: %d", rec.Code)
	}

	// Status: hostile reports are refused, or cost only themselves.
	for name, s := range map[string]string{"none": "", "not JSON": "\x00\xff", "no items": `{"Errors":[]}`, "items of another kind": `{"StatusItems":[1]}`} {
		if rec := mac.send(t, ts, "/mdm/checkin", declarativePlist(udid, "status", s)); rec.Code != http.StatusBadRequest {
			t.Errorf("status %s: %d", name, rec.Code)
		}
	}
	if code := mac.status(t, ts, `{"device":{"operating-system":{"version":"99\u0000","build-version":[]}},"softwareupdate":{"install-state":"\u0000<b>","failure-reason":{"count":-5,"reason":"\ud800\u0000"}}}`); code != http.StatusOK {
		t.Fatalf("odd values: %d", code)
	}
	if v := view(); v.Declarative.State != ddmOn || v.Requested[0].State != mdm.UpdateWaiting {
		t.Fatalf("after odd values: %+v", v)
	}
	mac.status(t, ts, declaredStatus(upd, "valid", ""))
	if v := view(); v.Declarative.Declared.Acceptance != mdm.DeclarationAccepted || v.Requested[0].State != mdm.UpdateAccepted || v.Declarative.ReportedAt == nil {
		t.Fatalf("accepted: %+v", v)
	}
	mac.status(t, ts, `{"softwareupdate":{"pending-version":{"os-version":"27.1","build-version":"26B82"},"install-state":"downloading"}}`)
	if v := view(); v.Requested[0].State != mdm.UpdateDownloading || v.Declarative.Pending.Version != "27.1" {
		t.Fatalf("downloading: %+v", v)
	}

	// Another in its place: the answer about the first says nothing of it.
	if rec := ts.call(t, op, mdmDeclareRoute, udid, body("27.2", deadline)); rec.Code != http.StatusOK {
		t.Fatalf("replace: %d %s", rec.Code, rec.Body)
	}
	if v := view(); v.Declarative.Fetched || v.Declarative.Declared.Acceptance != mdm.DeclarationUnknown || len(v.Requested) != 2 || v.Requested[1].State != mdm.UpdateReplaced {
		t.Fatalf("replaced: %+v", v)
	}
	upd = mac.declarations(t, ts)[testUpdateDecl]
	mac.status(t, ts, declaredStatus(upd, "invalid", `,"reasons":[{"code":"Error.Test","description":"no such version"}]`))
	mac.status(t, ts, declaredStatus(upd, "invalid", `,"reasons":[{"code":"Error.Test","description":"no such version"}]`))
	if v := view(); v.Requested[0].State != mdm.UpdateFailed || v.Declarative.Declared.Reason != "no such version (Error.Test)" {
		t.Fatalf("rejected: %+v", v)
	}

	// Withdrawn: the Mac may still act on it until it fetched the change, so
	// that is said, and it is reminded.
	if rec := ts.call(t, viewer, mdmWithdrawRoute, udid, ""); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer withdrew it: %d", rec.Code)
	}
	if rec := ts.call(t, op, mdmWithdrawRoute, udid, ""); rec.Code != http.StatusOK {
		t.Fatalf("withdraw: %d %s", rec.Code, rec.Body)
	}
	if v := view(); v.Declarative.Declared != nil || v.Requested[0].State != mdm.UpdateWithdrawn || !strings.Contains(v.Requested[0].Detail, "may still") {
		t.Fatalf("withdrawn: %+v", v)
	}
	mac.drain(t, ts, "none")
	waiting := func() int { d, _ := ts.st.GetMDMDevice(ctx, udid); return d.PendingCommands }
	if ts.s.mdmResyncDeclarations(ctx); waiting() != 0 {
		t.Fatal("reminded at once")
	}
	mdmTestExec(t, `UPDATE mdm_commands SET created_at = created_at - interval '5 hours' WHERE udid = $1`, udid)
	if ts.s.mdmResyncDeclarations(ctx); waiting() != 1 {
		t.Fatal("a Mac that has not fetched a withdrawal is not reminded")
	}
	mdmTestExec(t, `UPDATE mdm_commands SET created_at = created_at - interval '60 days' WHERE udid = $1`, udid)
	if _, err := ts.st.ExpireMDMCommands(ctx, mdmCommandMaxAge); err != nil || waiting() != 1 {
		t.Fatal("the reminder expired")
	}
	if got := mac.declarations(t, ts); len(got) != 2 {
		t.Fatalf("still told %+v", got)
	}
	if rec := mac.send(t, ts, "/mdm/checkin", declarativePlist(udid, "declaration/configuration/"+testUpdateDecl, "")); rec.Code != http.StatusNotFound {
		t.Errorf("a withdrawn declaration: %d", rec.Code)
	}
	if v := view(); v.Requested[0].Detail != "" {
		t.Fatalf("fetched: %+v", v.Requested[0])
	}
	mac.drain(t, ts, "none")
	mdmTestExec(t, `UPDATE mdm_commands SET created_at = created_at - interval '5 hours' WHERE udid = $1`, udid)
	if ts.s.mdmResyncDeclarations(ctx); waiting() != 0 {
		t.Fatal("reminded of what it has")
	}

	// Installed when the Mac reports the version, and still so afterwards.
	ts.call(t, op, mdmDeclareRoute, udid, good)
	mac.status(t, ts, `{"device":{"operating-system":{"version":"27.1","build-version":"26B82"}},"softwareupdate":{"install-state":"none"}}`)
	mac.status(t, ts, `{"softwareupdate":{"install-state":"none"}}`)
	if v := view(); v.Requested[0].State != mdm.UpdateInstalled {
		t.Fatalf("installed: %+v", v.Requested[0])
	}
	ts.call(t, op, mdmWithdrawRoute, udid, "")
	if v := view(); v.Requested[0].State != mdm.UpdateInstalled {
		t.Fatalf("installed, then withdrawn: %+v", v.Requested[0])
	}
	count := func(actor, action string) (n int) {
		rows, _ := ts.st.ListAuditEvents(ctx, "", actor, "", 300)
		for _, r := range rows {
			b, _ := json.Marshal(r)
			if bytes.Contains(b, []byte(action)) && bytes.Contains(b, []byte(udid)) {
				n++
			}
		}
		return n
	}
	if d, w := count(op.Username, "mdm.os_update_declared"), count(op.Username, "mdm.os_update_withdrawn"); d != 3 || w != 2 {
		t.Errorf("audited %d declared, %d withdrawn", d, w)
	}

	// A new enrollment inherits nothing.
	ts.call(t, op, mdmDeclareRoute, udid, body("27.3", deadline))
	mac.send(t, ts, "/mdm/checkin", checkinPlist("CheckOut", udid, ""))
	if cur, _ := ts.st.CurrentMDMOSUpdate(ctx, udid); cur != nil {
		t.Fatal("an update survives the enrollment")
	}
	if rec := mac.send(t, ts, "/mdm/checkin", declarativePlist(udid, "tokens", "")); rec.Code != http.StatusUnauthorized {
		t.Errorf("a Mac that left: %d", rec.Code)
	}
	if rec := ts.call(t, op, mdmDeclareRoute, udid, body("27.3", deadline)); rec.Code != http.StatusConflict {
		t.Errorf("a deadline for a Mac that left: %d", rec.Code)
	}
}

// Between macOS 14 and 26 both ways exist: the deadline is offered, the
// commands remain for a Mac that refuses it, and never both at once.
func TestMDMUpdateOffer(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid, command = mdmUDIDA, "POST /api/mdm/devices/{id}/commands"
	mac := ts.enrolled(t, udid)
	mac.drain(t, ts, "none")
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	offer := func() string {
		dev, _ := ts.st.GetMDMDevice(ctx, udid)
		v, err := ts.s.mdmUpdatesView(ctx, dev)
		if err != nil {
			t.Fatal(err)
		}
		return v.Offer
	}
	for os, want := range map[string]string{"10.15": "", "12.7": mdmOfferCommand, "13.6": mdmOfferCommand, "14.0": mdmOfferDeadline, "26.4": mdmOfferDeadline, "27.0": mdmOfferDeadline} {
		if mdmTestExec(t, `UPDATE mdm_devices SET os_version = $2 WHERE udid = $1`, udid, os); offer() != want {
			t.Errorf("macOS %s: offered %q, want %q", os, offer(), want)
		}
	}
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '15.1', os_updates_at = now(), os_updates = '[{"ProductKey":"MSU_UPDATE_1","HumanReadableName":"macOS 15.2","Version":"15.2"},{"ProductKey":"S","HumanReadableName":"Safari","Version":"19"}]' WHERE udid = $1`, udid)
	dev, _ := ts.st.GetMDMDevice(ctx, udid)
	if v, _ := ts.s.mdmUpdatesView(ctx, dev); len(v.Declarative.Versions) != 1 || v.Declarative.Versions[0] != "15.2" {
		t.Errorf("versions: %v", v.Declarative.Versions)
	}
	install := func(key string) int {
		return ts.call(t, op, command, udid, `{"request_type":"ScheduleOSUpdate","product_key":"`+key+`","install_action":"InstallASAP"}`).Code
	}
	if rec := ts.call(t, op, mdmDeclareRoute, udid, `{"target_version":"15.2","deadline":"`+time.Now().UTC().Add(48*time.Hour).Format(mdm.LocalTimeLayout)+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if a, b := install("MSU_UPDATE_1"), install("S"); a != http.StatusConflict || b != http.StatusOK {
		t.Errorf("beside a deadline: macOS %d, Safari %d", a, b)
	}
	if rec := ts.call(t, op, mdmWithdrawRoute, udid, ""); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	uuid, _ := mac.drain(t, ts, mdm.CmdDeclarativeManagement)
	mac.send(t, ts, "/mdm/connect", reportPlist(udid, "Error", uuid, ""))
	if offer() != mdmOfferCommand || install("MSU_UPDATE_1") != http.StatusOK {
		t.Error("a Mac that refused declarative management cannot be sent the command")
	}
	if rec := ts.call(t, op, "POST /api/mdm/commands", "", `{"request_type":"DeclarativeManagement","udids":["`+udid+`"]}`); rec.Code != http.StatusBadRequest {
		t.Errorf("to several Macs: %d", rec.Code)
	}
}

// The deadline obeys management rights and approvals like an update command;
// withdrawing it obeys management rights but waits for nobody.
func TestMDMUpdateDeadlineAccess(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	const udid = mdmUDIDA
	ts.enrolled(t, udid)
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.0' WHERE udid = $1`, udid)
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	scoped := ts.user(t, []string{"grp-" + idgen.New("")}, auth.PermDeployManage, auth.PermFleetRead)
	body := `{"target_version":"27.1","deadline":"` + time.Now().UTC().Add(72*time.Hour).Format(mdm.LocalTimeLayout) + `"}`
	if rec := ts.call(t, scoped, mdmDeclareRoute, udid, body); rec.Code != http.StatusForbidden {
		t.Fatalf("outside management rights: %d %s", rec.Code, rec.Body)
	}
	pol := store.ApprovalPolicy{ID: idgen.New("apl-"), Name: idgen.New("mdm test "), Module: "mdm", Enabled: true}
	if err := ts.st.UpsertApprovalPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ts.st.DeleteApprovalPolicy(context.Background(), pol.ID) })
	rec := ts.call(t, op, mdmDeclareRoute, udid, body)
	var parked struct {
		ID string `json:"request_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &parked)
	if cur, _ := ts.st.CurrentMDMOSUpdate(ctx, udid); rec.Code != http.StatusAccepted || cur != nil {
		t.Fatalf("not parked: %d %s", rec.Code, rec.Body)
	}
	ar, err := ts.st.GetApprovalRequest(ctx, parked.ID)
	if err != nil || ar == nil || !strings.Contains(ar.Summary, "Install macOS 27.1 by ") {
		t.Fatalf("the approver is shown %+v (%v)", ar, err)
	}
	// Somebody decides otherwise while it waits: the approval is about what
	// was there when it was asked for.
	if err := ts.st.DeclareMDMOSUpdate(ctx, store.MDMOSUpdate{ID: idgen.New("mdmu-"), UDID: udid, TargetVersion: "27.2", Deadline: "2027-01-15T18:00:00"}, ""); err != nil {
		t.Fatal(err)
	}
	replay := func() int {
		r := httptest.NewRequest(http.MethodPut, "/api/mdm/devices/"+udid+"/os-update", strings.NewReader(body))
		r.SetPathValue("id", udid)
		rec := httptest.NewRecorder()
		ts.s.replayable()[mdmDeclareRoute](rec, r.WithContext(withApproval(auth.WithUser(ctx, op), parked.ID)))
		return rec.Code
	}
	if code := replay(); code != http.StatusConflict {
		t.Fatalf("an approval undid a later decision: %d", code)
	}
	if rec := ts.call(t, scoped, mdmWithdrawRoute, udid, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("withdrawn outside management rights: %d", rec.Code)
	}
	if rec := ts.call(t, op, mdmWithdrawRoute, udid, ""); rec.Code != http.StatusOK {
		t.Fatalf("withdrawing waits for approval: %d %s", rec.Code, rec.Body)
	}
	if code := replay(); code != http.StatusOK {
		t.Fatalf("approved: %d", code)
	}
}

func TestMDMDeadlineRange(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	la, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Skip(err)
	}
	for _, c := range []struct {
		at   string
		zone *time.Location
		ok   bool
	}{
		{"2027-01-10T05:30:00", la, true}, {"2027-01-10T04:30:00", la, false}, {"2027-01-10T03:00:00", la, false},
		{"2027-01-11T02:30:00", nil, false}, {"2027-01-11T03:30:00", nil, true}, {"2027-06-01T00:00:00", nil, false}, {"tomorrow", la, false},
	} {
		if err := mdmCheckDeadline(c.at, c.zone, now); (err == nil) != c.ok {
			t.Errorf("%s in %v: %v", c.at, c.zone, err)
		}
	}
}
