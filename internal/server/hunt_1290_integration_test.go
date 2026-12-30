package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// saveIDP saves an identity provider; id is the path's on PUT.
func saveIDP(s *Server, u *store.User, method, path, id, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if method == "PUT" {
		r.SetPathValue("id", id)
	}
	w := httptest.NewRecorder()
	s.handleUpsertOIDCProvider(w, r.WithContext(auth.WithUser(r.Context(), u)))
	return w
}

func getAs[T any](t *testing.T, h http.HandlerFunc, u *store.User, path string) T {
	t.Helper()
	w := callSaveUser(h, u, "GET", path, "")
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%s: %d %v: %s", path, w.Code, err, w.Body)
	}
	return out
}

func TestAddingAnIdentityProviderDoesNotReplaceOne(t *testing.T) {
	f := newMCPFixture(t)
	admin := f.user(auth.PermSettingsManage, auth.PermIdentityManage)
	id := newID("idp-")[:20]
	t.Cleanup(func() { _ = f.st.DeleteOIDCProvider(context.Background(), id) })
	body := func(issuer string) string {
		return `{"id":"` + id + `","label":"Example","kind":"generic","issuer_url":"` + issuer + `","client_id":"c","client_secret":"s","redirect_url":"https://console.example.com/cb"}`
	}
	const path = "/api/admin/oidc-providers"
	if w := saveIDP(f.s, admin, "POST", path, id, body("https://one.example.com")); w.Code != http.StatusOK {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	for _, sent := range []string{body("https://two.example.com"), strings.Replace(body("https://two.example.com"), id, strings.ToUpper(id), 1)} {
		if w := saveIDP(f.s, admin, "POST", path, id, sent); w.Code != http.StatusConflict {
			t.Errorf("adding a second one with the same ID: %d %s", w.Code, w.Body)
		}
	}
	issuer := func() string {
		p, err := f.st.GetOIDCProvider(f.ctx, id)
		if err != nil || p == nil {
			t.Fatal(err)
		}
		return p.IssuerURL
	}
	if got := issuer(); got != "https://one.example.com" {
		t.Errorf("the provider now points at %s", got)
	}
	if w := saveIDP(f.s, admin, "PUT", path+"/"+id, id, body("https://three.example.com")); w.Code != http.StatusOK || issuer() != "https://three.example.com" {
		t.Errorf("edit: %d %s", w.Code, w.Body)
	}
}

func TestTokenListSaysWhichTokensAreRefused(t *testing.T) {
	f := newMCPFixture(t)
	admin, gone := f.user(auth.PermSettingsManage), f.user(auth.PermSettingsManage)
	mint := func(parent string, by *store.User, expires *time.Time) string {
		id := idgen.New("tok-")
		if err := f.st.CreateAPIToken(f.ctx, store.APIToken{ID: id, Name: id, Prefix: "mstr_x", Permissions: []string{auth.PermSettingsManage},
			CreatedBy: by.Username, CreatedByID: by.ID, ParentTokenID: parent, ExpiresAt: expires}, "x"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAPIToken(f.ctx, id) })
		return id
	}
	past := time.Now().Add(-time.Hour)
	live, revoked, expired, deleted := mint("", admin, nil), mint("", admin, nil), mint("", admin, &past), mint("", admin, nil)
	child := mint(live, admin, nil)
	want := map[string]string{live: "", child: "", revoked: "", expired: "",
		mint(revoked, admin, nil): "is revoked", mint(expired, admin, nil): "has expired", mint(deleted, admin, nil): "was deleted",
		mint("", gone, nil): "deactivated"}
	want[mint(mint(revoked, admin, nil), admin, nil)] = "is revoked"

	call := func(h http.HandlerFunc, id string) int {
		return callSave(h, "POST", "/x", id, "").Code
	}
	if c := call(f.s.handleRevokeAPIToken, revoked); c != http.StatusNoContent {
		t.Fatalf("revoke: %d", c)
	}
	if c := call(f.s.handleDeleteAPIToken, deleted); c != http.StatusNoContent {
		t.Fatalf("delete: %d", c)
	}
	if _, err := f.st.SetUserActive(f.ctx, gone.ID, false); err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]http.HandlerFunc{"revoke": f.s.handleRevokeAPIToken, "delete": f.s.handleDeleteAPIToken} {
		if c := call(h, "tok-nope"); c != http.StatusNotFound {
			t.Errorf("%s of an unknown token: %d", name, c)
		}
	}
	// Decoded loosely, as the page reads it.
	list := getAs[struct{ Tokens []map[string]any }](t, f.s.handleListAPITokens, admin, "/api/admin/tokens")
	seen := 0
	for _, tok := range list.Tokens {
		w, ours := want[tok["id"].(string)]
		if !ours {
			continue
		}
		seen++
		got, _ := tok["refused_because"].(string)
		if (w == "") != (got == "") || !strings.Contains(got, w) {
			t.Errorf("%s: %q, want %q", tok["id"], got, w)
		}
	}
	if seen != len(want) {
		t.Errorf("%d of %d tokens listed", seen, len(want))
	}
}

func TestFileIndicatorFindingSaysWhatHappened(t *testing.T) {
	f := newMCPFixture(t)
	for op, want := range map[string]string{"create": "was created", "write": "was written to", "remove": "was deleted", "rename": "was renamed", "chmod": "had its permissions"} {
		mark := newID("mark-")
		ioc, err := f.st.UpsertIOC(f.ctx, store.IOC{ID: newID("ioc-"), Name: mark, Kind: store.IOCFilePath, Value: mark, Severity: "info", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteIOC(f.ctx, ioc.ID) })
		now := time.Now().UTC()
		if err := f.s.handleFileEvents(f.ctx, mark, proto.FileEventBatch{AgentID: f.agent, Since: now, Until: now,
			Events: []proto.FileEvent{{Path: "/tmp/" + mark, Op: op, At: now}}}); err != nil {
			t.Fatal(err)
		}
		all, err := f.st.ListIOCFindings(f.ctx, 500)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, x := range all {
			if x.IOCID != ioc.ID {
				continue
			}
			found = true
			if !strings.Contains(x.Context, "/tmp/"+mark+" "+want) {
				t.Errorf("%s: %q", op, x.Context)
			}
		}
		if !found {
			t.Errorf("%s: no finding", op)
		}
	}
}

// The tiles count everything, whatever the list below them is filtered to.
func TestAccessCountsDoNotFollowTheFilter(t *testing.T) {
	f := newMCPFixture(t)
	approvals := func(state string) float64 {
		return getAs[map[string]any](t, f.s.handleListApprovalRequests, f.approver, "/api/approvals?state="+state)["pending"].(float64)
	}
	jump := func(state string) (pending, open float64) {
		m := getAs[map[string]any](t, f.s.handleListJumpGrants, f.approver, "/api/jump/grants?state="+state)
		pending, _ = m["pending"].(float64)
		open, _ = m["open"].(float64)
		return
	}
	apBefore := approvals("")
	pBefore, oBefore := jump("")
	if err := f.st.CreateApprovalRequest(f.ctx, store.ApprovalRequest{ID: newID("apr-"), Module: "deploy", Summary: "x", Method: "POST", Path: "/x",
		Body: []byte("{}"), AgentIDs: []string{f.agent}, RequestedBy: "a", State: "pending"}); err != nil {
		t.Fatal(err)
	}
	ids := []string{newID("jg-"), newID("jg-"), newID("jg-")}
	for _, id := range ids {
		if _, err := f.st.CreateJumpGrant(f.ctx, store.JumpGrant{ID: id, AgentID: f.agent, Hostname: f.host, RequestedBy: "a", MaxMinutes: 30, State: "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	// One is open, one ran out and one still waits.
	for id, minutes := range map[string]int{ids[0]: 30, ids[1]: -5} {
		if ok, err := f.st.DecideJumpGrant(f.ctx, id, "approved", "b", "", minutes); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	for _, state := range []string{"", "pending", "approved", "denied"} {
		if got := approvals(state); got != apBefore+1 {
			t.Errorf("approvals, %q: %v waiting, want %v", state, got, apBefore+1)
		}
		if p, o := jump(state); p != pBefore+1 || o != oBefore+1 {
			t.Errorf("jump grants, %q: %v waiting and %v open, want %v and %v", state, p, o, pBefore+1, oBefore+1)
		}
	}
}

// A machine reimaged once can be installed again when no endpoint has its
// MAC address any more; while one does, it is refused and the list says who.
func TestReimagedMachineCanBeInstalledAgain(t *testing.T) {
	s, st := provisioningTestServer(t)
	ctx := context.Background()
	setProvisioning(t, st, provisioningConfig{Enabled: true, BootURL: "http://10.0.0.5:8069"})
	im, err := st.SaveProvisioningImage(ctx, store.ProvisioningImage{ID: idgen.New("pim-"), Name: "again" + idgen.New(""), Family: "debian",
		Assets: map[string]store.ProvisioningAsset{"kernel": {URL: "http://d.example/k"}, "initrd": {URL: "http://d.example/i"}}, InstallSource: "http://d.example/src"})
	if err != nil {
		t.Fatal(err)
	}
	agent := idgen.New("agt-again-")
	if err := st.UpsertOnRegister(ctx, agent, proto.AgentInfo{Hostname: "again-host", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	r := idgen.New("")[:8]
	mac := "02:40:" + r[0:2] + ":" + r[2:4] + ":" + r[4:6] + ":" + r[6:8]
	m, err := st.SaveProvisioningMachine(ctx, store.ProvisioningMachine{ID: idgen.New("pmc-"), MAC: mac, Name: "again", ImageID: im.ID,
		AgentID: agent, Variables: map[string]string{"ssh_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample0 test"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		setProvisioning(t, st, provisioningConfig{})
		_, _ = st.DeleteProvisioningMachine(ctx, m.ID)
		_, _ = st.DeleteProvisioningImage(ctx, im.ID)
		_ = st.DeleteAgent(ctx, agent)
	})
	network := func(mac string) {
		t.Helper()
		data, _ := json.Marshal([]proto.NetworkInterfaceInfo{{Name: "eth0", MAC: mac}})
		if err := st.UpsertSensorData(ctx, agent, "network", time.Now(), data); err != nil {
			t.Fatal(err)
		}
	}
	row := func() map[string]any {
		t.Helper()
		w := callSave(s.handleListProvisioningMachines, "GET", "/x", "", "")
		var out struct{ Machines []map[string]any }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err, w.Body)
		}
		for _, x := range out.Machines {
			if x["id"] == m.ID {
				return x
			}
		}
		t.Fatal("machine not listed")
		return nil
	}
	arm := func() *httptest.ResponseRecorder {
		return callSave(s.handleArmProvisioningMachine, "POST", "/x", m.ID, `{"install_next_boot":true}`)
	}
	network(strings.ToUpper(mac))
	if x := row(); x["reported_by"] != agent || x["reported_by_hostname"] != "again-host" {
		t.Errorf("while the endpoint has the MAC: %v", x)
	}
	if w := arm(); w.Code != http.StatusConflict {
		t.Fatalf("armed the machine of a managed endpoint: %d %s", w.Code, w.Body)
	}
	if x := row(); x["agent_id"] != agent || x["armed"] == true {
		t.Errorf("a refused arming changed the machine: %v", x)
	}
	network("02:ff:ff:ff:ff:01")
	if x := row(); x["reported_by"] != nil {
		t.Errorf("after the endpoint lost the MAC: %v", x)
	}
	if w := arm(); w.Code != http.StatusOK {
		t.Fatalf("arm: %d %s", w.Code, w.Body)
	}
	if x := row(); x["agent_id"] != "" || x["armed"] != true {
		t.Errorf("armed as a plain install: %v", x)
	}
}

// An agent of version 2 would run the script without its inputs, and the test
// would show something periodic collection never does.
func TestSensorTestWithInputsIsRefusedOnAnOlderAgent(t *testing.T) {
	f := newMCPFixture(t)
	if err := f.st.RecordCustomCapability(f.ctx, f.agent, 2); err != nil {
		t.Fatal(err)
	}
	body := `{"agent_id":"` + f.agent + `","sensor":{"name":"n","commands":{"linux":"echo hi"},"timeout_seconds":5,
"parameters":[{"name":"path","type":"text","default":"/srv"}]}}`
	w := callSaveUser(f.s.handleTestCustomSensor, f.user(auth.PermDeployManage), "POST", "/api/sensors/custom/test", body)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "sensor inputs") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
