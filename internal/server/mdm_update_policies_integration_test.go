package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

type policyFixture struct{ *updatesFixture }

func newPolicyFixture(t *testing.T) *policyFixture {
	f := &policyFixture{newUpdatesFixture(t)}
	wipe := func() {
		// The run a save starts must not outlive the test's rows.
		f.s.mdmRT.policyMu.Lock()
		defer f.s.mdmRT.policyMu.Unlock()
		mdmTestExec(t, `DELETE FROM mdm_update_policies`)
	}
	wipe()
	t.Cleanup(wipe)
	f.offer(t, "27.1", "26.5")
	return f
}

// offer makes these the versions Apple offers, released a month ago.
func (f *policyFixture) offer(t *testing.T, versions ...string) {
	t.Helper()
	now := time.Now().UTC()
	l := mdmVersionList{TriedAt: now, FetchedAt: &now}
	for _, v := range versions {
		l.Versions = append(l.Versions, mdm.OSVersion{Version: v, Build: "26B1", Posted: now.AddDate(0, 0, -30).Format(time.DateOnly), Devices: []string{"J314sAP"}})
	}
	b, _ := json.Marshal(l)
	if err := f.st.SetSetting(context.Background(), mdmVersionsSetting, string(b), "test"); err != nil {
		t.Fatal(err)
	}
}

func (f *policyFixture) body(enabled bool, days string, groups ...string) string {
	g, _ := json.Marshal(groups)
	return `{"name":"Office","group_ids":` + string(g) + `,"days":` + days + `,"time_of_day":"18:00","enabled":` + strconv.FormatBool(enabled) + `}`
}

func (f *policyFixture) save(t *testing.T, u *store.User, id, body string) store.MDMUpdatePolicy {
	t.Helper()
	route := mdmPolicyCreateRoute
	if id != "" {
		route = mdmPolicyUpdateRoute
	}
	rec := f.call(t, u, route, id, body)
	var out mdmUpdatePolicySaved
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%s %s: %d %s", route, body, rec.Code, rec.Body)
	}
	f.run()
	return out.Policy
}

func (f *policyFixture) run() { f.s.mdmRunUpdatePolicies(context.Background()) }

func (f *policyFixture) deadline(t *testing.T, udid string) *store.MDMOSUpdate {
	t.Helper()
	u, err := f.st.CurrentMDMOSUpdate(context.Background(), udid)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *policyFixture) look(t *testing.T, route, id, body string) (mdmUpdatePolicyMacs, map[string]string) {
	t.Helper()
	rec := f.call(t, f.op, route, id, body)
	var out mdmUpdatePolicyMacs
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", route, rec.Code, rec.Body)
	}
	s := map[string]string{}
	for _, m := range out.Macs {
		s[m.DeviceName] = m.State + " " + m.Reason
	}
	return out, s
}

func (f *policyFixture) macs(t *testing.T, id string) map[string]string {
	t.Helper()
	_, s := f.look(t, "GET /api/mdm/update-policies/{id}", id, "")
	return s
}

func auditCount(t *testing.T, st *store.Store, action, policyID string) int {
	t.Helper()
	rows, err := st.ListAuditEvents(context.Background(), "", "", "", 500)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		if b, _ := json.Marshal(r); r.Action == action && strings.Contains(string(b), policyID) {
			n++
		}
	}
	return n
}

func TestMDMUpdatePolicy(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()

	// The preview changes nothing, and says what happens to each Mac.
	p, s := f.look(t, mdmPolicyPreviewRoute, "", f.body(false, "14", f.group))
	if len(p.Macs) != 3 || s["mac-A"] != "ready " || s["mac-B"] != "ready " || s["mac-never"] != "left_out not enrolled in Apple MDM" {
		t.Fatalf("preview: %v", s)
	}
	if m := p.Macs[0]; m.TargetVersion != "27.1" || !strings.HasSuffix(m.Deadline, "T18:00:00") || m.TimeZone != "America/Los_Angeles" || m.DeadlineAt == nil ||
		time.Until(*m.DeadlineAt) < 14*24*time.Hour-time.Minute || time.Until(*m.DeadlineAt) > 15*24*time.Hour+time.Hour {
		t.Errorf("%+v", m)
	}
	if list, _ := f.st.ListMDMUpdatePolicies(ctx); len(list) != 0 || f.current(mdmUDIDA) != "" {
		t.Fatal("the preview saved something")
	}

	pol := f.save(t, f.op, "", f.body(true, "14", f.group))
	a, b := f.deadline(t, mdmUDIDA), f.deadline(t, mdmUDIDB)
	if a == nil || b == nil || a.TargetVersion != "27.1" || a.PolicyID != pol.ID || a.RequestedBy != "update policy: Office" || a.Deadline != p.Macs[0].Deadline {
		t.Fatalf("A %+v B %+v", a, b)
	}
	if f.current(mdmUDIDC) != "" {
		t.Error("a Mac outside the group was given a deadline")
	}
	if n := auditCount(t, f.st, "mdm.os_update_declared", pol.ID); n != 2 {
		t.Errorf("%d audit entries name the policy", n)
	}
	// Nothing is written again for a Mac that needs nothing.
	f.run()
	if x := f.deadline(t, mdmUDIDA); x.ID != a.ID || auditCount(t, f.st, "mdm.os_update_declared", pol.ID) != 2 {
		t.Errorf("set again: %+v", x)
	}
	if s := f.macs(t, pol.ID); s["mac-A"] != "in_force " {
		t.Errorf("%v", s)
	}

	// A Mac that joins later is reached, in its own time.
	agentC := idgen.New("agt-")
	mdmTestExec(t, `INSERT INTO agents (agent_id, hostname, os, arch, site, timezone) VALUES ($1, 'mac-c', 'darwin', 'arm64', '', '')`, agentC)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM agents WHERE agent_id = $1`, agentC) })
	_ = f.st.SetMDMDeviceAgent(ctx, mdmUDIDC, agentC)
	members := func(ids ...string) {
		if _, err := f.st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: f.group, Name: f.group, Kind: "static", MemberIDs: ids}); err != nil {
			t.Fatal(err)
		}
		f.s.invalidateAccess()
	}
	members(f.agentA, f.agentB, agentC)
	if s := f.macs(t, pol.ID); !strings.HasPrefix(s["mac-C"], "ready its time zone is not known") {
		t.Errorf("%v", s)
	}
	f.run()
	if f.current(mdmUDIDC) != "27.1" {
		t.Error("a Mac that joined got nothing")
	}
	// One that leaves loses the policy's deadline, and only that one.
	members(f.agentA, f.agentB)
	if s := f.macs(t, pol.ID); s["mac-C"] != "withdraw it is not in the policy's computer groups any more" {
		t.Errorf("%v", s)
	}
	f.run()
	if f.current(mdmUDIDC) != "" || f.deadline(t, mdmUDIDA).ID != a.ID {
		t.Error("leaving the group")
	}

	// A newer version waits its turn; its days run from when it was first seen.
	f.offer(t, "27.2", "27.1")
	f.run()
	if x := f.deadline(t, mdmUDIDA); x.ID != a.ID {
		t.Errorf("the deadline moved on: %+v", x)
	}
	if s := f.macs(t, pol.ID); s["mac-A"] != "in_force macOS 27.2 follows once this one is installed" {
		t.Errorf("%v", s)
	}
	mdmTestExec(t, `UPDATE mdm_versions_seen SET seen_at = now() - interval '5 days' WHERE udid = $1 AND version = '27.2'`, mdmUDIDA)
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.1', enrolled_at = now() - interval '90 days' WHERE udid = $1`, mdmUDIDA)
	f.run()
	x := f.deadline(t, mdmUDIDA)
	at, _ := time.Parse(mdm.LocalTimeLayout, x.Deadline)
	if x.TargetVersion != "27.2" || time.Until(at) < 8*24*time.Hour || time.Until(at) > 11*24*time.Hour {
		t.Errorf("the next version: %+v", x)
	}
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '27.2' WHERE udid = $1`, mdmUDIDA)
	if s := f.macs(t, pol.ID); s["mac-A"] != "up_to_date " {
		t.Errorf("%v", s)
	}
	// Apple drops the version of B's deadline: the newest takes its place.
	f.offer(t, "27.2")
	f.run()
	if f.current(mdmUDIDB) != "27.2" {
		t.Errorf("B: %q", f.current(mdmUDIDB))
	}

	// Other terms are worked out again; a new name is not.
	b = f.deadline(t, mdmUDIDB)
	f.save(t, f.op, pol.ID, strings.Replace(f.body(true, "14", f.group), "Office", "Offices", 1))
	if f.deadline(t, mdmUDIDB).ID != b.ID {
		t.Error("a new name changed a deadline")
	}
	f.save(t, f.op, pol.ID, f.body(true, "20", f.group))
	if x := f.deadline(t, mdmUDIDB); x.ID == b.ID || x.Deadline <= b.Deadline {
		t.Errorf("20 days: %+v", x)
	}
	// Fewer days than have passed still leave three.
	mdmTestExec(t, `UPDATE mdm_versions_seen SET seen_at = now() - interval '15 days' WHERE udid = $1`, mdmUDIDB)
	mdmTestExec(t, `UPDATE mdm_devices SET enrolled_at = now() - interval '90 days' WHERE udid = $1`, mdmUDIDB)
	f.save(t, f.op, pol.ID, f.body(true, "5", f.group))
	x = f.deadline(t, mdmUDIDB)
	tokyo, _ := time.LoadLocation("Asia/Tokyo")
	at, _ = time.ParseInLocation(mdm.LocalTimeLayout, x.Deadline, tokyo)
	if left := time.Until(at); left < 72*time.Hour-time.Minute || left > 97*time.Hour {
		t.Errorf("late: %s, %s left", x.Deadline, left)
	}
	f.run()
	if f.deadline(t, mdmUDIDB).ID != x.ID {
		t.Error("a late deadline moves with every run")
	}

	// Paused, it takes back what it set; then on again; then deleted.
	f.save(t, f.op, pol.ID, f.body(false, "5", f.group))
	if f.current(mdmUDIDB) != "" {
		t.Error("paused, but the deadline is still there")
	}
	if got, _ := f.st.GetMDMUpdatePolicy(ctx, pol.ID); got.Enabled || !strings.HasPrefix(got.LastResult, "Paused") {
		t.Errorf("%+v", got)
	}
	f.save(t, f.op, pol.ID, f.body(true, "5", f.group))
	if f.current(mdmUDIDB) != "27.2" {
		t.Error("a policy's own withdrawal keeps it from setting the version again")
	}
	if rec := f.call(t, f.op, mdmPolicyDeleteRoute, pol.ID, ""); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	f.run()
	if f.current(mdmUDIDB) != "" || auditCount(t, f.st, "mdm.update_policy_deleted", pol.ID) != 1 {
		t.Error("deleted, but the deadline is still there")
	}
	if rec := f.call(t, f.op, mdmPolicyDeleteRoute, pol.ID, ""); rec.Code != http.StatusNotFound {
		t.Errorf("deleting twice: %d", rec.Code)
	}
}

// What a person decided for a Mac stands.
func TestMDMUpdatePolicyAndPeople(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()
	const day = 24 * time.Hour
	byHand := `{"target_version":"27.1","deadline":"` + time.Now().UTC().Add(40*day).Format(mdm.LocalTimeLayout) + `"}`
	if rec := f.call(t, f.op, mdmDeclareRoute, mdmUDIDA, byHand); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	mine := f.deadline(t, mdmUDIDA)
	pol := f.save(t, f.op, "", f.body(true, "14", f.group))
	if x := f.deadline(t, mdmUDIDA); x.ID != mine.ID {
		t.Fatalf("a person's deadline was replaced: %+v", x)
	}
	if s := f.macs(t, pol.ID); s["mac-A"] != "left_out somebody set another deadline for it, which a policy does not change" {
		t.Errorf("%v", s)
	}
	// Withdrawn by hand from B, it is not set again, until the next version.
	rec := f.call(t, f.op, mdmWithdrawRoute, mdmUDIDB, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "No update policy sets macOS 27.1") {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
	f.run()
	if s := f.macs(t, pol.ID); f.current(mdmUDIDB) != "" || !strings.HasPrefix(s["mac-B"], "left_out somebody withdrew") {
		t.Errorf("%v", s)
	}
	f.offer(t, "27.2")
	f.run()
	if f.current(mdmUDIDB) != "27.2" || f.deadline(t, mdmUDIDA).ID != mine.ID {
		t.Error("the next version")
	}
	// Deleting the policy leaves the person's alone.
	f.call(t, f.op, mdmPolicyDeleteRoute, pol.ID, "")
	f.run()
	if f.current(mdmUDIDB) != "" || f.deadline(t, mdmUDIDA) == nil {
		t.Error("after the policy")
	}

	// A deadline set between looking at a Mac and acting on it wins.
	pol = f.save(t, f.op, "", f.body(false, "14", f.group))
	pol.Enabled = true
	pl, err := f.s.mdmPlanPolicies(ctx, []store.MDMUpdatePolicy{pol}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.call(t, f.op, mdmDeclareRoute, mdmUDIDB, strings.Replace(byHand, "27.1", "27.2", 1)); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	for i := range pl.macs {
		if m := &pl.macs[i]; m.UDID == mdmUDIDB {
			if st, err := f.s.mdmPolicyJudge(ctx, pl, 0, m); err != nil || st.act != nil {
				t.Errorf("acts on an old plan: %+v %v", st.mac, err)
			}
		}
	}
}

// Without knowing what Apple offers to a Mac nothing is set.
func TestMDMUpdatePolicyNeverGuesses(t *testing.T) {
	f := newPolicyFixture(t)
	mdmTestExec(t, `DELETE FROM settings WHERE key = $1`, mdmVersionsSetting)
	pol := f.save(t, f.op, "", f.body(true, "14", f.group))
	if s := f.macs(t, pol.ID); f.current(mdmUDIDA) != "" || !strings.Contains(s["mac-A"], "no recent list") {
		t.Errorf("no list: %v", s)
	}
	f.offer(t, "28.0", "27.1", "26.5")
	mdmTestExec(t, `UPDATE mdm_devices SET device_info = '{"IsSupervised": true}' WHERE udid = $1`, mdmUDIDA)
	mdmTestExec(t, `UPDATE mdm_devices SET device_info = '{"IsSupervised": false, "SoftwareUpdateDeviceID": "J314sAP"}' WHERE udid = $1`, mdmUDIDB)
	f.run()
	if s := f.macs(t, pol.ID); f.current(mdmUDIDA)+f.current(mdmUDIDB) != "" || !strings.Contains(s["mac-A"], "which model") || !strings.Contains(s["mac-B"], "not supervised") {
		t.Errorf("%v", s)
	}
	mdmTestExec(t, `UPDATE mdm_devices SET device_info = '{"IsSupervised": true, "SoftwareUpdateDeviceID": "J314sAP"}' WHERE udid = ANY($1)`, []string{mdmUDIDA, mdmUDIDB})
	mdmTestExec(t, `UPDATE mdm_devices SET os_version = '25.6' WHERE udid = $1`, mdmUDIDB)
	f.run()
	if s := f.macs(t, pol.ID); f.current(mdmUDIDA) != "27.1" || f.current(mdmUDIDB) != "" || !strings.Contains(s["mac-B"], "no version of macOS 25") {
		t.Errorf("within the major version: A %q, %v", f.current(mdmUDIDA), s)
	}
	f.save(t, f.op, pol.ID, strings.Replace(f.body(true, "14", f.group), "{", `{"major_upgrades":true,`, 1))
	if f.current(mdmUDIDA) != "28.0" || f.current(mdmUDIDB) != "28.0" {
		t.Errorf("newer major versions: A %q B %q", f.current(mdmUDIDA), f.current(mdmUDIDB))
	}
	// The list getting old, or Apple MDM being off, takes nothing back.
	a := f.deadline(t, mdmUDIDA)
	mdmTestExec(t, `DELETE FROM settings WHERE key = $1`, mdmVersionsSetting)
	f.run()
	mdmTestExec(t, `UPDATE mdm_config SET enabled = false`)
	f.run()
	if x := f.deadline(t, mdmUDIDA); x == nil || x.ID != a.ID {
		t.Errorf("%+v", x)
	}
	if rec := f.call(t, f.op, mdmPolicyUpdateRoute, pol.ID, f.body(true, "14", f.group)); rec.Code != http.StatusConflict {
		t.Errorf("enabled with Apple MDM off: %d", rec.Code)
	}
	// Pausing works then too.
	f.save(t, f.op, pol.ID, f.body(false, "14", f.group))
	if f.current(mdmUDIDA) != "" {
		t.Error("paused with Apple MDM off, but the deadline is still there")
	}
}

func TestMDMUpdatePolicyOrderAndGroups(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()
	onlyA := f.newGroup(t, f.agentA)
	first := f.save(t, f.op, "", f.body(true, "10", onlyA))
	second := f.save(t, f.op, "", strings.Replace(f.body(true, "30", f.group, onlyA), "Office", "All", 1))
	if a, b := f.deadline(t, mdmUDIDA), f.deadline(t, mdmUDIDB); a.PolicyID != first.ID || b.PolicyID != second.ID {
		t.Fatalf("A %+v B %+v", a, b)
	}
	if s := f.macs(t, second.ID); s["mac-A"] != "left_out the policy “Office” decides for this Mac, because it was made first" {
		t.Errorf("%v", s)
	}
	// Paused, the first makes room, and A goes over without a gap.
	f.save(t, f.op, first.ID, f.body(false, "10", onlyA))
	if a := f.deadline(t, mdmUDIDA); a == nil || a.PolicyID != second.ID {
		t.Errorf("%+v", a)
	}

	// Deleting one of its groups pauses the policy. It never widens.
	if rec := f.call(t, f.op, "DELETE /api/groups/{id}", onlyA, ""); rec.Code == http.StatusOK {
		t.Error("test user may delete groups")
	}
	admin := f.user(t, nil, auth.PermGroupsManage, auth.PermFleetRead, auth.PermDeployManage)
	rec := f.call(t, admin, "DELETE /api/groups/{id}", onlyA, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"disabled_mdm_update_policies":2`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	f.run()
	got, _ := f.st.GetMDMUpdatePolicy(ctx, second.ID)
	if got.Enabled || !got.GroupDeleted || len(got.GroupIDs) != 1 || f.current(mdmUDIDA)+f.current(mdmUDIDB)+f.current(mdmUDIDC) != "" {
		t.Errorf("%+v; A %q B %q C %q", got, f.current(mdmUDIDA), f.current(mdmUDIDB), f.current(mdmUDIDC))
	}
	got, _ = f.st.GetMDMUpdatePolicy(ctx, first.ID)
	if !got.GroupDeleted || len(got.GroupIDs) != 0 {
		t.Errorf("%+v", got)
	}
	if s := f.macs(t, first.ID); len(s) != 0 {
		t.Errorf("a policy without a group reaches %v", s)
	}
	// Even turned on behind the server's back it reaches nobody.
	mdmTestExec(t, `UPDATE mdm_update_policies SET enabled = true WHERE id = $1`, first.ID)
	f.run()
	if f.current(mdmUDIDA)+f.current(mdmUDIDB)+f.current(mdmUDIDC) != "" {
		t.Error("a policy without a group reached a Mac")
	}
	for name, body := range map[string]string{"no group": f.body(true, "10"), "the deleted group": f.body(true, "10", onlyA), "one deleted": f.body(true, "10", f.group, onlyA)} {
		if rec := f.call(t, f.op, mdmPolicyUpdateRoute, second.ID, body); rec.Code != http.StatusBadRequest && rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if saved := f.save(t, f.op, second.ID, f.body(true, "10", f.group)); saved.GroupDeleted || f.current(mdmUDIDB) == "" {
		t.Errorf("chosen again: %+v", saved)
	}
}

func TestMDMUpdatePolicyAccess(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()
	groupA := f.newGroup(t, f.agentA)
	limited := f.user(t, []string{groupA}, auth.PermDeployManage, auth.PermFleetRead)
	viewer := f.user(t, nil, auth.PermFleetRead)
	pol := f.save(t, f.op, "", f.body(false, "14", f.group))
	for name, c := range map[string]struct {
		u               *store.User
		route, id, body string
	}{
		"a viewer lists":              {viewer, "GET /api/mdm/update-policies", "", ""},
		"a viewer saves":              {viewer, mdmPolicyCreateRoute, "", f.body(false, "14", f.group)},
		"B is out of reach":           {limited, mdmPolicyCreateRoute, "", f.body(false, "14", f.group)},
		"one group of two":            {limited, mdmPolicyCreateRoute, "", f.body(true, "14", groupA, f.group)},
		"previewing B":                {limited, mdmPolicyPreviewRoute, "", f.body(true, "14", f.group)},
		"taking over a policy with B": {limited, mdmPolicyUpdateRoute, pol.ID, f.body(false, "14", groupA)},
		"deleting it":                 {limited, mdmPolicyDeleteRoute, pol.ID, ""},
	} {
		if rec := f.call(t, c.u, c.route, c.id, c.body); rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}

	// It acts with the rights of who saved it, at every run.
	mine := f.save(t, limited, "", f.body(true, "14", groupA))
	if f.current(mdmUDIDA) != "27.1" {
		t.Fatal("within reach")
	}
	// The group decides access, so an administrator adds B to it, and takes
	// the author's reach down to nothing of it.
	if _, err := f.st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: groupA, Name: groupA, Kind: "static", MemberIDs: []string{f.agentA, f.agentB}}); err != nil {
		t.Fatal(err)
	}
	mdmTestExec(t, `UPDATE roles SET computer_group_ids = $2 WHERE id IN (SELECT role_id FROM user_roles WHERE user_id = $1)`, limited.ID, []string{f.newGroup(t, f.agentA)})
	f.s.invalidateAccess()
	f.run()
	if s := f.macs(t, mine.ID); f.current(mdmUDIDA) != "27.1" || f.current(mdmUDIDB) != "" || !strings.Contains(s["mac-B"], "outside the management rights of "+limited.Username) {
		t.Errorf("rights at a run: %v", s)
	}
	// The action group binds everybody.
	if _, err := f.st.UpsertActionGroup(ctx, store.ActionGroup{Module: "mdm", GroupIDs: []string{f.newGroup(t, f.agentB)}, Enabled: true, UpdatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteActionGroup(context.Background(), "mdm"); f.s.invalidateAccess() })
	f.s.invalidateAccess()
	f.run()
	if s := f.macs(t, mine.ID); f.current(mdmUDIDA) != "" || !strings.Contains(s["mac-A"], "outside the mdm action group") {
		t.Errorf("action group: %v", s)
	}
	if rec := f.call(t, f.op, mdmPolicyCreateRoute, "", f.body(true, "14", f.group)); rec.Code != http.StatusForbidden {
		t.Errorf("saving outside the action group: %d", rec.Code)
	}
	_ = f.st.DeleteActionGroup(ctx, "mdm")
	f.s.invalidateAccess()
	f.run()
	if f.current(mdmUDIDA) != "27.1" {
		t.Error("the action group is gone again")
	}
	// Its author leaves: it stops, says so once, and withdraws.
	mdmTestExec(t, `UPDATE users SET active = false WHERE id = $1`, limited.ID)
	f.run()
	f.run()
	got, _ := f.st.GetMDMUpdatePolicy(ctx, mine.ID)
	if f.current(mdmUDIDA) != "" || !strings.Contains(got.LastError, "inactive") || auditCount(t, f.st, "mdm.update_policy_stopped", mine.ID) != 1 {
		t.Errorf("an inactive author: %+v", got)
	}
	// Somebody else takes it over.
	f.save(t, f.op, mine.ID, f.body(true, "14", groupA))
	if got, _ = f.st.GetMDMUpdatePolicy(ctx, mine.ID); f.current(mdmUDIDB) != "27.1" || got.LastError != "" || got.UpdatedBy != f.op.Username {
		t.Errorf("taken over: %+v", got)
	}
}

func TestMDMUpdatePolicyApproval(t *testing.T) {
	f := newPolicyFixture(t)
	ctx := context.Background()
	f.policy(t, store.ApprovalPolicy{})
	park := func(route, id, body string) *store.ApprovalRequest {
		t.Helper()
		rec := f.call(t, f.op, route, id, body)
		var parked struct {
			ID string `json:"request_id"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &parked)
		ar, err := f.st.GetApprovalRequest(ctx, parked.ID)
		if rec.Code != http.StatusAccepted || err != nil || ar == nil {
			t.Fatalf("not parked: %d %s %v", rec.Code, rec.Body, err)
		}
		return ar
	}
	// Saving it paused and previewing wait for nobody; putting it to work does.
	pol := f.save(t, f.op, "", f.body(false, "14", f.group))
	f.look(t, mdmPolicyPreviewRoute, "", f.body(true, "14", f.group))
	ar := park(mdmPolicyUpdateRoute, pol.ID, f.body(true, "14", f.group))
	if !strings.Contains(ar.Summary, "every supervised Mac of "+f.group+", now and later") || !strings.Contains(ar.Summary, "14 day(s), at 18:00") || f.current(mdmUDIDA) != "" {
		t.Errorf("the approver is shown %q", ar.Summary)
	}
	approveAndRun(t, f.s, *ar)
	f.run()
	got, _ := f.st.GetMDMUpdatePolicy(ctx, pol.ID)
	if x := f.deadline(t, mdmUDIDA); !got.Enabled || got.ApprovalID != ar.ID || got.UpdatedBy != f.op.Username || x == nil || x.ApprovalID != ar.ID {
		t.Fatalf("approved: %+v, %+v", got, x)
	}
	// An approval given late does not undo what was decided since.
	ar = park(mdmPolicyUpdateRoute, pol.ID, f.body(true, "3", f.group))
	f.save(t, f.op, pol.ID, f.body(false, "14", f.group))
	approveAndRun(t, f.s, *ar)
	f.run()
	if got, _ = f.st.GetMDMUpdatePolicy(ctx, pol.ID); got.Enabled || got.Days != 14 || f.current(mdmUDIDA) != "" {
		t.Errorf("a pause was undone: %+v", got)
	}
	if ar, _ = f.st.GetApprovalRequest(ctx, ar.ID); ar.State != "failed" {
		t.Errorf("%s %s", ar.State, ar.Outcome)
	}
	// Deleting needs none.
	if rec := f.call(t, f.op, mdmPolicyDeleteRoute, pol.ID, ""); rec.Code != http.StatusOK {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
