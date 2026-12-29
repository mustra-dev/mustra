package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// sensorsOnlyUser is a user whose role's content set grants these sensors
// and no others.
func sensorsOnlyUser(t *testing.T, st *store.Store, sensors ...string) *store.User {
	t.Helper()
	ctx := context.Background()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	u, err := st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("views-"), "x", "")
	check(err)
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), u.ID) })
	role, err := st.CreateRole(ctx, idgen.New("role-"), idgen.New("views-role-"), "", []string{}, []string{})
	check(err)
	t.Cleanup(func() { _ = st.DeleteRole(context.Background(), role.ID) })
	set := store.ContentSet{ID: idgen.New("cset-"), Name: idgen.New("views-set-"), Contents: map[string][]string{"sensors": sensors}}
	check(st.UpsertContentSet(ctx, set))
	t.Cleanup(func() { _ = st.DeleteContentSet(context.Background(), set.ID) })
	check(st.SetRoleContentSets(ctx, role.ID, []string{set.ID}))
	check(st.AssignUserRole(ctx, u.ID, role.ID))
	return u
}

// The endpoint page's Containers tab tells "has none" from "does not report
// them", shows only its own endpoint's, and is refused to a role whose
// content sets leave the sensor out, as the page's other tabs are.
func TestContainersOfOneEndpoint(t *testing.T) {
	s, st, agent := threatRemediationFixture(t, "1.8.0")
	get := func(u *store.User, agentID string) (int, containersResponse) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/containers?agent_id="+agentID, nil)
		w := httptest.NewRecorder()
		s.handleContainers(w, r.WithContext(auth.WithUser(r.Context(), u)))
		var resp containersResponse
		if w.Code == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
		}
		return w.Code, resp
	}
	admin := &store.User{ID: idgen.New("usr-"), IsAdmin: true, Active: true}
	at := time.Now().UTC().Truncate(time.Second)

	if code, resp := get(admin, agent); code != http.StatusOK || resp.Reporting != 0 || len(resp.Containers) != 0 {
		t.Errorf("never reported: %d %+v", code, resp)
	}
	putSnapshot(t, st, agent, proto.SensorContainers, at, []proto.ContainerInfo{})
	if _, resp := get(admin, agent); resp.Reporting != 1 || resp.Containers == nil || len(resp.Containers) != 0 {
		t.Errorf("reported none: %+v", resp)
	}
	putSnapshot(t, st, agent, proto.SensorContainers, at, []proto.ContainerInfo{{Name: "web", Image: "nginx:1.27", Update: "update_available"}})
	if _, resp := get(admin, agent); resp.Reporting != 1 || len(resp.Containers) != 1 || resp.Containers[0].AgentID != agent || resp.Containers[0].Name != "web" {
		t.Errorf("one container: %+v", resp)
	}
	if _, resp := get(admin, "agt-other"); len(resp.Containers) != 0 || resp.Reporting != 0 {
		t.Errorf("another endpoint: %+v", resp)
	}
	if code, _ := get(sensorsOnlyUser(t, st, "installed_apps"), agent); code != http.StatusForbidden {
		t.Errorf("a role without the containers sensor: %d, want 403", code)
	}
	if code, resp := get(sensorsOnlyUser(t, st, "containers"), agent); code != http.StatusOK || len(resp.Containers) != 1 {
		t.Errorf("a role with the containers sensor: %d %+v", code, resp)
	}
}

func TestFullDiskAccessState(t *testing.T) {
	for _, c := range []struct{ name, data, want string }{
		{"granted", `[{"full_disk_access": true}]`, fdaGranted},
		{"missing", `[{"limitations": ["no systemd", "The agent lacks Full Disk Access"]}]`, fdaMissing},
		{"an older agent's bare object", `{"limitations": ["Full Disk Access is not granted"]}`, fdaMissing},
		{"an agent that does not measure it", `[{"user": "root", "is_admin": true}]`, fdaNotReported},
		{"an empty list", `[]`, fdaNotReported},
		{"unreadable", `"?"`, fdaNotReported},
	} {
		if got, _ := fullDiskAccessState([]byte(c.data)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// Every managed Mac is listed, one that never reported included; other
// systems and retired Macs are not.
func TestFullDiskAccessAcrossTheFleet(t *testing.T) {
	s, st, linux := threatRemediationFixture(t, "1.8.0")
	ctx := context.Background()
	mac := func(name string) string {
		t.Helper()
		id := idgen.New("agt-")
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: id, Hostname: name, OS: "darwin", Arch: "arm64"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		return id
	}
	at := time.Now().UTC().Truncate(time.Second)
	missing, granted, silent, retired := mac("mac-b"), mac("mac-a"), mac("mac-c"), mac("mac-d")
	lacks := []proto.PrivilegeInfo{{Limitations: []string{"other", "no Full Disk Access"}, Remedy: []string{"n/a", "push the profile"}, MDMEnrolled: true}}
	for _, id := range []string{missing, retired, linux} {
		putSnapshot(t, st, id, proto.SensorPrivileges, at, lacks)
	}
	putSnapshot(t, st, granted, proto.SensorPrivileges, at, []proto.PrivilegeInfo{{FullDiskAccess: true}})
	if err := st.SetAgentManaged(ctx, retired, false, "test"); err != nil {
		t.Fatal(err)
	}

	get := func(u *store.User) (int, map[string]fullDiskAccessMac, []string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/clients/full-disk-access", nil)
		w := httptest.NewRecorder()
		s.handleFullDiskAccess(w, r.WithContext(auth.WithUser(r.Context(), u)))
		var resp fullDiskAccessResponse
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		if n := resp.Missing + resp.NotReported + resp.Granted; n != len(resp.Macs) {
			t.Errorf("counts add up to %d for %d Macs", n, len(resp.Macs))
		}
		byID, order := map[string]fullDiskAccessMac{}, []string{}
		for _, m := range resp.Macs {
			byID[m.AgentID] = m
			// The database may hold other tests' Macs.
			if m.AgentID == missing || m.AgentID == granted || m.AgentID == silent {
				order = append(order, m.AgentID)
			}
		}
		return w.Code, byID, order
	}
	_, macs, order := get(&store.User{ID: "u", IsAdmin: true, Active: true})
	if len(order) != 3 || order[0] != missing || order[1] != silent || order[2] != granted {
		t.Errorf("order %v, want missing, not reported, granted", order)
	}
	if m := macs[missing]; m.State != fdaMissing || m.Remedy != "push the profile" || m.MDMEnrolled == nil || !*m.MDMEnrolled || m.CollectedAt == nil {
		t.Errorf("missing: %+v", m)
	}
	if m := macs[silent]; m.State != fdaNotReported || m.CollectedAt != nil || m.MDMEnrolled != nil {
		t.Errorf("never reported: %+v", m)
	}
	for _, id := range []string{linux, retired} {
		if _, ok := macs[id]; ok {
			t.Errorf("%s should not be listed", id)
		}
	}
	if code, _, _ := get(sensorsOnlyUser(t, st, "containers")); code != http.StatusForbidden {
		t.Errorf("a role without the privileges sensor: %d, want 403", code)
	}
}
