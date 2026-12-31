package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// contentPerson may use only the packages named.
func (f *softwareRolloutFixture) contentPerson(packages ...string) *store.User {
	f.t.Helper()
	ctx := context.Background()
	u, err := f.st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("content-"), "", "content test")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteUser(ctx, u.ID) })
	role, err := f.st.CreateRole(ctx, idgen.New("role-"), idgen.New("content-role-"), "", []string{auth.PermDeployManage, auth.PermFleetRead}, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteRole(ctx, role.ID) })
	if err := f.st.AssignUserRole(ctx, u.ID, role.ID); err != nil {
		f.t.Fatal(err)
	}
	set := store.ContentSet{ID: idgen.New("cs-"), Name: idgen.New("set "), Contents: map[string][]string{"packages": packages}, CreatedBy: "test"}
	if err := f.st.UpsertContentSet(ctx, set); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteContentSet(ctx, set.ID) })
	if err := f.st.SetRoleContentSets(ctx, role.ID, []string{set.ID}); err != nil {
		f.t.Fatal(err)
	}
	return u
}

func packageStep(id string) string {
	return `[{"id":"s1","kind":"package","operation":"install","package_id":"` + id + `"}]`
}

// Somebody whose content sets leave a package out could run it with a
// playbook, their own or another's.
func TestPlaybookPackageNeedsItsContentSet(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	mine, other := f.commandPackage(), f.commandPackage()
	who := f.contentPerson(mine)

	save := func(pkg string) (int, string) {
		body := `{"name":"` + idgen.New("content ") + `","steps":` + packageStep(pkg) + `}`
		rec := serveGated(s, "POST /api/playbooks", "POST", "/api/playbooks", body, who, nil)
		var out playbookResponse
		if json.Unmarshal(rec.Body.Bytes(), &out) == nil && out.Playbook != nil {
			t.Cleanup(func() { _ = f.st.DeletePlaybook(ctx, out.Playbook.ID) })
		}
		return rec.Code, rec.Body.String()
	}
	if code, body := save(other); code != http.StatusForbidden {
		t.Errorf("saving with another's package: %d %s", code, body)
	}
	if code, body := save(mine); code != http.StatusOK {
		t.Errorf("saving with their own: %d %s", code, body)
	}

	theirs := f.playbookBy(f.author.Username, "", packageStep(other))
	rec := serveGated(s, "POST /api/playbooks/{id}/run", "POST", "/", "{}", who, map[string]string{"id": theirs.ID})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "content set") {
		t.Errorf("running another's playbook: %d %s", rec.Code, rec.Body)
	}
	if _, _, err := s.launchUnattendedPlaybook(ctx, f.playbookBy(who.Username, "", packageStep(other)), "schedule", who.Username); err == nil || !strings.Contains(err.Error(), "content set") {
		t.Errorf("on a schedule: %v", err)
	}
	if err := s.findingAuthority(ctx, []string{who.Username}, []playbookStep{{Kind: "package", PackageID: other}}, f.ids[0]); err == nil || !strings.Contains(err.Error(), "content set") {
		t.Errorf("from a finding: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := f.broker.counts(); len(n) != 0 {
		t.Errorf("commands were sent: %v", n)
	}
}
