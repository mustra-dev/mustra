package server

import (
	"net/http"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// A rename made a new account and left the old one behind, and with it the
// schedules, the second factor and the API tokens: the schedules stopped.
func TestBreakGlassRenameKeepsWhatIsTheirs(t *testing.T) {
	f := settingsFixture(t, settingBackdoorUsername, settingBackdoorPasswordHash)
	first, second := "bga-"+f.tag, "bgb-"+f.tag
	save := func(body string) {
		t.Helper()
		if rec := f.call(f.root, "POST", "/api/admin/settings", body); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
	}
	save(`{"backdoor_username":"` + first + `","backdoor_password":"the-first-password"}`)
	before, err := f.st.GetUserByUsername(f.ctx, first)
	if err != nil || before == nil {
		t.Fatal(before, err)
	}
	id := "db-" + f.tag
	if err := f.st.UpsertDashboard(f.ctx, store.Dashboard{ID: id, Name: id, Panels: []byte("[]"), CreatedBy: first}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteDashboard(f.ctx, id) })
	check := func(name string) {
		t.Helper()
		if u, err := f.st.GetUserByUsername(f.ctx, name); err != nil || u == nil || u.ID != before.ID || !u.Active || !u.IsAdmin {
			t.Errorf("%s is not the same account: %+v %v", name, u, err)
		}
		if d, err := f.st.GetDashboard(f.ctx, id); err != nil || d == nil || d.CreatedBy != name {
			t.Errorf("the dashboard did not follow to %s: %+v %v", name, d, err)
		}
		if got, _ := f.st.GetSetting(f.ctx, settingBackdoorUsername); got != name {
			t.Errorf("the setting says %q, want %q", got, name)
		}
	}
	save(`{"backdoor_username":"` + second + `"}`)
	check(second)
	if u, _ := f.st.GetUserByUsername(f.ctx, first); u != nil {
		t.Errorf("the old name is still an account: %+v", u)
	}

	// An account an older server left behind under the first name gives it up.
	old, err := f.st.UpsertLocalAdmin(f.ctx, first, before.PasswordHash)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteUser(f.ctx, old.ID); _ = f.st.DeleteUser(f.ctx, before.ID) })
	if _, err := f.st.SetUserActive(f.ctx, old.ID, false); err != nil {
		t.Fatal(err)
	}
	save(`{"backdoor_username":"` + first + `"}`)
	check(first)
	if u, err := f.st.GetUserByID(f.ctx, old.ID); err != nil || u == nil || u.Username != second || u.Active {
		t.Errorf("the account left behind: %+v %v", u, err)
	}
}
