package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// A refused save changes nothing: the new tenant used to be stored before
// the client ID was looked at.
func TestARefusedEntraSaveStoresNothing(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermIntegrationsManage, auth.PermSettingsManage)
	const old, other = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	keys := []string{settingEntraTenant, settingEntraClient}
	for _, k := range keys {
		if err := f.st.SetSetting(ctx, k, old, "test"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), k, "", "test") })
	}
	for _, c := range []struct {
		body, want string
		code       int
	}{
		{`{"tenant_id":"` + other + `","client_id":"not a guid"}`, old, 400},
		{`{"tenant_id":"` + other + `","client_id":"` + other + `"}`, other, 200},
	} {
		if rec := serveGated(s, "POST /api/admin/entra", "POST", "/", c.body, who, nil); rec.Code != c.code {
			t.Fatalf("%s: %d %s", c.body, rec.Code, rec.Body)
		}
		for _, k := range keys {
			if v, _ := f.st.GetSetting(ctx, k); v != c.want {
				t.Errorf("%s: %s is %q, want %q", c.body, k, v, c.want)
			}
		}
	}
}
