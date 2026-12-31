package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// One failed read of Intune must not take away what the last good one said:
// Restart via Intune and the compliance state would be gone from every
// endpoint until the next sync, an hour later.
func TestEntraSyncKeepsIntuneDataWhenIntuneCannotBeRead(t *testing.T) {
	s, st, _ := rolloutFixture(t)
	ctx := context.Background()
	const laptop, tablet = "aaaaaaaa-0000-0000-0000-000000000001", "aaaaaaaa-0000-0000-0000-000000000002"
	mode := "ok"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
		case r.URL.Path == "/v1.0/devices":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{
				{"deviceId": laptop, "displayName": "LAPTOP-1", "operatingSystem": "Windows"},
				{"deviceId": tablet, "displayName": "TABLET-1", "operatingSystem": "Windows"}}})
		case r.URL.Query().Get("page") == "2" && mode == "second page fails", mode == "fails":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			page := map[string]any{"value": []map[string]any{
				{"id": "intune-1", "azureADDeviceId": laptop, "deviceName": "LAPTOP-1", "complianceState": map[bool]string{true: "compliant", false: "noncompliant"}[mode == "ok"], "userPrincipalName": "alice@corp.example", "serialNumber": "SN1"}}}
			if r.URL.Query().Get("page") == "2" {
				page = map[string]any{"value": []map[string]any{
					{"id": "intune-2", "azureADDeviceId": tablet, "deviceName": "TABLET-1", "complianceState": "compliant"},
					{"id": "intune-3", "azureADDeviceId": "", "deviceName": "PHONE-1", "complianceState": "compliant"}}}
			} else {
				page["@odata.nextLink"] = srv.URL + "/v1.0/deviceManagement/managedDevices?page=2"
			}
			_ = json.NewEncoder(w).Encode(page)
		}
	}))
	defer srv.Close()
	s.entraOverride = func(tenant, client, secret string) *graphClient {
		g := newGraphClient(tenant, client, secret)
		g.loginBase, g.graphBase = srv.URL, srv.URL
		return g
	}
	secret, err := s.sealSetting(settingEntraSecret, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	set := func(k, v string) {
		t.Helper()
		if err := st.SetSetting(ctx, k, v, "test"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, k := range []string{settingEntraTenant, settingEntraClient, settingEntraSecret, settingEntraLastErr, settingEntraLastSync, settingEntraSyncedTenant} {
			set(k, "")
		}
		_ = st.ReplaceEntraDevices(ctx, nil)
	})
	set(settingEntraTenant, "tenant-1")
	set(settingEntraClient, "client")
	set(settingEntraSecret, secret)
	sync := func(m string) map[string]store.EntraDevice {
		t.Helper()
		mode = m
		if _, err := s.syncEntra(ctx); err != nil {
			t.Fatal(err)
		}
		list, err := st.ListEntraDevices(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]store.EntraDevice{}
		for _, d := range list {
			out[d.Key] = d
		}
		return out
	}
	if got := sync("ok"); len(got) != 3 || got[laptop].IntuneID != "intune-1" {
		t.Fatalf("a good sync: %+v", got)
	}

	got := sync("fails")
	if d := got[laptop]; d.IntuneID != "intune-1" || d.ComplianceState != "compliant" || d.UserUPN != "alice@corp.example" || d.Serial != "SN1" {
		t.Errorf("a failed Intune read wiped the laptop's Intune data: %+v", d)
	}
	if got["intune:intune-3"].Name != "PHONE-1" || len(got) != 3 {
		t.Errorf("a failed Intune read dropped the device only Intune knows: %+v", got)
	}
	if last, _ := st.GetSetting(ctx, settingEntraLastErr); !strings.HasPrefix(last, "Intune: ") {
		t.Errorf("the failure must still be shown: %q", last)
	}

	// What was read before it failed is newer than what is stored.
	got = sync("second page fails")
	if got[laptop].ComplianceState != "noncompliant" || got[tablet].IntuneID != "intune-2" || len(got) != 3 {
		t.Errorf("a read that failed halfway: %+v", got)
	}

	// Another tenant's devices have nothing to do with these.
	set(settingEntraTenant, "tenant-2")
	if got = sync("fails"); got[laptop].IntuneID != "" || len(got) != 2 {
		t.Errorf("the old tenant's Intune data was carried into the new one: %+v", got)
	}
}
