package server

import (
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// What a retired endpoint last reported must not keep an alert on the metrics
// firing: nobody can patch it or renew its certificate.
func TestMetricsLeaveOutEndpointsThatAreGone(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	secret := "scrape-" + idgen.New("")
	in := store.Integration{ID: idgen.New("int-"), Kind: "prometheus", Name: "p", Enabled: true, Events: []string{}}
	sealed, err := s.sealSetting("integration/"+in.ID, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SaveIntegration(t.Context(), in, &sealed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(`DELETE FROM integrations WHERE id=$1`, in.ID) })

	cert := f.managedCert("idle", "auto", -time.Hour, 0)
	sensor := "test_" + idgen.New("")
	for _, id := range f.ids[:2] {
		for name, data := range map[string]string{
			"patches": `[{"name":"openssl"},{"name":"curl"}]`, sensor: `{}`,
			"backups": `[{"vmid":101,"name":"` + id + `","covered":true}]`,
		} {
			if err := f.st.UpsertSensorData(t.Context(), id, name, time.Now().Add(-2*time.Hour), []byte(data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.exec(`UPDATE agents SET agent_version=$2 WHERE agent_id = ANY($1)`, f.ids, "v-"+sensor)

	read := func() map[string]string {
		t.Helper()
		r := httptest.NewRequest("GET", "/metrics", nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		s.handleMetrics(w, r)
		if w.Code != 200 {
			t.Fatalf("%d: %s", w.Code, w.Body)
		}
		out := map[string]string{}
		for _, m := range regexp.MustCompile(`(?m)^(mustra_\S+(?:\{.*\})?) (\S+)$`).FindAllStringSubmatch(w.Body.String(), -1) {
			out[m[1]] = m[2]
		}
		return out
	}
	hasCert := func(m map[string]string) bool {
		for k := range m {
			if strings.Contains(k, `id="`+cert+`"`) {
				return true
			}
		}
		return false
	}
	check := func(when string, m map[string]string, versions, endpoints string, withCert bool) {
		t.Helper()
		if got := m[`mustra_agent_versions{version="v-`+sensor+`"}`]; got != versions {
			t.Errorf("%s: %s endpoints with the version, want %s", when, got, versions)
		}
		for _, name := range []string{"reporting", "stale"} {
			if got := m[`mustra_sensor_`+name+`{sensor="`+sensor+`"}`]; got != endpoints {
				t.Errorf("%s: %s endpoints %s, want %s", when, got, name, endpoints)
			}
		}
		if hasCert(m) != withCert {
			t.Errorf("%s: certificate listed = %v", when, !withCert)
		}
	}
	// A laptop that is not in any neighbour table now is known by its card.
	unmanaged := atoiTest(t, read()["mustra_network_devices_unmanaged"])
	card := fmt.Sprintf("a4:86:%02x:%02x:%02x:%02x", rand.IntN(256), rand.IntN(256), rand.IntN(256), rand.IntN(256))
	if err := f.st.UpsertSensorData(t.Context(), f.ids[1], "network", time.Now(), []byte(`[{"name":"wlan0","mac":"`+card+`"}]`)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.ObserveNetworkDevices(t.Context(), []store.NetworkDevice{{MAC: card, IP: "10.86.0.4", SeenBy: []string{}, LastSeen: time.Now().Add(-2 * time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	if got := atoiTest(t, read()["mustra_network_devices_unmanaged"]); got != unmanaged {
		t.Errorf("an endpoint that left an hour ago counts as an unmanaged device: %d, was %d", got, unmanaged)
	}

	before := read()
	check("all there", before, "3", "2", true)

	// Quiet for a few days is a laptop in a bag, and counts.
	f.exec(`UPDATE agents SET managed=false, retired_reason='offline', retired_at=now()-interval '3 days' WHERE agent_id=$1`, f.ids[0])
	check("offline for days", read(), "3", "2", true)

	f.exec(`UPDATE agents SET managed=false, retired_reason='', retired_at=now() WHERE agent_id=$1`, f.ids[0])
	after := read()
	check("retired", after, "2", "1", false)
	for name, less := range map[string]int{"mustra_patches_pending": 2, "mustra_endpoints_with_pending_patches": 1, `mustra_backup_guests{state="never"}`: 1} {
		if atoiTest(t, before[name])-atoiTest(t, after[name]) != less {
			t.Errorf("%s went from %s to %s, want %d less", name, before[name], after[name], less)
		}
	}
}

func atoiTest(t *testing.T, s string) (n int) {
	t.Helper()
	if s == "" {
		t.Fatal("a metric is missing")
	}
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
