package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Limits are told to people in characters. Counted in bytes, a name in Greek
// or Japanese was refused at half or a third of them.
func TestNamesAreLimitedInCharacters(t *testing.T) {
	image := func(n int) error {
		im := store.ProvisioningImage{Name: strings.Repeat("機", n)}
		return validateImage(&im)
	}
	const tooLong = "an image needs a name of at most 120 characters"
	if err := image(120); err != nil && err.Error() == tooLong {
		t.Error("an image name of 120 characters is refused")
	}
	if err := image(121); err == nil || err.Error() != tooLong {
		t.Errorf("an image name of 121 characters: %v", err)
	}
}

func TestLabelsAreLimitedInCharacters(t *testing.T) {
	f := newMCPFixture(t)
	const mac = "00:1b:21:78:00:01"
	mdmTestExec(t, `INSERT INTO network_devices (mac, ip) VALUES ($1, '198.51.100.9') ON CONFLICT DO NOTHING`, mac)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM network_devices WHERE mac = $1`, mac) })
	for n, want := range map[int]int{120: http.StatusOK, 121: http.StatusBadRequest} {
		r := httptest.NewRequest("PUT", "/api/discover/devices/"+mac, strings.NewReader(`{"label":"`+strings.Repeat("ώ", n)+`"}`))
		r = r.WithContext(auth.WithUser(r.Context(), f.requester))
		r.SetPathValue("mac", mac)
		w := httptest.NewRecorder()
		if f.s.handleUpdateNetworkDevice(w, r); (w.Code < 300) != (want < 300) {
			t.Errorf("a label of %d characters: %d %s", n, w.Code, w.Body)
		}
	}
}
