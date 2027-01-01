package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A link to enroll is spent by the profile it hands out, and by nothing else:
// not by a chat program looking at the link, nor by a server that could not
// make the profile.
func TestMDMEnrollLinkIsSpentByAProfileOnly(t *testing.T) {
	ts := newMDMTestServer(t)
	path := "/mdm/enroll/" + ts.mintToken(t, 1)
	ask := func(method, path string) int {
		t.Helper()
		return ts.do(httptest.NewRequest(method, path, nil)).Code
	}
	if code := ask(http.MethodHead, path); code != http.StatusOK {
		t.Errorf("HEAD: %d", code)
	}
	if code := ask(http.MethodHead, "/mdm/enroll/mdm_nope"); code != http.StatusNotFound {
		t.Errorf("HEAD of an unknown link: %d", code)
	}

	mdmTestExec(t, `UPDATE mdm_config SET organization = ca_key_sealed, ca_key_sealed = 'vault:bm90IHNlYWxlZCBieSB0aGlzIGtleQ=='`)
	if code := ask(http.MethodGet, path); code != http.StatusServiceUnavailable {
		t.Errorf("without a readable CA key: %d", code)
	}
	mdmTestExec(t, `UPDATE mdm_config SET ca_key_sealed = organization, organization = 'Test Org'`)

	// The identity cannot be recorded.
	mdmTestExec(t, `ALTER TABLE mdm_identities ADD CONSTRAINT test_no_identity CHECK (base_url <> 'https://console.example.com') NOT VALID`)
	code := ask(http.MethodGet, path)
	mdmTestExec(t, `ALTER TABLE mdm_identities DROP CONSTRAINT test_no_identity`)
	if code != http.StatusServiceUnavailable {
		t.Errorf("without a recorded identity: %d", code)
	}

	if code := ask(http.MethodGet, path); code != http.StatusOK {
		t.Errorf("the link is spent before it gave a profile: %d", code)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if code := ask(method, path); code != http.StatusNotFound {
			t.Errorf("%s of a spent link: %d", method, code)
		}
	}
}
