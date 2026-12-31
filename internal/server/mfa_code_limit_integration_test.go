package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// A stolen session could try every six-digit code against the routes that
// replace the recovery codes and turn two-step sign-in off.
func TestSecondFactorCannotBeGuessedWhileSignedIn(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	s.wireMFA()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermFleetRead)
	other, _ := f.person(nil, auth.PermFleetRead)
	recovery := map[string]string{}
	for _, id := range []string{who.ID, other.ID} {
		if _, err := s.auth.BeginTOTPSetup(ctx, id); err != nil {
			t.Fatal(err)
		}
		codes, hashes := auth.NewRecoveryCodes(2)
		if err := f.st.EnableTOTP(ctx, id, time.Now().Unix()/30, hashes); err != nil {
			t.Fatal(err)
		}
		recovery[id] = codes[0]
	}
	try := func(pattern, userID, code string) *httptest.ResponseRecorder {
		u := who
		if userID == other.ID {
			u = other
		}
		return serveGated(s, pattern, "POST", "/", `{"code": "`+code+`"}`, u, nil)
	}
	const disable, replace = "POST /api/me/mfa/disable", "POST /api/me/mfa/recovery-codes"
	for i := range 5 {
		if rec := try([]string{disable, replace}[i%2], who.ID, idgen.New("wrong-")); rec.Code != http.StatusBadRequest {
			t.Fatalf("wrong code %d: %d %s", i+1, rec.Code, rec.Body)
		}
	}
	// Even a right one is not looked at now, on either route.
	for _, route := range []string{disable, replace} {
		if rec := try(route, who.ID, recovery[who.ID]); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
			t.Errorf("%s after five wrong codes: %d %s", route, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	if m, err := f.st.GetUserTOTP(ctx, who.ID); err != nil || m == nil || !m.Enabled() {
		t.Errorf("two-step sign-in was turned off: %+v %v", m, err)
	}
	// Nobody else is held up by it.
	if rec := try(disable, other.ID, recovery[other.ID]); rec.Code != http.StatusOK {
		t.Errorf("another account's right code: %d %s", rec.Code, rec.Body)
	}
}
