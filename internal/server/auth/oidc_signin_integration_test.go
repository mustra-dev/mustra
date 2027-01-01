package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// fakeIDP is an identity provider with one account.
type fakeIDP struct {
	*httptest.Server
	key      *rsa.PrivateKey
	nonce    string
	idToken  map[string]any
	userinfo map[string]any // nil answers 500
	asked    int
	hang     atomic.Int32 // discovery requests to leave unanswered
}

func newFakeIDP(t *testing.T) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIDP{key: key}
	answer := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if p.hang.Add(-1) >= 0 {
			<-r.Context().Done()
			return
		}
		answer(w, map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/auth", "token_endpoint": p.URL + "/token",
			"jwks_uri": p.URL + "/keys", "userinfo_endpoint": p.URL + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		answer(w, map[string]any{"keys": []any{map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		claims := map[string]any{"iss": p.URL, "aud": "mustra", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": p.nonce}
		for k, v := range p.idToken {
			claims[k] = v
		}
		body, _ := json.Marshal(claims)
		signed := b64([]byte(`{"alg":"RS256","kid":"k"}`)) + "." + b64(body)
		sum := sha256.Sum256([]byte(signed))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		answer(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": signed + "." + b64(sig)})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.asked++
		if p.userinfo == nil || r.Header.Get("Authorization") != "Bearer at" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		answer(w, p.userinfo)
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *fakeIDP) config() OIDCConfig {
	return OIDCConfig{ID: "idp", IssuerURL: p.URL, ClientID: "mustra", ClientSecret: "s", RedirectURL: "http://console.example.com/auth/callback/idp"}
}

func waitReady(t *testing.T, a *Auth) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !a.SSOAvailable(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the provider never became ready")
		}
	}
}

// signIn goes through the whole flow and returns the callback's answer.
func (p *fakeIDP) signIn(t *testing.T, a *Auth) *httptest.ResponseRecorder {
	t.Helper()
	start := httptest.NewRequest("GET", "/login/sso/idp", nil)
	start.SetPathValue("provider", "idp")
	rec := httptest.NewRecorder()
	a.HandleSSOLogin(rec, start)
	to, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusFound {
		t.Fatalf("sign-in start: %d %v", rec.Code, err)
	}
	p.nonce = to.Query().Get("nonce")
	back := httptest.NewRequest("GET", "/auth/callback/idp?code=c&state="+url.QueryEscape(to.Query().Get("state")), nil)
	back.SetPathValue("provider", "idp")
	for _, c := range rec.Result().Cookies() {
		back.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	a.HandleSSOCallback(rec, back)
	return rec
}

// A provider that keeps the address, name and groups out of the ID token
// answers them at its userinfo endpoint.
func TestSignInAsksUserinfoForMissingClaims(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	p := newFakeIDP(t)
	a := New(ctx, st, []OIDCConfig{p.config()}, false, slog.New(slog.DiscardHandler))
	policy := OIDCPolicy{AllowedDomains: []string{"example.com"}, AllowedGroups: []string{"admins"}}
	a.SetOIDCPolicySource(func(context.Context) OIDCPolicy { return policy })
	waitReady(t, a)

	var told []SignIn
	a.SetSignInAudit(func(_ context.Context, e SignIn) { told = append(told, e) })

	sub := idgen.New("sub-")
	mail := sub + "@example.com"
	type m = map[string]any
	for _, c := range []struct {
		name           string
		token, info    m
		code           int
		email, display string
		asked          int
	}{
		{"all of it in the ID token", m{"sub": sub, "email": mail, "email_verified": true, "name": "Ann", "preferred_username": sub, "groups": []string{"x"}}, nil, 200, mail, "Ann", 0},
		{"only at userinfo", m{"sub": sub}, m{"sub": sub, "email": "n" + mail, "email_verified": true, "name": "Ann B", "preferred_username": sub}, 200, "n" + mail, "Ann B", 1},
		{"groups only at userinfo", m{"sub": sub, "email": mail, "name": "Ann", "preferred_username": sub}, m{"sub": sub, "groups": []string{"admins"}}, 200, mail, "Ann", 1},
		{"no address anywhere keeps the one known", m{"sub": sub, "groups": []string{"admins"}}, m{"sub": sub}, 200, mail, "Ann", 1},
		{"userinfo fails, the ID token is enough", m{"sub": sub, "groups": []string{"admins"}}, nil, 200, mail, "Ann", 1},
		// Refusals.
		{"userinfo of another account", m{"sub": sub}, m{"sub": "other", "email": mail, "email_verified": true, "groups": []string{"admins"}}, 403, mail, "Ann", 1},
		{"unverified at userinfo", m{"sub": sub}, m{"sub": sub, "email": mail}, 403, mail, "Ann", 1},
		{"verified at userinfo is another address", m{"sub": sub, "email": mail}, m{"sub": sub, "email": "else@example.com", "email_verified": true}, 403, mail, "Ann", 1},
		{"the ID token's groups win", m{"sub": sub, "groups": []string{}}, m{"sub": sub, "groups": []string{"admins"}}, 403, mail, "Ann", 1},
	} {
		p.idToken, p.userinfo, p.asked, told = c.token, c.info, 0, nil
		rec := p.signIn(t, a)
		if rec.Code != c.code || p.asked != c.asked {
			t.Errorf("%s: %d (userinfo asked %d times), want %d (%d)\n%s", c.name, rec.Code, p.asked, c.code, c.asked, rec.Body)
		}
		session := false
		for _, k := range rec.Result().Cookies() {
			session = session || strings.Contains(k.Name, "session")
		}
		if session != (c.code == 200) {
			t.Errorf("%s: session cookie %v", c.name, session)
		}
		if len(told) != 1 || told[0].OK != session || told[0].Provider != "idp" || session != (told[0].Username != "") || session == (told[0].Reason != "") {
			t.Errorf("%s: the audit log is told %+v", c.name, told)
		}
		u, err := st.GetUserByOIDCIdentity(ctx, p.URL, sub)
		if err != nil || u == nil {
			t.Fatalf("%s: %v %v", c.name, u, err)
		}
		if u.Email != c.email || u.DisplayName != c.display {
			t.Errorf("%s: %q %q, want %q %q", c.name, u.Email, u.DisplayName, c.email, c.display)
		}
	}
}

// A provider that takes the connection and never answers is asked again.
func TestDiscoveryGivesUpOnAProviderThatHangs(t *testing.T) {
	was := oidcHTTP.Timeout
	oidcHTTP.Timeout = 200 * time.Millisecond
	p := newFakeIDP(t)
	p.hang.Store(1)
	ctx, cancel := context.WithCancel(t.Context())
	a := New(ctx, nil, []OIDCConfig{p.config()}, false, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { cancel(); oidcHTTP.Timeout = was })
	waitReady(t, a)
}
