package server

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

func identityFixture(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	st, err := store.Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	v, err := vault.New(st, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return &Server{logger: slog.New(slog.DiscardHandler), store: st, vault: v, live: &liveConfig{}, syslog: &syslogSink{}}, st
}

// The settings a single provider was migrated from stay behind. They must
// not bring it back once an administrator has deleted it.
func TestDeletedLegacySSOProviderStaysDeleted(t *testing.T) {
	s, st := identityFixture(t)
	ctx := context.Background()
	if n, err := st.CountOIDCProviders(ctx); err != nil || n != 0 {
		t.Skipf("%d providers in this database already (%v)", n, err)
	}
	legacy := map[string]string{settingOIDCIssuerURL: "https://sso.example/realms/x", settingOIDCClientID: "c",
		settingOIDCClientSecret: "s", settingOIDCRedirectURL: "https://console.example/auth/callback"}
	t.Cleanup(func() {
		_ = st.DeleteOIDCProvider(context.Background(), "sso")
		_ = st.SetSetting(context.Background(), settingOIDCLegacyMigrated, "", "t")
	})
	start := func() int {
		t.Helper()
		settings := map[string]string{}
		all, err := st.GetAllSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range all {
			settings[k] = v
		}
		for k, v := range legacy {
			settings[k] = v
		}
		if err := s.migrateLegacyOIDCConfig(ctx, settings); err != nil {
			t.Fatal(err)
		}
		n, err := st.CountOIDCProviders(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := start(); n != 1 {
		t.Fatalf("the first start migrated %d providers", n)
	}
	// Migrated by an earlier release, which left no mark.
	if err := st.SetSetting(ctx, settingOIDCLegacyMigrated, "", "t"); err != nil {
		t.Fatal(err)
	}
	if n := start(); n != 1 {
		t.Fatalf("%d providers after another start", n)
	}
	if err := st.DeleteOIDCProvider(ctx, "sso"); err != nil {
		t.Fatal(err)
	}
	if n := start(); n != 0 {
		t.Error("the deleted provider is back after a restart")
	}
}

// Somebody who followed a link and mistyped a password or a code still ends
// up on the page the link was for.
func TestFailedSignInKeepsWhereItWasGoing(t *testing.T) {
	s, st := identityFixture(t)
	ctx := context.Background()
	a := auth.New(ctx, st, nil, false, slog.New(slog.DiscardHandler))
	s.auth = a
	s.wireMFA()
	name := idgen.New("signin-")
	hash, err := auth.HashPassword("right-password")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateLocalUser(ctx, idgen.New("usr-"), name, hash, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), u.ID) })
	const page = "/endpoint/agt-1?tab=software&x=1"
	post := func(path string, form url.Values, cookie string) *url.URL {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		rec := httptest.NewRecorder()
		if path == "/login/code" {
			a.HandleMFALogin(rec, r)
		} else {
			a.HandleLocalLogin(rec, r)
		}
		to, err := url.Parse(rec.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return to
	}
	form := func(password, next string) url.Values {
		return url.Values{"username": {name}, "password": {password}, "next": {next}}
	}
	if to := post("/login/local", form("wrong", page), ""); to.Path != "/login" || to.Query().Get("next") != page || to.Query().Get("error") == "" {
		t.Errorf("a wrong password leads to %s", to)
	}
	if to := post("/login/local", form("wrong", "https://evil.example/"), ""); to.Query().Has("next") {
		t.Errorf("another site was carried along: %s", to)
	}
	if to := post("/login/code", url.Values{"code": {"1"}, "next": {page}}, ""); to.Path != "/login" || to.Query().Get("next") != page {
		t.Errorf("an expired code step leads to %s", to)
	}
	if to := post("/login/local", form("right-password", page), ""); to.String() != page {
		t.Errorf("signing in leads to %s", to)
	}
	// The code step hands it to its form.
	rec := httptest.NewRecorder()
	s.renderLogin(rec, httptest.NewRequest("GET", "/login", nil), loginPageData{Next: page, MFA: &loginMFAView{}})
	if !strings.Contains(rec.Body.String(), `name="next" value="/endpoint/agt-1?tab=software&amp;x=1"`) {
		t.Error("the code form does not carry the page")
	}
}

// A role limited to some content is never listed as unlimited.
func TestRolesListSaysWhenContentSetsCannotBeRead(t *testing.T) {
	s, st := identityFixture(t)
	ctx := context.Background()
	role, err := st.CreateRole(ctx, idgen.New("role-"), idgen.New("limited-"), "", []string{auth.PermDeployManage}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteRole(context.Background(), role.ID) })
	list := func() int {
		rec := httptest.NewRecorder()
		s.handleListRoles(rec, httptest.NewRequest("GET", "/", nil))
		return rec.Code
	}
	if code := list(); code != 200 {
		t.Fatalf("roles answered %d", code)
	}
	conn, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, err := conn.Exec(ctx, `ALTER TABLE role_content_sets RENAME TO role_content_sets_away`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := conn.Exec(context.Background(), `ALTER TABLE role_content_sets_away RENAME TO role_content_sets`); err != nil {
			t.Error(err)
		}
	}()
	if code := list(); code != 500 {
		t.Errorf("roles answered %d without their content sets", code)
	}
}
