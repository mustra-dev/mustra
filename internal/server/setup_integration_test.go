package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A database that fails in the middle of first-run setup must not leave a
// deployment that is taken and has no account to sign in with.
func TestSetupCanBeTriedAgainAfterAFailure(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_SETUP_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_SETUP_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	exec := func(sql string) {
		t.Helper()
		if _, err := c.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := st.CountUsers(ctx); err != nil || n != 0 {
		t.Fatalf("the test needs a database without users: %d %v", n, err)
	}
	defer exec(`DELETE FROM users WHERE username = 'first'`)
	defer exec(`DELETE FROM settings WHERE key IN ('` + settingSetupCompleted + `', '` + settingBackdoorUsername + `', '` + settingBackdoorPasswordHash + `')`)

	s := &Server{logger: slog.New(slog.DiscardHandler), store: st, live: &liveConfig{}, syslog: &syslogSink{}}
	s.setupToken.Store("token")
	submit := func(password string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(setupRequest{Username: "first", Password: password, Confirm: password, AcceptTerms: true, Token: "token"})
		w := httptest.NewRecorder()
		s.handleSetupSubmit(w, httptest.NewRequest("POST", "/setup", strings.NewReader(string(body))))
		return w.Code, w.Body.String()
	}
	const password = "correct horse battery"

	if code, answer := submit(strings.Repeat("ä", 40)); code != 400 || !strings.Contains(answer, "shorter") {
		t.Errorf("a password that is too long: %d %s", code, answer)
	}
	exec(`CREATE FUNCTION setup_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'disk full'; END $$`)
	defer exec(`DROP FUNCTION setup_test_fail`)
	exec(`CREATE TRIGGER setup_test BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION setup_test_fail()`)
	code, answer := submit(password)
	exec(`DROP TRIGGER setup_test ON users`)
	if code != 500 {
		t.Errorf("a failing database: %d %s", code, answer)
	}

	if code, answer := submit(password); code != 200 {
		t.Fatalf("the second try: %d %s", code, answer)
	}
	u, err := st.GetUserByUsername(ctx, "first")
	if err != nil || u == nil || !u.IsAdmin || !auth.VerifyPassword(u.PasswordHash, password) {
		t.Fatalf("the first administrator is %+v (%v)", u, err)
	}
	if code, _ := submit(password); code != 409 {
		t.Errorf("a third try: %d", code)
	}
}
