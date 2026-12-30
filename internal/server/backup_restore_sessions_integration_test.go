package server

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A session signed out after the backup was taken must not work again once it
// is restored. The rest of the postamble runs with it, on a database without
// the tables too, as an external dump may leave one.
func TestRestoreEndsTheSessionsItBroughtBack(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	// Its own database: other tests have sessions.
	name := "signout_" + strings.ReplaceAll(idgen.New(""), "-", "")[:16]
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		admin.Close(ctx)
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	db, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(ctx) })

	pre, post, cleanup, err := restoreWrapperFiles()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	restore := func() {
		t.Helper()
		sql := "BEGIN;\n"
		for _, f := range []string{pre, post} {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			sql += string(raw)
		}
		if _, err := db.Exec(ctx, sql+"COMMIT;"); err != nil {
			t.Fatal(err)
		}
	}
	restore() // no tables yet

	st, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if _, err := db.Exec(ctx, `INSERT INTO public.users (id, username) VALUES ('u1', 'ann');
INSERT INTO public.sessions (token, user_id, expires_at, hashed) VALUES ('h1', 'u1', now() + interval '1 day', true);
INSERT INTO public.login_challenges (token_hash, user_id, purpose, expires_at) VALUES ('c1', 'u1', 'totp', now() + interval '1 day')`); err != nil {
		t.Fatal(err)
	}
	if who, err := st.GetSessionUser(ctx, "h1", time.Hour); err != nil || who == nil {
		t.Fatalf("the session does not work to begin with: %v %v", who, err)
	}
	restore()
	if who, err := st.GetSessionUser(ctx, "h1", time.Hour); err != nil || who != nil {
		t.Errorf("a session from the backup still works: %v %v", who, err)
	}
	var left int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM public.login_challenges`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d half-finished sign-ins came back: %v", left, err)
	}
	if v, err := st.GetSetting(ctx, store.SettingRestored); err != nil || v == "" {
		t.Errorf("the restore was not marked: %q %v", v, err)
	}
}
