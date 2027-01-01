package server

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/scim"
)

// An identity provider renames somebody: what they made runs as them and is
// found under their name, so it has to follow.
func TestSCIMRenameKeepsWhatThePersonMade(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	token := strings.Repeat("t", scim.MinTokenLen)
	h := scim.New(f.st, token, slog.New(slog.DiscardHandler)).Routes()
	send := func(method, path, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: %d %s, want %d", method, path, rec.Code, rec.Body, want)
		}
	}
	conn, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	n := idgen.New("-")
	before, other := "old"+n, "other"+n
	u, err := f.st.CreateSCIMUser(ctx, idgen.New("usr-"), "ext"+n, before, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), u.ID) })

	owned := []struct{ table, column, insert string }{
		{"dashboards", "created_by", `INSERT INTO dashboards (id, name, created_by) VALUES ($1, $1, $2)`},
		{"saved_questions", "created_by", `INSERT INTO saved_questions (id, name, created_by) VALUES ($1, $1, $2)`},
		{"patch_schedules", "created_by", `INSERT INTO patch_schedules (id, name, kind, created_by) VALUES ($1, $1, 'weekly', $2)`},
		{"reveal_rules", "created_by", `INSERT INTO reveal_rules (id, name, created_by) VALUES ($1, $1, $2)`},
		{"ring_rollouts", "created_by", `INSERT INTO ring_rollouts (id, kind, created_by) VALUES ($1, 'patch', $2)`},
		{"yara_schedules", "created_by", `INSERT INTO yara_schedules (id, name, kind, created_by) VALUES ($1, $1, 'weekly', $2)`},
		{"network_surveys", "created_by", `INSERT INTO network_surveys (id, name, created_by) VALUES ($1, $1, $2)`},
		{"playbooks", "updated_by", `INSERT INTO playbooks (id, name, updated_by) VALUES ($1, $1, $2)`},
		{"enforce_policies", "quarantine_by", `INSERT INTO enforce_policies (id, name, quarantine_by) VALUES ($1, $1, $2)`},
		{"triage_items", "assignee", `INSERT INTO triage_items (id, source, title, assignee) VALUES ($1, 'manual', $1, $2)`},
	}
	for _, o := range owned {
		for _, who := range []string{before, other} {
			if _, err := conn.Exec(ctx, o.insert, o.table+who, who); err != nil {
				t.Fatalf("%s: %v", o.table, err)
			}
		}
		t.Cleanup(func() {
			_, _ = conn.Exec(context.Background(), `DELETE FROM `+o.table+` WHERE id = ANY($1)`, []string{o.table + before, o.table + other})
		})
	}
	holds := func(want string) {
		t.Helper()
		for _, o := range owned {
			for id, want := range map[string]string{o.table + before: want, o.table + other: other} {
				var got string
				if err := conn.QueryRow(ctx, `SELECT `+o.column+` FROM `+o.table+` WHERE id = $1`, id).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("%s.%s of %s = %q, want %q", o.table, o.column, id, got, want)
				}
			}
		}
	}
	send("PATCH", "/Users/"+u.ID, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"married`+n+`"}]}`, 200)
	holds("married" + n)
	send("PUT", "/Users/"+u.ID, `{"userName":"again`+n+`","active":true}`, 200)
	holds("again" + n)

	// A name somebody else has is refused, and nothing moves.
	send("PUT", "/Users/"+u.ID, `{"userName":"`+f.author.Username+`","active":true}`, 409)
	holds("again" + n)
	// A change that leaves the name alone leaves it all alone.
	send("PUT", "/Users/"+u.ID, `{"userName":"again`+n+`","active":false}`, 200)
	holds("again" + n)
}
