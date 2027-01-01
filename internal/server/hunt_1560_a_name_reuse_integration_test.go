package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

// What a deleted account left behind says by name whose it is. Whoever got
// the name next owned it: private dashboards, schedules that ran again, and
// approved requests that ran as them.
func TestANewAccountDoesNotInheritADeletedOnes(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	token := strings.Repeat("t", scim.MinTokenLen)
	scimSend := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		scim.New(f.st, token, slog.New(slog.DiscardHandler)).Routes().ServeHTTP(rec, req)
		return rec
	}
	byName := func(name string) (*store.User, error) { return f.st.GetUserByUsername(ctx, name) }

	for how, create := range map[string]func(name string) (*store.User, error){
		"local": func(name string) (*store.User, error) {
			return f.st.CreateLocalUser(ctx, idgen.New("usr-"), name, "", "")
		},
		"sso": func(name string) (*store.User, error) {
			return f.st.CreateOIDCUser(ctx, idgen.New("usr-"), name, "", "")
		},
		"scim": func(name string) (*store.User, error) {
			scimSend("POST", "/Users", `{"userName":"`+name+`","active":true}`)
			return byName(name)
		},
		"scim rename": func(name string) (*store.User, error) {
			u, err := f.st.CreateSCIMUser(ctx, idgen.New("usr-"), "", idgen.New("before-"), "", "", true)
			if err != nil {
				return nil, err
			}
			scimSend("PUT", "/Users/"+u.ID, `{"userName":"`+name+`","active":true}`)
			return byName(name)
		},
		"break-glass at start": func(name string) (*store.User, error) { return f.st.UpsertLocalAdmin(ctx, name, "x") },
		"break-glass rename": func(name string) (*store.User, error) {
			from := idgen.New("bg-")
			if _, err := f.st.UpsertLocalAdmin(ctx, from, "x"); err != nil {
				return nil, err
			}
			key := idgen.New("test.")
			defer func() { _, _ = conn.Exec(ctx, `DELETE FROM settings WHERE key = $1`, key) }()
			return f.st.RenameLocalAdmin(ctx, from, name, "x", key, "test")
		},
	} {
		t.Run(how, func(t *testing.T) {
			name := idgen.New("reuse-")
			first, err := f.st.CreateLocalUser(ctx, idgen.New("usr-"), name, "", "")
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`INSERT INTO dashboards (id, name, created_by) VALUES ($1, $1, $1)`,
				`INSERT INTO saved_questions (id, name, created_by) VALUES ($1, $1, $1)`,
				`INSERT INTO patch_schedules (id, name, kind, created_by) VALUES ($1, $1, 'weekly', $1)`,
				`INSERT INTO yara_schedules (id, name, kind, created_by) VALUES ($1, $1, 'weekly', $1)`,
			} {
				if _, err := conn.Exec(ctx, q, name); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() {
				for _, table := range []string{"dashboards", "saved_questions", "patch_schedules", "yara_schedules"} {
					_, _ = conn.Exec(context.Background(), `DELETE FROM `+table+` WHERE id = $1`, name)
				}
			})
			// As long as the account is there, nothing is taken from it.
			if _, err := f.st.UpsertLocalAdmin(ctx, name, "x"); err != nil {
				t.Fatal(err)
			}
			if d, err := f.st.GetDashboard(ctx, name); err != nil || d.CreatedBy != name {
				t.Fatalf("taken from a living account: %+v %v", d, err)
			}
			if err := f.st.DeleteUser(ctx, first.ID); err != nil {
				t.Fatal(err)
			}
			u, err := create(name)
			if err != nil || u == nil || u.Username != name || u.ID == first.ID {
				t.Fatalf("no new account: %+v %v", u, err)
			}
			t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), u.ID) })

			for _, q := range []string{
				`SELECT created_by FROM dashboards WHERE id = $1`, `SELECT created_by FROM saved_questions WHERE id = $1`,
				`SELECT created_by FROM patch_schedules WHERE id = $1`, `SELECT created_by FROM yara_schedules WHERE id = $1`,
			} {
				var owner string
				if err := conn.QueryRow(ctx, q, name).Scan(&owner); err != nil || owner != name+" (deleted)" {
					t.Errorf("%s: %q %v", q, owner, err)
				}
			}
			// The new account holds no role at all, and patched with it.
			var owner string
			_ = conn.QueryRow(ctx, `SELECT created_by FROM patch_schedules WHERE id = $1`, name).Scan(&owner)
			if _, held := s.narrowPatchScheduleTargets(ctx, store.PatchSchedule{ID: name, Name: name, CreatedBy: owner}, nil); !held {
				t.Error("the schedule runs as the new account")
			}
			var detail struct {
				Owner   string           `json:"now_owned_by"`
				Records map[string]int64 `json:"records"`
			}
			events, err := f.st.ListAuditEvents(ctx, "users.name_reused", "", "", 50)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range events {
				if e.Target == name {
					_ = json.Unmarshal([]byte(e.Detail), &detail)
				}
			}
			if detail.Owner != name+" (deleted)" || detail.Records["dashboards"] != 1 || detail.Records["yara_schedules"] != 1 {
				t.Errorf("the audit log says %+v", detail)
			}
		})
	}
}

// The name for what is left behind must not be somebody's either.
func TestADeletedOwnersNameIsNobodys(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	name := idgen.New("taken-")
	if _, err := conn.Exec(ctx, `INSERT INTO users (id, username) VALUES ($1, $1 || ' (deleted)')`, name); err != nil {
		t.Fatal(err)
	}
	if err := f.st.UpsertDashboard(ctx, store.Dashboard{ID: name, Name: name, Panels: []byte("[]"), CreatedBy: name}); err != nil {
		t.Fatal(err)
	}
	u, err := f.st.CreateLocalUser(ctx, idgen.New("usr-"), name, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.st.DeleteUser(context.Background(), name)
		_ = f.st.DeleteUser(context.Background(), u.ID)
		_ = f.st.DeleteDashboard(context.Background(), name)
	})
	if d, err := f.st.GetDashboard(ctx, name); err != nil || d.CreatedBy != name+" (2) (deleted)" {
		t.Errorf("%+v %v", d, err)
	}
}

func TestReservedUsernamesAreRefused(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	admin, _ := f.person(nil, "users.manage")
	token := strings.Repeat("t", scim.MinTokenLen)
	h := scim.New(f.st, token, slog.New(slog.DiscardHandler)).Routes()
	u, err := f.st.CreateSCIMUser(ctx, idgen.New("usr-"), "", idgen.New("plain-"), "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), u.ID) })
	for _, name := range []string{"token:ci", "trigger:finding", "alice (deleted)"} {
		body := `{"username":"` + name + `","password":"a-long-enough-password"}`
		if rec := serveGated(s, "POST /api/admin/users", "POST", "/", body, admin, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s by hand: %d %s", name, rec.Code, rec.Body)
		}
		for method, path := range map[string]string{"POST": "/Users", "PUT": "/Users/" + u.ID} {
			req := httptest.NewRequest(method, path, strings.NewReader(`{"userName":"`+name+`","active":true}`))
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalidValue") {
				t.Errorf("%s over SCIM %s: %d %s", name, method, rec.Code, rec.Body)
			}
		}
		if got, err := f.st.GetUserByUsername(ctx, name); err != nil || got != nil {
			t.Errorf("%s exists: %+v %v", name, got, err)
		}
	}
}

// A request is replayed for the account that made it, not for the one that
// has its name by the time somebody approves.
func TestAnApprovedRequestDoesNotRunAsANamesake(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	u, _ := f.person(nil, "deploy.manage", "fleet.read")
	for id, gone := range map[string]bool{"usr-somebody-else": true, u.ID: false} {
		body, _ := json.Marshal(parkedRequest{Handler: "playbooks.run", Body: json.RawMessage(`{}`), PathValues: map[string]string{"id": "pb-none"}})
		until := time.Now().Add(time.Hour)
		req := store.ApprovalRequest{ID: idgen.New("apr-"), Module: "deploy", Summary: "namesake", Method: "POST", Path: "/api/playbooks/pb-none/run",
			Body: body, RequestedBy: u.Username, RequesterID: id, ExpiresAt: &until}
		if err := f.st.CreateApprovalRequest(ctx, req); err != nil {
			t.Fatal(err)
		}
		s.runApproved(ctx, req)
		got, err := f.st.GetApprovalRequest(ctx, req.ID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got.Outcome, "requester no longer exists") != gone {
			t.Errorf("asked by %s: %s: %s", id, got.State, got.Outcome)
		}
	}
}
