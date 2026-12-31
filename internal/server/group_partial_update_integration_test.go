package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// An update that renames a group took its members or its rules away.
func TestUpdatingAGroupKeepsWhatIsLeftOut(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	s := &Server{logger: slog.Default(), store: st, live: &liveConfig{staleAfter: time.Hour}, syslog: &syslogSink{}}
	s.auth = auth.New(ctx, st, nil, false, slog.Default())
	put := func(id, body string) (int, store.ComputerGroup) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, "/api/groups/"+id, strings.NewReader(body))
		r.SetPathValue("id", id)
		r = r.WithContext(auth.WithUser(ctx, &store.User{ID: "usr-admin", Username: "admin", IsAdmin: true, Active: true}))
		w := httptest.NewRecorder()
		s.handleUpsertComputerGroup(w, r)
		var g store.ComputerGroup
		_ = json.Unmarshal(w.Body.Bytes(), &g)
		return w.Code, g
	}
	add := func(g store.ComputerGroup) string {
		t.Helper()
		g.ID = idgen.New("cgrp-")
		if _, err := st.UpsertComputerGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
		return g.ID
	}

	static := add(store.ComputerGroup{Name: "Servers", Description: "racks", Kind: "static", MatchMode: "all", MemberIDs: []string{"agt-1", "agt-2"}})
	code, g := put(static, `{"name":"Racks"}`)
	if code != http.StatusOK || g.Name != "Racks" || g.Kind != "static" || g.Description != "racks" || !slices.Equal(g.MemberIDs, []string{"agt-1", "agt-2"}) {
		t.Errorf("renamed: %d %+v", code, g)
	}
	if code, g = put(static, `{"name":"Racks","description":"","member_ids":[]}`); code != http.StatusOK || len(g.MemberIDs) != 0 || g.Description != "" {
		t.Errorf("emptied on purpose: %d %+v", code, g)
	}

	dynamic := add(store.ComputerGroup{Name: "Linux", Kind: "dynamic", MatchMode: "any", Rules: []groups.Rule{{Field: "os", Op: "equals", Value: "linux"}}})
	if code, g = put(dynamic, `{"name":"All Linux"}`); code != http.StatusOK || g.Kind != "dynamic" || g.MatchMode != "any" || len(g.Rules) != 1 {
		t.Errorf("renamed: %d %+v", code, g)
	}
	if code, _ = put(dynamic, `{"name":"All Linux","rules":[]}`); code != http.StatusBadRequest {
		t.Errorf("a dynamic group without rules: %d", code)
	}
}
