package server

import (
	"context"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// sql runs a statement on the test database.
func (f *leftOutFixture) sql(q string, args ...any) {
	f.t.Helper()
	conn, err := pgx.Connect(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}

// away makes one table unreadable for the rest of the test.
func (f *leftOutFixture) away(table string) {
	f.t.Helper()
	f.sql(`ALTER TABLE ` + table + ` RENAME TO ` + table + `_away`)
	f.t.Cleanup(func() { f.sql(`ALTER TABLE ` + table + `_away RENAME TO ` + table) })
}

// A console page left open on a record somebody deleted brought it back.
func TestUpdateOfADeletedRecordMakesNone(t *testing.T) {
	f := newLeftOutFixture(t)
	for _, pattern := range slices.Sorted(maps.Keys(bodyExamples)) {
		method, path, _ := strings.Cut(pattern, " ")
		if method != "PUT" || !strings.Contains(path, "{id}") {
			continue
		}
		rec := f.call(f.root, method, strings.ReplaceAll(path, "{id}", "gone-"+f.tag), bodyExamples[pattern])
		if rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("%s of an ID that is not there: %d %s", pattern, rec.Code, rec.Body)
		}
	}
	for _, path := range []string{"/api/groups/", "/api/hunt/iocs/", "/api/hunt/signals/", "/api/reports/", "/api/software/", "/api/sensors/custom/", "/api/admin/oidc-providers/"} {
		if rec := f.call(f.root, "PUT", path+"gone-"+f.tag, bodyExamples["PUT "+path+"{id}"]); rec.Code != http.StatusNotFound {
			t.Errorf("PUT %s: %d %s, want 404", path, rec.Code, rec.Body)
		}
	}
}
