package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestCorrectedChecksReplaceTheBenchmarksRules(t *testing.T) {
	f := newMCPFixture(t)
	author := f.user(auth.PermFleetRead, auth.PermDeployManage)
	patcher := f.user(auth.PermFleetRead, auth.PermPatchesManage)
	id := idgen.New("imported-")
	own := proto.ComplianceCheck{ID: "7", Title: "Root cannot log in", Rules: []string{"f:/etc/wrong -> r:^no"}}
	other := proto.ComplianceCheck{ID: "8", Title: "Other", Condition: "any", Rules: []string{"f:/etc/passwd"}}
	importBench := func(checks ...proto.ComplianceCheck) {
		t.Helper()
		b, err := json.Marshal(checks)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.st.UpsertCompliancePolicy(f.ctx, store.CompliancePolicy{ID: id, Name: id, OS: "linux", Source: "imported", Checks: b}); err != nil {
			t.Fatal(err)
		}
	}
	importBench(own, other)
	t.Cleanup(func() { _ = f.st.DeleteCompliancePolicy(context.Background(), id) })

	const base = "/api/compliance/policies/{id}/checks/{check}"
	call := func(u *store.User, pattern, check, body string) *httptest.ResponseRecorder {
		t.Helper()
		i := slices.IndexFunc(f.s.routeLog.entries, func(e routeEntry) bool { return e.Pattern == pattern })
		if i < 0 {
			t.Fatalf("%s is not registered", pattern)
		}
		method, _, _ := strings.Cut(pattern, " ")
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		r.SetPathValue("id", id)
		r.SetPathValue("check", check)
		w := httptest.NewRecorder()
		f.s.routeLog.entries[i].Handler.ServeHTTP(w, r.WithContext(auth.WithUser(f.ctx, u)))
		return w
	}
	runs := func() proto.ComplianceCheck {
		t.Helper()
		_, checks, err := f.s.benchmark(f.ctx, id)
		if err != nil || len(checks) == 0 {
			t.Fatalf("benchmark: %v, %d checks", err, len(checks))
		}
		if len(checks) > 1 && !slices.Equal(checks[1].Rules, other.Rules) {
			t.Fatalf("another check changed: %+v", checks[1])
		}
		return checks[0]
	}

	const put = "PUT " + base + "/correction"
	good := `{"condition":"any","rules":["  f:/etc/right -> r:^no ",""],"reason":"wrong file"}`
	if w := call(patcher, put, "7", good); w.Code != 403 {
		t.Fatalf("without deploy.manage: %d", w.Code)
	}
	if w := call(f.scopedUser(f.staticGroup(f.agent), auth.PermFleetRead, auth.PermDeployManage), put, "7", good); w.Code != 403 {
		t.Fatalf("with rights over one group only: %d", w.Code)
	}
	for body, want := range map[string]string{
		`{"rules":["f:/etc/right"]}`:                         "reason",
		`{"rules":[" "],"reason":"x"}`:                       "at least one rule",
		`{"rules":["zz:/etc/right"],"reason":"x"}`:           "cannot evaluate",
		`{"rules":["f:/a\nc:id"],"reason":"x"}`:              "one line",
		`{"rules":["f:/a"],"reason":"x","condition":"most"}`: "condition",
		`{"rules":["f:/etc/wrong -> r:^no"],"reason":"x"}`:   "own rules",
	} {
		if w := call(author, put, "7", body); w.Code != 400 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if w := call(author, put, "nope", good); w.Code != 404 {
		t.Fatalf("a check that is not there: %d", w.Code)
	}
	if got := runs(); !slices.Equal(got.Rules, own.Rules) {
		t.Fatalf("a refused correction applied: %+v", got)
	}

	if w := call(author, put, "7", good); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if got := runs(); got.Condition != "any" || !slices.Equal(got.Rules, []string{"f:/etc/right -> r:^no"}) {
		t.Fatalf("scan would run %+v", got)
	}
	resolved, err := f.s.resolveBenchmarkChecks(f.ctx, []benchmarkCheckRef{{id, "7"}})
	if err != nil || resolved[0].check.Rules[0] != "f:/etc/right -> r:^no" {
		t.Fatalf("Enforce would copy %+v, %v", resolved, err)
	}

	view := func() benchmarkCheckResponse {
		t.Helper()
		w := call(author, "GET "+base, "7", "")
		var got benchmarkCheckResponse
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
			t.Fatalf("read: %d %s", w.Code, w.Body)
		}
		return got
	}
	if got := view(); got.Check.Rules[0] != own.Rules[0] || got.Correction == nil || !got.Correction.Applied {
		t.Fatalf("view: %+v", got)
	}

	// The same benchmark again keeps it; one that changes the check wins.
	importBench(own, other)
	if got := runs(); got.Condition != "any" {
		t.Fatal("importing the same benchmark dropped the correction")
	}
	fixed := own
	fixed.Rules = []string{"f:/etc/fixed -> r:^no"}
	importBench(fixed, other)
	if got := runs(); !slices.Equal(got.Rules, fixed.Rules) {
		t.Fatalf("an old correction overrode the new rule: %+v", got)
	}
	if got := view(); got.Correction == nil || got.Correction.Applied {
		t.Fatalf("outdated correction shown as in use: %+v", got.Correction)
	}
	w := call(patcher, "GET /api/compliance/corrections", "", "")
	var list listComplianceCorrectionsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list.Corrections, func(c correctionView) bool { return c.PolicyID == id })
	if i < 0 || list.Corrections[i].Applied || list.Corrections[i].Reason != "wrong file" {
		t.Fatalf("list: %+v", list)
	}
	// Saved again, it is written against the new rules.
	if w := call(author, put, "7", good); w.Code != 200 || runs().Condition != "any" {
		t.Fatalf("saving again: %d %s", w.Code, w.Body)
	}

	const del = "DELETE " + base + "/correction"
	if w := call(patcher, del, "7", ""); w.Code != 403 {
		t.Fatalf("delete without deploy.manage: %d", w.Code)
	}
	if w := call(author, del, "7", ""); w.Code != 204 || runs().Rules[0] != fixed.Rules[0] {
		t.Fatalf("delete: %d", w.Code)
	}
	if w := call(author, del, "7", ""); w.Code != 404 {
		t.Fatalf("delete twice: %d", w.Code)
	}
	// Deleting the benchmark takes its corrections along.
	if w := call(author, put, "7", good); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if err := f.st.DeleteCompliancePolicy(f.ctx, id); err != nil {
		t.Fatal(err)
	}
	if left, err := f.st.ListComplianceCorrections(f.ctx, id); err != nil || len(left) != 0 {
		t.Fatalf("left behind: %+v, %v", left, err)
	}
}
