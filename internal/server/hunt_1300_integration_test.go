package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

func (f *mcpFixture) sql(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// The Integrity list holds 500 changes. An unexpected change behind that
// many newer expected ones is still found, and the counts are of all of them.
func TestIntegrityListReachesPastItsCap(t *testing.T) {
	f := newMCPFixture(t)
	mark := strings.ReplaceAll(idgen.New("m"), "-", "")
	db := f.sql(t)
	record := func(changes ...store.IntegrityChange) {
		t.Helper()
		for _, c := range changes {
			if _, err := db.Exec(f.ctx, `INSERT INTO integrity_changes (agent_id, path, kind, what, expected, labels, detected_at)
				VALUES ($1, $2, 'modified', 'mode', $3, $4, now() + $5 * interval '1 second')`,
				f.agent, c.Path, c.Expected, append([]string{}, c.Labels...), len(c.Path)); err != nil {
				t.Fatal(err)
			}
		}
	}
	list := func(query string) integrityResponse {
		t.Helper()
		w := httptest.NewRecorder()
		f.s.handleIntegrity(w, httptest.NewRequest("GET", "/api/integrity?"+query, nil))
		var out integrityResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		return out
	}
	before := list("")
	record(store.IntegrityChange{Path: "/" + mark + "_a%b"})
	var expected []store.IntegrityChange
	for i := range 510 {
		expected = append(expected, store.IntegrityChange{Path: fmt.Sprintf("/%s/deployed/by/mustra/%d", mark, i), Expected: true, Labels: []string{"Lbl-" + mark}})
	}
	record(expected...)

	all := list("")
	if len(all.Changes) != 500 || all.Total != before.Total+511 || all.Matching != all.Total || all.Unexpected != before.Unexpected+1 {
		t.Errorf("no filter: %d listed, total %d, matching %d, unexpected %d; before total %d, unexpected %d",
			len(all.Changes), all.Total, all.Matching, all.Unexpected, before.Total, before.Unexpected)
	}
	for _, c := range []struct {
		filter           url.Values
		listed, matching int
	}{
		{url.Values{"q": {mark}}, 500, 511},
		{url.Values{"q": {mark}, "unexpected": {"true"}}, 1, 1},
		{url.Values{"q": {mark}, "open": {"true"}}, 1, 1},
		{url.Values{"q": {"lbl-" + mark}}, 500, 510}, // by label, in any case
		{url.Values{"q": {mark + "_a%"}}, 1, 1},      // not a pattern
		{url.Values{"q": {mark + "%deployed"}}, 0, 0},
		{url.Values{"q": {"' OR true --" + mark}}, 0, 0},
	} {
		got := list(c.filter.Encode())
		if len(got.Changes) != c.listed || got.Matching != c.matching || got.Total != all.Total {
			t.Errorf("%v: %d listed, matching %d, total %d; want %d, %d, %d",
				c.filter, len(got.Changes), got.Matching, got.Total, c.listed, c.matching, all.Total)
		}
	}
	// Acknowledged: no longer open, still unexpected.
	id := list(url.Values{"q": {mark}, "open": {"true"}}.Encode()).Changes[0].ID
	if _, err := f.sql(t).Exec(f.ctx, `UPDATE integrity_changes SET acknowledged_at = now() WHERE id = $1::bigint`, id); err != nil {
		t.Fatal(err)
	}
	if got := list(url.Values{"q": {mark}, "open": {"true"}}.Encode()); got.Matching != 0 {
		t.Errorf("acknowledged change is still open: %d", got.Matching)
	}
}

// Hunt's figures count every finding; only the list is capped.
func TestFindingCountsAreNotOfTheListedRows(t *testing.T) {
	f := newMCPFixture(t)
	ioc := idgen.New("ioc-")
	if _, err := f.st.UpsertIOC(f.ctx, store.IOC{ID: ioc, Name: ioc, Kind: store.IOCFilePath, Value: ioc, Severity: "warning", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteIOC(f.ctx, ioc) })
	get := func(h http.HandlerFunc, path string, into any) {
		t.Helper()
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), into) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	var before, after listIOCFindingsResponse
	get(f.s.handleListIOCFindings, "/api/hunt/findings", &before)
	if _, err := f.sql(t).Exec(f.ctx, `INSERT INTO ioc_findings (id, ioc_id, agent_id, matched_value, context, acknowledged)
		SELECT $1 || n, $1, $2, n::text, '', n > 505 FROM generate_series(1, 510) n`, ioc, f.agent); err != nil {
		t.Fatal(err)
	}
	get(f.s.handleListIOCFindings, "/api/hunt/findings", &after)
	if len(after.Findings) != 500 || after.Total != before.Total+510 || after.Outstanding != before.Outstanding+505 || after.Endpoints != before.Endpoints+1 {
		t.Errorf("%d listed, total %d, outstanding %d, endpoints %d; before %d, %d, %d", len(after.Findings),
			after.Total, after.Outstanding, after.Endpoints, before.Total, before.Outstanding, before.Endpoints)
	}

	signal, rule := idgen.New("sig-"), idgen.New("rule-")
	if err := f.st.UpsertSignal(f.ctx, store.Signal{ID: signal, Name: signal, Severity: "warning", Enabled: true, Expression: `file.path contains "x"`, Objects: []string{"file"}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.st.DeleteSignal(f.ctx, signal) })
	if _, err := f.sql(t).Exec(f.ctx, `INSERT INTO signal_findings (id, signal_id, agent_id, kind, summary, acknowledged)
		SELECT $1 || a.agent_id, $1, a.agent_id, 'file', '', a.agent_id <> $2 FROM agents a`, signal, f.agent); err != nil {
		t.Fatal(err)
	}
	var signals listSignalFindingsResponse
	get(f.s.handleListSignalFindings, "/api/hunt/signal-findings?limit=1", &signals)
	want, err := f.st.CountSignalFindings(f.ctx)
	if err != nil || len(signals.Findings) != 1 || signals.Total != want.Total || signals.Outstanding != want.Outstanding || signals.Outstanding < 1 {
		t.Errorf("signals: %d listed, %d of %d; want %+v %v", len(signals.Findings), signals.Outstanding, signals.Total, want, err)
	}

	if _, err := f.sql(t).Exec(f.ctx, `INSERT INTO detection_rules (id, kind, name, source) VALUES ($1, 'yara', $1, '')`, rule); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule) })
	if _, err := f.sql(t).Exec(f.ctx, `INSERT INTO rule_findings (id, rule_id, agent_id, matched_value, context, acknowledged)
		SELECT $1 || n, $1, $2, n::text, '', n = 1 FROM generate_series(1, 4) n`, rule, f.agent); err != nil {
		t.Fatal(err)
	}
	var rules listRuleFindingsResponse
	get(f.s.handleListRuleFindings, "/api/hunt/rule-findings?limit=2&rule_id="+rule, &rules)
	if len(rules.Findings) != 2 || rules.Total != 4 || rules.Outstanding != 3 {
		t.Errorf("rules: %d listed, %d of %d; want 2, 3 of 4", len(rules.Findings), rules.Outstanding, rules.Total)
	}
}

// An identity provider that sends a name another account or group has is
// told so, instead of a 500 it retries for ever.
func TestSCIMNameTakenIsAConflict(t *testing.T) {
	f := newMCPFixture(t)
	token := strings.Repeat("t", scim.MinTokenLen)
	h := scim.New(f.st, token, slog.New(slog.DiscardHandler)).Routes()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	m := idgen.New("u-")
	create := func(path, body string) string {
		t.Helper()
		w := call("POST", path, body)
		var out struct{ ID string }
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s %s: %d %s", path, body, w.Code, w.Body)
		}
		t.Cleanup(func() { call("DELETE", path+"/"+out.ID, "") })
		return out.ID
	}
	create("/Users", `{"userName":"`+m+`-a","externalId":"`+m+`-xa","active":true}`)
	b := create("/Users", `{"userName":"`+m+`-b","externalId":"`+m+`-xb","active":true}`)
	create("/Groups", `{"displayName":"`+m+`-ga","externalId":"`+m+`-ya"}`)
	g := create("/Groups", `{"displayName":"`+m+`-gb","externalId":"`+m+`-yb"}`)

	for _, c := range []struct{ method, path, body string }{
		{"POST", "/Users", `{"userName":"` + m + `-c","externalId":"` + m + `-xa","active":true}`},
		{"PUT", "/Users/" + b, `{"userName":"` + m + `-a","active":true}`},
		{"POST", "/Groups", `{"displayName":"` + m + `-gc","externalId":"` + m + `-ya"}`},
		{"PUT", "/Groups/" + g, `{"displayName":"` + m + `-ga"}`},
		{"PATCH", "/Groups/" + g, `{"Operations":[{"op":"replace","path":"displayName","value":"` + m + `-ga"}]}`},
	} {
		w := call(c.method, c.path, c.body)
		var out struct{ Status, ScimType, Detail string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusConflict ||
			out.Status != "409" || out.ScimType != "uniqueness" || strings.Contains(out.Detail, "SQLSTATE") {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, w.Code, w.Body)
		}
	}
	if u, err := f.st.GetUserByID(f.ctx, b); err != nil || u.Username != m+"-b" {
		t.Errorf("user after the refusals: %+v %v", u, err)
	}
	// The same name again is no conflict with itself.
	if w := call("PUT", "/Users/"+b, `{"userName":"`+m+`-b","active":true}`); w.Code != http.StatusOK {
		t.Errorf("unchanged name: %d %s", w.Code, w.Body)
	}
}

// A refused change of an endpoint's attributes changes none of them.
func TestAgentAttributesAreSavedAllOrNone(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermGroupsManage)
	ids := []string{}
	for i := range 8 {
		a := store.AssetAttribute{ID: idgen.New("attr-"), Name: strings.ReplaceAll(idgen.New(fmt.Sprintf("n%d", i)), "-", ""), Label: "n", Kind: "number"}
		if err := f.st.UpsertAssetAttribute(f.ctx, a); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAssetAttribute(f.ctx, a.ID) })
		ids = append(ids, a.ID)
	}
	put := func(body map[string]string) int {
		b, _ := json.Marshal(body)
		return f.route(user, "PUT /api/agents/{id}/attributes", f.agent, string(b)).Code
	}
	body := map[string]string{}
	for _, id := range ids {
		body[id] = "7"
	}
	body[ids[7]] = "seven"
	if code := put(body); code != http.StatusBadRequest {
		t.Fatalf("an invalid number: %d", code)
	}
	values, err := f.st.AttributeValuesFor(f.ctx, f.agent)
	if err != nil || len(values) != 0 {
		t.Errorf("a refused save stored %v %v", values, err)
	}
	body[ids[7]] = "7"
	if code := put(body); code != http.StatusOK {
		t.Fatalf("valid: %d", code)
	}
	if values, _ := f.st.AttributeValuesFor(f.ctx, f.agent); len(values) != 8 {
		t.Errorf("stored %v", values)
	}
}
