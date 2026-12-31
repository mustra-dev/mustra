package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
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

// What was found for an indicator's old value is no finding of the new one,
// and must not keep the new one from being announced.
func TestIndicatorThatLooksForSomethingElseStartsAfresh(t *testing.T) {
	f := newLeftOutFixture(t)
	value := "evil-" + f.tag
	id := f.create("/api/hunt/iocs", `{"name":"i `+f.tag+`","kind":"process_name","value":"`+value+`","severity":"warning"}`)
	record := func() bool {
		t.Helper()
		isNew, err := f.st.RecordIOCFinding(f.ctx, store.IOCFinding{ID: idgen.New("ioc-f-"), IOCID: id, AgentID: f.agent, MatchedValue: "m"})
		if err != nil {
			t.Fatal(err)
		}
		return isNew
	}
	put := func(body string) {
		t.Helper()
		if rec := f.call(f.root, "PUT", "/api/hunt/iocs/"+id, body); rec.Code != http.StatusOK {
			t.Fatalf("PUT %s: %d %s", body, rec.Code, rec.Body)
		}
	}
	if !record() {
		t.Fatal("the first sighting is not new")
	}
	put(`{"name":"renamed ` + f.tag + `","severity":"critical","value":"` + strings.ToUpper(value) + `"}`)
	if record() {
		t.Error("a new name, severity and spelling lost the findings")
	}
	put(`{"value":"other-` + f.tag + `"}`)
	if !record() {
		t.Error("the finding of the old value still stands for the new one")
	}
}

func TestAcknowledgingAnUnknownSignalFinding(t *testing.T) {
	f := newLeftOutFixture(t)
	id := "sig-f-gone-" + f.tag
	if rec := f.call(f.root, "POST", "/api/hunt/signal-findings/"+id+"/ack", ""); rec.Code != http.StatusNotFound {
		t.Errorf("acknowledging a finding that is not there: %d %s", rec.Code, rec.Body)
	}
	if hasAudit(t, f.s, "hunt.signal.acknowledge", id) {
		t.Error("it is in the audit log as acknowledged")
	}
	name := "signal " + f.tag
	sig := f.create("/api/hunt/signals", `{"name":"`+name+`","expression":"process.name equals 'x'","severity":"info"}`)
	finding := idgen.New("sig-f-")
	if _, err := f.st.RecordSignalFinding(f.ctx, store.SignalFinding{ID: finding, SignalID: sig, AgentID: f.agent, Kind: "process", Summary: "x"}); err != nil {
		t.Fatal(err)
	}
	if rec := f.call(f.root, "POST", "/api/hunt/signal-findings/"+finding+"/ack", ""); rec.Code != http.StatusNoContent {
		t.Errorf("acknowledging: %d %s", rec.Code, rec.Body)
	}
	if !hasAudit(t, f.s, "hunt.signal.acknowledge", name) {
		t.Error("the audit log does not name the signal")
	}
}

// Without its exceptions, a check somebody decided to leave alone reads as
// failing: in the scores, the reports and the drift alerts.
func TestComplianceSaysWhenExceptionsCannotBeRead(t *testing.T) {
	f := newLeftOutFixture(t)
	policy := store.CompliancePolicy{ID: "pol-" + f.tag, Name: "exceptions " + f.tag, OS: "linux", Source: "imported", Checks: json.RawMessage(`[]`)}
	if err := f.st.UpsertCompliancePolicy(f.ctx, policy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.sql(`DELETE FROM compliance_policies WHERE id = $1`, policy.ID) })
	if err := f.st.ReplaceComplianceResults(f.ctx, f.agent, policy.ID, []store.ComplianceResult{
		{AgentID: f.agent, PolicyID: policy.ID, CheckID: "1", Title: "left alone " + f.tag, Severity: "medium", State: "fail"}}); err != nil {
		t.Fatal(err)
	}
	f.away("compliance_exceptions")
	for _, path := range []string{"/api/compliance/results", "/api/compliance/scores", "/api/compliance/report.csv", "/api/compliance/controls?framework=cis_csc_v8"} {
		if rec := f.call(f.root, "GET", path, ""); rec.Code != http.StatusInternalServerError {
			t.Errorf("GET %s: %d, want an error rather than failing checks", path, rec.Code)
		}
	}
	since := time.Now().Add(-time.Hour)
	if got := f.s.rescoreExpired(f.ctx, since, time.Now()); !got.Equal(since) {
		t.Error("the scores that could not be recorded are not tried again")
	}
}

func TestSBOMSummaryLeavesOutRetiredEndpoints(t *testing.T) {
	f := newLeftOutFixture(t)
	summary := func(query string) sbomFleetSummary {
		t.Helper()
		rec := f.call(f.root, "GET", "/api/sbom/components"+query, "")
		var out sbomSearchResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out.Summary
	}
	id := f.newAgent()
	if err := f.st.ReplaceAgentSBOM(f.ctx, store.SBOMScan{AgentID: id, ScannedAt: time.Now()}, []store.SBOMComponentRow{
		{Ecosystem: "npm", Name: "retired-" + f.tag, Version: "1.0.0", PURL: "pkg:npm/retired-" + f.tag + "@1.0.0", Path: "/srv/app"}}); err != nil {
		t.Fatal(err)
	}
	before := summary("")
	if err := f.st.SetAgentManaged(f.ctx, id, false, "test"); err != nil {
		t.Fatal(err)
	}
	after := summary("")
	if after.Endpoints != before.Endpoints-1 || after.EndpointsScanned != before.EndpointsScanned-1 || after.Places != before.Places-1 || after.Identities != before.Identities-1 {
		t.Errorf("retiring an endpoint with one component: %+v, before %+v", after, before)
	}
}
