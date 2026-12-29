package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// One request collects from each endpoint named and no other, one that
// refuses does not stop the rest, and each has its own evidence record.
func TestEvidenceBulk(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermThreatsCollect, auth.PermFleetRead)
	post := func(u *store.User, body string) (collectEvidenceBulkResponse, int, string) {
		rec := serveGated(f.s, "POST /api/evidence/bulk", "POST", "/api/evidence/bulk", body, u, nil)
		var out collectEvidenceBulkResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out, rec.Code, rec.Body.String()
	}
	body := func(collect string, ids ...string) string {
		raw, _ := json.Marshal(ids)
		return `{"agent_ids":` + string(raw) + `,"collect":` + collect + `}`
	}
	triage := `{"kind":"triage","reason":"INC-1: first look","max_mb":16}`

	f.broker.mu.Lock()
	f.broker.fail[f.newID] = true
	f.broker.mu.Unlock()
	out, code, raw := post(who, body(triage, f.oldID, f.newID, f.oldID))
	if code != http.StatusOK || out.Started != 1 || out.Failed != 1 || len(out.Results) != 2 {
		t.Fatalf("bulk: %d %s", code, raw)
	}
	if n := f.broker.counts(); n[f.oldID] != 1 || n[f.newID] != 1 || len(n) != 2 {
		t.Errorf("commands sent: %v", n)
	}
	for i, id := range []string{f.oldID, f.newID} {
		r := out.Results[i]
		if r.AgentID != id || r.EvidenceID == "" || r.OK != (id == f.oldID) || (r.Error == "") != r.OK {
			t.Errorf("result %d: %+v", i, r)
			continue
		}
		ev, err := f.st.GetEvidence(ctx, r.EvidenceID)
		if err != nil || ev == nil || ev.AgentID != id || ev.RunID != out.RunID || ev.RequestedBy != who.Username || ev.Reason != "INC-1: first look" {
			t.Errorf("record of %s: %+v %v", id, ev, err)
			continue
		}
		if want := map[bool]string{true: store.EvidenceCollecting, false: store.EvidenceFailed}[r.OK]; ev.State != want {
			t.Errorf("%s is %s, want %s", id, ev.State, want)
		}
	}

	before := len(f.broker.payloads())
	many := make([]string, evidenceBulkMax+1)
	for i := range many {
		many[i] = "agt-many-" + strings.Repeat("x", i+1)
	}
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	for name, b := range map[string]string{
		"nobody named":   body(triage),
		"only blanks":    body(triage, " "),
		"too many":       body(triage, many...),
		"process memory": body(`{"kind":"memory","pid":4,"process_name":"x","reason":"r"}`, f.oldID),
		"padded memory":  body(`{"kind":" memory ","pid":4,"process_name":"x","reason":"r"}`, f.oldID),
		"no reason":      body(`{"kind":"triage"}`, f.oldID),
		"no kind":        body(`{"reason":"r"}`, f.oldID),
		"nothing asked":  `{"agent_ids":["` + f.oldID + `"]}`,
	} {
		if _, code, raw := post(admin, b); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, code, raw)
		}
	}
	// One endpoint outside the caller's rights refuses the whole request.
	group := staticGroup(t, f.st, "scope", f.oldID)
	scoped, _ := f.person([]string{group}, auth.PermThreatsCollect, auth.PermFleetRead)
	if _, code, raw := post(scoped, body(triage, f.oldID, f.newID)); code != http.StatusForbidden {
		t.Errorf("outside the management rights: %d %s, want 403", code, raw)
	}
	nobody, _ := f.person(nil, auth.PermFleetRead)
	if _, code, _ := post(nobody, body(triage, f.oldID)); code != http.StatusForbidden {
		t.Errorf("without threats.collect: %d, want 403", code)
	}
	if len(f.broker.payloads()) != before {
		t.Error("a refused request still reached an endpoint")
	}
}
