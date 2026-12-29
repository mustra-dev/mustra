package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// applyPatches posts to /api/agents/{id}/apply-patches as u.
func (f *patchDeployAuditFixture) applyPatches(t *testing.T, u *store.User, id, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/agents/"+id+"/apply-patches", strings.NewReader(body))
	r.SetPathValue("id", id)
	r = r.WithContext(auth.WithUser(r.Context(), u))
	w := httptest.NewRecorder()
	f.s.handleApplyPatches(w, r)
	return w
}

// runsNaming returns the recorded deployments whose target names any of
// the given endpoint IDs or hostnames, which are unique to the test.
func (f *patchDeployAuditFixture) runsNaming(t *testing.T, names ...string) []store.PatchJobRun {
	t.Helper()
	runs, err := f.st.ListPatchJobRuns(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.PatchJobRun
	for _, run := range runs {
		for _, n := range names {
			if strings.Contains(run.TargetDesc, n) {
				out = append(out, run)
				break
			}
		}
	}
	return out
}

// A one-off apply that is refused never started a deployment, so it leaves
// none in Deployments: not for an endpoint the inventory lacks, not for an
// override its user may not ask for, and not for a restart option the
// agent would not understand.
func TestApplyPatchesRefusedRecordsNoRun(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	f.s.auth = auth.New(context.Background(), f.st, nil, false, slog.Default())
	operator := &store.User{ID: idgen.New("usr-"), Username: idgen.New("patch-operator-"), Active: true}
	unknown := idgen.New("agt-")
	hostname := "patch-audit-" + f.agent

	for _, c := range []struct {
		name string
		user *store.User
		id   string
		body string
		want int
	}{
		{"unknown endpoint", f.user, unknown, `{}`, http.StatusNotFound},
		{"override without permission", operator, f.agent, `{"override_windows":true}`, http.StatusForbidden},
		{"bad restart option", f.user, f.agent, `{"restart_mode":"sometimes"}`, http.StatusBadRequest},
	} {
		if w := f.applyPatches(t, c.user, c.id, c.body); w.Code != c.want {
			t.Errorf("%s: status %d, want %d: %s", c.name, w.Code, c.want, w.Body)
		}
	}
	if runs := f.runsNaming(t, unknown, hostname); len(runs) != 0 {
		t.Fatalf("refused requests left deployments behind: %+v", runs)
	}
}

// Two claims on one endpoint at the same moment open one patch job, not
// two, and an apply that loses says so as a conflict.
func TestPatchClaimIsExclusive(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	ctx := context.Background()
	const claims = 8
	var wg sync.WaitGroup
	busy := make([]*store.OpenPatchJob, claims)
	errs := make([]error, claims)
	for i := range claims {
		wg.Go(func() {
			busy[i], errs[i] = f.st.ClaimPatchAction(ctx, store.AgentAction{
				ID: idgen.New("act-"), RunID: idgen.New("run-"), AgentID: f.agent, Kind: "patch_apply", RequestedBy: f.user.Username,
			}, "started", "")
		})
	}
	wg.Wait()
	won := 0
	for i := range claims {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if busy[i] == nil {
			won++
		} else if busy[i].Status != "started" {
			t.Errorf("busy with %q, want started", busy[i].Status)
		}
	}
	if won != 1 {
		t.Fatalf("%d claims opened a job, want 1", won)
	}
	w := f.applyPatches(t, f.user, f.agent, `{}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), patchBusyPrefix) {
		t.Errorf("apply on a busy endpoint: %d %s", w.Code, w.Body)
	}
}

// A database that cannot say whether the endpoint is busy is an error,
// not a yes.
func TestApplyPatchesReportsDatabaseError(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	f.st.Close()
	if w := f.applyPatches(t, f.user, f.agent, `{}`); w.Code != http.StatusInternalServerError {
		t.Errorf("status %d, want 500: %s", w.Code, w.Body)
	}
}

// A playbook save that cannot read what a step names reports the database
// error, not a missing object.
func TestPlaybookSaveReportsDatabaseError(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	save := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/playbooks", strings.NewReader(body))
		w := httptest.NewRecorder()
		f.s.handleSavePlaybook(w, r.WithContext(auth.WithUser(r.Context(), f.user)))
		return w
	}
	bodies := map[string]string{
		"package": `{"name":"p","steps":[{"kind":"package","package_id":"sw-none"}]}`,
		"message": `{"name":"p","steps":[{"kind":"notify","message_id":"eun-none"}]}`,
		"policy":  `{"name":"p","steps":[{"kind":"enforce","policy_id":"enf-none"}]}`,
		"group":   `{"name":"p","group_id":"cgrp-none","steps":[{"kind":"patch"}]}`,
	}
	for name, body := range bodies {
		if w := save(body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "no such") {
			t.Errorf("missing %s: %d %s", name, w.Code, w.Body)
		}
	}
	f.st.Close()
	for name, body := range bodies {
		if w := save(body); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "no such") {
			t.Errorf("unreadable %s: %d %s", name, w.Code, w.Body)
		}
	}
}
