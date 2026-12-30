package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/klauspost/compress/snappy"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A one-time patch schedule whose rights could not be checked, for a
// database error that passes, is tried again: it is neither used up nor
// paused as if its author were gone.
func TestPatchScheduleSurvivesAPassingError(t *testing.T) {
	for _, table := range []string{"users", "user_roles"} {
		t.Run(table, func(t *testing.T) {
			f := newSoftwareRolloutFixture(t)
			s := f.server()
			who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
			sched := f.createPatchSchedule(s, who, map[string]any{"name": idgen.New("once "), "kind": "once",
				"run_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "target_agents": []string{f.ids[0]}})
			f.makeDue(sched.ID)
			withoutTable(t, table, func() { s.runDuePatchSchedules(context.Background()) })
			if got := f.patchSchedule(sched.ID); !got.Enabled || got.NextRunAt == nil || got.LastRunAt != nil {
				t.Fatalf("after the error: enabled %v, next %v, last %v", got.Enabled, got.NextRunAt, got.LastRunAt)
			}
			if n := len(f.auditRows("patch_schedule.paused", sched.Name)); n != 0 {
				t.Error("the schedule was recorded as paused")
			}
			s.runDuePatchSchedules(context.Background())
			if got := f.patchSchedule(sched.ID); got.LastRunAt == nil || f.broker.counts()[f.ids[0]] == 0 {
				t.Errorf("not run once the database answered: %+v", got)
			}
		})
	}
}

// A rollout does not halt because its author could not be looked up.
func TestRolloutAuthorLookupErrorIsNotAMissingAuthor(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	raw, _ := json.Marshal(map[string]any{})
	withoutTable(t, "users", func() {
		ids, halt, err := patchRingDriver{s: s}.targets(context.Background(), &store.RingRollout{CreatedBy: who.Username, Params: raw})
		if err == nil || halt != "" {
			t.Errorf("scope = %v, halt %q, err %v", ids, halt, err)
		}
	})
}

// The old endpoint of a replacement is still retired after a sweep that
// could not read who asked for it.
func TestRetirementSurvivesAPassingError(t *testing.T) {
	f := newReplacementFixture(t)
	f.packaged()
	who, _ := f.person(nil, replacementPerms...)
	job := f.mustStart(who, `"retire_old":true`)
	f.report(job, "succeeded")
	later := time.Now().Add(25 * time.Hour)
	withoutTable(t, "users", func() { f.s.retireWaiting(context.Background(), later) })
	f.s.retireWaiting(context.Background(), later)
	if f.managed(f.oldID) {
		t.Errorf("the replaced endpoint is never retired: %+v", f.finished(job.ID).OptionResults)
	}
}

// A job held for a window starts counting when it is sent. Its day of
// waiting is not time it has been running.
func TestReleasedPatchStartsItsClockWhenSent(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	runID, id := idgen.New("run-"), idgen.New("act-")
	if err := f.st.RecordPatchJobRun(ctx, store.PatchJobRun{ID: runID, TargetDesc: "t", AgentCount: 1, ScheduleName: "Held " + runID, TriggeredBy: "t"}); err != nil {
		t.Fatal(err)
	}
	if busy, err := f.st.ClaimPatchAction(ctx, store.AgentAction{ID: id, RunID: runID, AgentID: f.ids[0], Kind: "patch_apply", RequestedBy: "t"}, "waiting", "closed"); err != nil || busy != nil {
		t.Fatal(busy, err)
	}
	db, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()
	for table, row := range map[string]string{"agent_actions": id, "patch_job_runs": runID} {
		if _, err := db.Exec(ctx, `UPDATE `+table+` SET started_at = now() - interval '23 hours 50 minutes' WHERE id = $1`, row); err != nil {
			t.Fatal(err)
		}
	}
	s.releaseWaitingPatches(ctx)
	acts, err := f.st.ActionsForRun(ctx, runID)
	if err != nil || len(acts) != 1 || acts[0].Status != "started" {
		t.Fatalf("not released: %+v %v", acts, err)
	}
	if age := time.Since(acts[0].StartedAt); age > time.Minute {
		t.Errorf("a job sent just now counts as running for %s", age.Round(time.Minute))
	}
	rec := serveGated(s, "GET /api/patches/deployments/{id}", "GET", "/", "", &store.User{ID: "usr-root", Username: "root", Active: true, IsAdmin: true}, map[string]string{"id": runID})
	var got getDeploymentResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	if got.Deployment.Status != "running" {
		t.Errorf("the deployment reads %q", got.Deployment.Status)
	}
	rec = serveGated(s, "GET /api/patches/deployments", "GET", "/", "", &store.User{ID: "usr-root", Username: "root", Active: true, IsAdmin: true}, nil)
	var list listDeploymentsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	for _, d := range list.Deployments {
		if d.ID == runID && d.Status != "running" {
			t.Errorf("the list reads %q", d.Status)
		}
	}
}

// Metrics that arrived while the endpoints could not be read are sent
// afterwards, not dropped and counted as sent.
func TestTelemetryKeepsMetricsThroughAPassingError(t *testing.T) {
	f := newMCPFixture(t)
	f.allowLocalWebhooks()
	var mu sync.Mutex
	var got strings.Builder
	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, _ := snappy.Decode(nil, raw)
		mu.Lock()
		got.Write(body)
		mu.Unlock()
	}))
	defer prom.Close()
	set, _ := json.Marshal(telemetrySettings{Metrics: telemetryMetricsSettings{Enabled: true, IntervalSeconds: 5},
		RemoteWrite: telemetryRemoteWrite{Enabled: true, URL: prom.URL}})
	if err := f.st.SetSetting(f.ctx, settingTelemetry, string(set), "t"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), settingTelemetry, "", "t") })

	for _, table := range []string{"agents", "settings"} {
		t.Run(table, func(t *testing.T) {
			h := newTelemetryHub()
			f.s.telemetry = h
			name := "node_kept_through_" + table
			h.lastUp = time.Now()
			h.queue = []telemetryEntry{{AgentID: f.agent, Received: time.Now(), Batch: proto.MetricsBatch{AgentID: f.agent, Timestamp: time.Now(),
				Families: []proto.MetricFamily{{Name: name, Type: "gauge", Samples: []proto.MetricSample{{Value: 1}}}}}}}
			ctx, cancel := context.WithCancel(f.ctx)
			done := make(chan struct{})
			defer func() { cancel(); <-done }()
			withoutTable(t, table, func() {
				go func() { defer close(done); f.s.telemetrySendLoop(ctx) }()
				time.Sleep(500 * time.Millisecond)
			})
			reaches(t, name+" is sent", func() bool {
				mu.Lock()
				defer mu.Unlock()
				return strings.Contains(got.String(), name)
			})
		})
	}
}

// Not knowing who is in the chosen groups is not the same as having chosen
// no groups, which means every endpoint.
func TestTelemetryScopeIsNotWidenedByAnError(t *testing.T) {
	f := newMCPFixture(t)
	f.s.telemetry = newTelemetryHub()
	set := telemetrySettings{Metrics: telemetryMetricsSettings{Enabled: true, GroupIDs: []string{f.staticGroup()}}}
	withoutTable(t, "computer_groups", func() {
		endpoints, err := f.s.telemetryEndpoints(f.ctx, set)
		if err == nil || endpoints[f.agent].InScope {
			t.Errorf("in scope %v, error %v", endpoints[f.agent].InScope, err)
		}
	})
	endpoints, err := f.s.telemetryEndpoints(f.ctx, set)
	if err != nil || endpoints[f.agent].InScope {
		t.Errorf("afterwards: in scope %v, error %v", endpoints[f.agent].InScope, err)
	}
}

// Any other error than one worded like an unreachable server makes an agent
// switch its metrics off (isUnreachable in internal/agent/telemetry.go).
func TestTelemetryIsNotSwitchedOffByAnError(t *testing.T) {
	f := newMCPFixture(t)
	f.s.telemetry = newTelemetryHub()
	withoutTable(t, "settings", func() {
		reply := f.s.handleSelfService(f.ctx, f.agent, proto.SelfServiceRequest{Action: "telemetry_config"})
		if reply.OK || reply.Telemetry != nil || !strings.HasPrefix(reply.Error, "the mustra server didn't answer") {
			t.Errorf("reply %+v", reply)
		}
	})
}
