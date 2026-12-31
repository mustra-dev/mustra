package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func (f *softwareRolloutFixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := testConn(f.t).QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *softwareRolloutFixture) finishNotice(runID string) string {
	f.t.Helper()
	var body string
	reaches(f.t, "the finished run is announced", func() bool {
		return testConn(f.t).QueryRow(context.Background(), `SELECT body FROM notifications WHERE link LIKE '%' || $1 || '%' AND title LIKE 'Deployment finished%'`, runID).Scan(&body) == nil
	})
	return body
}

func (f *softwareRolloutFixture) message() string {
	f.t.Helper()
	id := idgen.New("eun-")
	if _, err := f.st.UpsertEUNMessage(context.Background(), store.EUNMessage{ID: id, Name: "heads up " + id, Title: "Update", Body: "Soon", Kind: "notify", PostponeMinutes: []int{}, CreatedBy: "test"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteEUNMessage(context.Background(), id) })
	return id
}

// A schedule of a command package ignored the notice and the wish to be told.
func TestScheduledCommandsNotifyBothPeople(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	f.broker.fail[f.ids[1]] = true
	act := store.ScheduledAction{ID: idgen.New("sch-"), Name: "nightly", PackageID: f.commandPackage(), Operation: "install", AgentIDs: f.ids[:2],
		CreatedBy: f.author.Username, NotifyOnFinish: true, NotifyMessageID: f.message()}
	run, _, err := s.fireScheduledAction(t.Context(), act, "test")
	if err != nil {
		t.Fatal(err)
	}
	if body := f.finishNotice(run); body != "1 of 2 succeeded · 1 failed" {
		t.Errorf("said %q", body)
	}
	reaches(t, "the notice is shown", func() bool { return strings.Count(f.broker.payloads(), `"cmd":"notify_user"`) == 2 })

	act.ID, act.PlanID = idgen.New("sch-"), f.plan(store.Ring{Name: "all", Percent: 100})
	if run, _, err = s.fireScheduledAction(t.Context(), act, "test"); err != nil {
		t.Fatal(err)
	}
	var rollout string
	if err := testConn(t).QueryRow(t.Context(), `SELECT id FROM ring_rollouts WHERE params->>'run_id' = $1`, run).Scan(&rollout); err != nil {
		t.Fatal(err)
	}
	reaches(t, "both answered", func() bool {
		return f.count(`SELECT count(*) FROM agent_actions WHERE run_id = $1 AND finished_at IS NOT NULL`, run) == 2
	})
	s.sweepRunCompletions(t.Context())
	if n := f.count(`SELECT count(*) FROM patch_job_runs WHERE id = $1 AND notified_at IS NOT NULL`, run); n != 0 {
		t.Error("a rollout that is still open was announced as finished")
	}
	f.act(s, "abort", rollout)
	if body := f.finishNotice(run); body != "1 of 2 succeeded · 1 failed" {
		t.Errorf("the rollout said %q", body)
	}
}

func (f *softwareRolloutFixture) targets(ids []string) (out []applicabilityRow) {
	for _, id := range ids {
		out = append(out, applicabilityRow{AgentID: id, OS: "linux"})
	}
	return out
}

// More endpoints than are sent to at once, none of which answers.
func (f *softwareRolloutFixture) busyRun(s *Server, expireSeconds int) (runID string, pkg *store.SoftwarePackage) {
	f.t.Helper()
	for range softwareSendsAtOnce {
		id := idgen.New("agt-")
		if err := f.st.UpsertOnRegister(context.Background(), id, proto.AgentInfo{Hostname: id, OS: "linux", Arch: "amd64"}); err != nil {
			f.t.Fatal(err)
		}
		f.t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
		f.ids = append(f.ids, id)
	}
	f.broker.mu.Lock()
	for _, id := range f.ids {
		f.broker.mute[id] = true
	}
	f.broker.mu.Unlock()
	pkg, err := f.st.GetSoftwarePackage(context.Background(), f.commandPackage())
	if err != nil {
		f.t.Fatal(err)
	}
	runID = idgen.New("run-")
	if err := f.st.RecordPatchJobRun(context.Background(), store.PatchJobRun{ID: runID, ScheduleName: "busy", AgentCount: len(f.ids), NotifyOnFinish: true}); err != nil {
		f.t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.runSoftwareDeployment(ctx, *pkg, "install", f.targets(f.ids), runID, "test", true, expireSeconds)
	}()
	f.t.Cleanup(func() { stop(); <-done })
	reaches(f.t, "the first are sent", func() bool { return len(f.broker.counts()) == softwareSendsAtOnce })
	return runID, pkg
}

// An endpoint still queued on the server has lost nothing by restarting: it
// was reported as interrupted, and then ran the command.
func TestRestartLeavesQueuedCommandAlone(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	run, _ := f.busyRun(s, 0)
	f.exec(`UPDATE agent_actions SET started_at = now() - interval '5 minutes' WHERE run_id = $1`, run)
	sent := f.broker.counts()
	for _, id := range f.ids {
		lost, err := f.st.InterruptAgentActions(t.Context(), id, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(lost) != sent[id] {
			t.Errorf("sent %d command(s), %d interrupted", sent[id], len(lost))
		}
	}
	// The next server knows that the queue is gone, and tells who asked.
	if n, err := f.st.CloseLostSoftwareQueue(t.Context(), "restarted"); err != nil || int(n) != len(f.ids)-softwareSendsAtOnce {
		t.Fatalf("closed %d: %v", n, err)
	}
	f.server().sweepRunCompletions(t.Context())
	if body := f.finishNotice(run); body != "0 of 13 succeeded · 3 cancelled · 10 interrupted" {
		t.Errorf("said %q", body)
	}
}

func TestCommandsAreNotSentAfterTheyExpire(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg, err := f.st.GetSoftwarePackage(t.Context(), f.commandPackage())
	if err != nil {
		t.Fatal(err)
	}
	// The first ten hold their places past the expiry, then answer.
	f.broker.received = func() { time.Sleep(400 * time.Millisecond) }
	for range softwareSendsAtOnce {
		id := idgen.New("agt-")
		if err := f.st.UpsertOnRegister(t.Context(), id, proto.AgentInfo{Hostname: id, OS: "linux", Arch: "amd64"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
		f.ids = append(f.ids, id)
	}
	s.runSoftwareDeployment(t.Context(), *pkg, "install", f.targets(f.ids), idgen.New("run-"), "test", true, 1)
	statuses, _ := f.agentsReply()
	n := map[string]int{}
	for _, st := range statuses {
		n[st]++
	}
	if n["succeeded"] < softwareSendsAtOnce || n["expired"] == 0 || len(f.broker.counts()) != n["succeeded"] {
		t.Errorf("outcomes %v, sent %d", n, len(f.broker.counts()))
	}

	// A rollout's ring, whose endpoint's window is closed past the expiry.
	past := time.Now().Add(-time.Hour)
	if !ringExpired(&store.RolloutRing{StartedAt: &past}, softwareRolloutParams{ExpireSeconds: 60}) ||
		ringExpired(&store.RolloutRing{StartedAt: &past}, softwareRolloutParams{}) {
		t.Error("a ring's expiry counts from its start, and 0 is none")
	}
}

// A run whose rollout could not be started stayed, as running and then as
// "no response".
func TestUnstartedDeploymentLeavesNoRun(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg, plan := f.commandPackage(), f.plan(store.Ring{Name: "all", Percent: 100})
	f.exec(`ALTER TABLE ring_rollouts ADD CONSTRAINT hunt_1370 CHECK (kind <> 'software') NOT VALID`)
	defer f.exec(`ALTER TABLE ring_rollouts DROP CONSTRAINT hunt_1370`)
	before := f.count(`SELECT count(*) FROM patch_job_runs`)
	target, _ := json.Marshal(f.ids)
	rec := serveGated(s, "POST /api/software/deploy", "POST", "/", `{"package_id":"`+pkg+`","operation":"install","agent_ids":`+string(target)+`,"plan_id":"`+plan+`"}`, f.author, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	}
	act := store.ScheduledAction{ID: idgen.New("sch-"), Name: "x", PackageID: pkg, Operation: "install", AgentIDs: f.ids, CreatedBy: f.author.Username, PlanID: plan}
	if _, _, err := s.fireScheduledAction(t.Context(), act, "test"); err == nil {
		t.Fatal("the schedule fired")
	}
	if n := f.count(`SELECT count(*) FROM patch_job_runs`); n != before {
		t.Errorf("%d runs left behind", n-before)
	}
}

func TestMinimumDiskSpace(t *testing.T) {
	free := func(os, data string) agentApps { return agentApps{freeDiskGB: systemDiskFree(os, []byte(data))} }
	pkg := store.SoftwarePackage{Kind: store.KindSoftware, Name: "big", Version: "2", Requirements: store.SoftwareRequirements{MinDiskGB: 20},
		Commands: map[string]store.SoftwareOps{"windows": {Install: "i", Update: "u", Remove: "r"}, "linux": {Install: "i"}}}
	full := free("windows", `[{"mountpoint":"D:","free_gb":900},{"mountpoint":"C:","free_gb":5}]`)
	old := full
	old.byName = map[string]string{"big": "1"}
	for _, c := range []struct {
		name, os, want string
		apps           agentApps
	}{
		{"too little", "windows", stateNotApplicable, full},
		{"no room to update, still removable", "windows", stateInstalled, old},
		{"enough", "linux", stateInstallEligible, free("linux", `[{"mountpoint":"/","free_gb":20}]`)},
		{"system disk not listed", "linux", stateInstallEligible, free("linux", `[{"mountpoint":"/data","free_gb":1}]`)},
		{"no snapshot", "linux", stateInstallEligible, agentApps{}},
		{"unreadable snapshot", "linux", stateInstallEligible, free("linux", `{"a":1}`)},
	} {
		if state, _, why := evaluateApplicability(pkg, store.AgentRecord{OS: c.os}, c.apps, nil); state != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, state, why, c.want)
		}
	}

	f := newSoftwareRolloutFixture(t)
	s := f.server()
	id := f.commandPackage()
	p, err := f.st.GetSoftwarePackage(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	p.Requirements.MinDiskGB = 20
	if _, err := f.st.UpsertSoftwarePackage(t.Context(), *p); err != nil {
		t.Fatal(err)
	}
	for i, gb := range []int{5, 50} {
		if err := f.st.UpsertSensorData(t.Context(), f.ids[i], string(proto.SensorDisks), time.Now(), []byte(`[{"mountpoint":"/","free_gb":`+strconv.Itoa(gb)+`}]`)); err != nil {
			t.Fatal(err)
		}
	}
	rows, _, err := s.applicability(t.Context(), *p)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if i := slices.Index(f.ids, r.AgentID); i == 0 && r.State != stateNotApplicable || i > 0 && r.State != stateInstallEligible {
			t.Errorf("endpoint %d is %s: %s", i, r.State, r.Reason)
		}
	}
}

func TestDiscoveredSoftwareSaysWhenItIsCut(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	var apps []proto.InstalledApp
	for i := range 10005 {
		apps = append(apps, proto.InstalledApp{Name: "cut-" + strconv.Itoa(i), Version: "1"})
	}
	raw, _ := json.Marshal(apps)
	if err := f.st.UpsertSensorData(t.Context(), f.ids[0], string(proto.SensorInstalledApps), time.Now(), raw); err != nil {
		t.Fatal(err)
	}
	found, total, err := f.server().discoverInstalledSoftware(t.Context(), 1)
	if err != nil || len(found) != 10000 || total < 10005 {
		t.Errorf("%d of %d: %v", len(found), total, err)
	}
}

// The report of a job whose server stopped while posting it stayed "pending".
func TestTicketNoteLeftByAStoppedServerIsPosted(t *testing.T) {
	f := newReplacementFixture(t)
	notes := 0
	snow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			notes++
		}
		_, _ = io.WriteString(w, `{"result":[{"sys_id":"0123456789abcdef0123456789abcdef"}]}`)
	}))
	defer snow.Close()
	in := idgen.New("int-")
	sealed, _ := f.s.sealSetting("integration/"+in, "svc:pw")
	if err := f.st.SaveIntegration(t.Context(), store.Integration{ID: in, Kind: "servicenow", Name: " note", Enabled: true,
		Config: map[string]string{"url": snow.URL}, Events: []string{"alert"}, MinSeverity: "critical", CreatedBy: "test"}, &sealed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteIntegration(context.Background(), in) })
	status := func(age time.Duration) string {
		id := idgen.New("drp-")
		if err := f.st.CreateDeviceReplacement(t.Context(), store.DeviceReplacement{ID: id, OldAgentID: f.oldID, NewAgentID: f.newID, Ticket: "INC0012345", RequestedBy: "test", Source: "console", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		f.exec(`UPDATE device_replacements SET finished_at = $2, note_status = 'pending' WHERE id = $1`, id, time.Now().Add(-age))
		f.s.noteUnreported(t.Context(), time.Now())
		f.s.noteUnreported(t.Context(), time.Now())
		job, err := f.st.GetDeviceReplacement(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return job.NoteStatus
	}
	if got := status(time.Hour); got != "posted" || notes != 1 {
		t.Errorf("after an hour: %s, %d note(s)", got, notes)
	}
	if got := status(30 * 24 * time.Hour); got != "failed" || notes != 1 {
		t.Errorf("after a month: %s, %d note(s)", got, notes)
	}
	if got := status(time.Minute); got != "pending" || notes != 1 {
		t.Errorf("while it may still be posted: %s, %d note(s)", got, notes)
	}
}
