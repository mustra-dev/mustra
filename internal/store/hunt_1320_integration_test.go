package store

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// What a command prints can hold a NUL or bytes that are not UTF-8, which
// Postgres refuses in text. The outcome has to be on record all the same, or
// the step, action or renewal looks as if it never ended.
func TestOutcomesWithBinaryOutputAreRecorded(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := testAgent(t, s)
	const output, want = "init\x00splash\xff done", "initsplash\uFFFD done"
	read := func(what, q string, args ...any) {
		t.Helper()
		var status, detail string
		if err := s.pool.QueryRow(ctx, q, args...).Scan(&status, &detail); err != nil {
			t.Fatal(err)
		}
		if got := status + ": " + detail; got != "succeeded: "+want {
			t.Errorf("%s is recorded as %q", what, got)
		}
	}

	run := idgen.New("pbr-")
	if err := s.StartPlaybookRun(ctx, PlaybookRun{ID: run, Name: "binary output"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.pool.Exec(context.Background(), `DELETE FROM playbook_runs WHERE id = $1`, run) })
	if err := s.StartPlaybookStep(ctx, PlaybookStepResult{RunID: run, AgentID: agent, StepName: "check", Kind: "check"}); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishPlaybookStep(ctx, run, agent, 0, "succeeded", output); err != nil {
		t.Errorf("playbook step: %v", err)
	}
	read("the playbook step", `SELECT status, detail FROM playbook_step_results WHERE run_id = $1`, run)

	start := func(status string) string {
		t.Helper()
		id := idgen.New("act-")
		if _, err := s.pool.Exec(ctx, `INSERT INTO agent_actions (id, agent_id, kind, summary, status, detail, requested_by)
			VALUES ($1, $2, 'package', 's', $3, '', 'me')`, id, agent, status); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const action = `SELECT status, trim(E'\n' from detail) FROM agent_actions WHERE id = $1`
	id := start("started")
	if err := s.FinishAgentAction(ctx, agent, id, "succeeded", output); err != nil {
		t.Errorf("action: %v", err)
	}
	read("the action", action, id)
	id = start("started")
	if err := s.SetAgentActionProgress(ctx, agent, id, "succeeded", output); err != nil {
		t.Errorf("action progress: %v", err)
	}
	read("the action's progress", action, id)
	id = start("pending_restart")
	if _, err := s.VerifyPendingRestart(ctx, agent, id, "succeeded", output); err != nil {
		t.Errorf("check after a restart: %v", err)
	}
	read("the check after a restart", action, id)

	// Not on record, a renewal is due again at once and gets one more
	// certificate every time.
	mc := ManagedCert{ID: idgen.New("mc-"), AgentID: agent, Name: "web", Names: []string{"web.example.com"}, CertPath: "/etc/ssl/web.pem", CA: "private", RenewDays: 30, Approval: "auto"}
	if err := s.SaveManagedCert(ctx, mc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.pool.Exec(context.Background(), `DELETE FROM managed_certs WHERE id = $1`, mc.ID) })
	if err := s.SetManagedCertState(ctx, mc.ID, "succeeded", output, true, nil); err != nil {
		t.Errorf("certificate renewal: %v", err)
	}
	read("the certificate renewal", `SELECT state, last_detail FROM managed_certs WHERE id = $1`, mc.ID)

	rep := Report{ID: idgen.New("rep-"), Name: "binary output", Sections: []byte("[]")}
	if err := s.UpsertReport(ctx, rep, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteReport(context.Background(), rep.ID) })
	rr := ReportRun{ID: idgen.New("rpt-"), ReportID: rep.ID, Name: rep.Name, GeneratedAt: time.Now(), HTML: output, Summary: output, Error: output}
	if err := s.SaveReportRun(ctx, rr); err != nil {
		t.Errorf("report rendering: %v", err)
	}
	if got, err := s.GetReportRun(ctx, rr.ID); err != nil || got == nil || got.HTML != want || got.Summary != want || got.Error != want {
		t.Errorf("the rendering is recorded as %+v (%v)", got, err)
	}
}

// The approvals listed are the newest 200, but one that still waits is always
// among them: nobody can decide what is not shown.
func TestWaitingPlaybookApprovalsAreAlwaysListed(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	mark := idgen.New("pbr-")
	t.Cleanup(func() {
		_, _ = s.pool.Exec(context.Background(), `DELETE FROM playbook_run_pauses WHERE run_id LIKE $1`, mark+"%")
		_, _ = s.pool.Exec(context.Background(), `DELETE FROM playbook_runs WHERE id LIKE $1`, mark+"%")
	})
	for _, q := range []string{
		`INSERT INTO playbook_runs (id, name) SELECT $1 || '-' || g, 'approvals' FROM generate_series(0, 210) g`,
		`INSERT INTO playbook_run_pauses (run_id, step_index, step_name, agent_ids, state, created_at)
		 SELECT $1 || '-' || g, 0, 'approve', '{}', CASE g WHEN 0 THEN 'pending' ELSE 'approved' END, now() - interval '1 day' + g * interval '1 minute'
		 FROM generate_series(0, 210) g`,
	} {
		if _, err := s.pool.Exec(ctx, q, mark); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListPlaybookPauses(ctx, "")
	if err != nil || len(list) != 200 {
		t.Fatalf("%d listed, %v", len(list), err)
	}
	for _, p := range list {
		if p.RunID == mark+"-0" {
			return
		}
	}
	t.Error("the approval still waiting is not listed")
}
