package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// How a playbook run ends.
//
// A run's endpoints do not walk their steps together: some fail before an
// approval step, some wait at it, some reach it after it was decided. So no
// single walk can say how the run went. Whichever is the last to stop reads
// the recorded steps of every endpoint and settles the run from those.

// playbookWalks counts, per run, what is still walking endpoints through it
// in this process.
type playbookWalks struct {
	mu     sync.Mutex
	active map[string]int
}

func (w *playbookWalks) begin(runID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.active == nil {
		w.active = map[string]int{}
	}
	w.active[runID]++
}

// end calls settle when that was the last one, before another can begin, and
// then what settle returns, which may take its time.
func (w *playbookWalks) end(runID string, settle func() (announce func())) {
	announce := func() {}
	func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.active[runID]--; w.active[runID] > 0 {
			return
		}
		delete(w.active, runID)
		announce = settle()
	}()
	announce()
}

// playbookClaim is what a playbook's run holds in s.runs while it walks.
func playbookClaim(playbookID string) string { return "playbook:" + playbookID }

// playbookEndpointClaim is that of a run a finding started, which is about
// one endpoint: several may go on at once.
func playbookEndpointClaim(playbookID, agentID string) string {
	return playbookClaim(playbookID) + "@" + agentID
}

// claimApprovedRun takes a run's claim again for the steps after an approval:
// the run let go of it while it waited, and another may have started since.
func (s *Server) claimApprovedRun(ctx context.Context, p store.PlaybookPause) (release func(), err error) {
	run, err := s.store.GetPlaybookRun(ctx, p.RunID)
	if err != nil {
		return nil, err
	}
	if run == nil {
		return nil, httpError{code: http.StatusNotFound, msg: "no such parked run"}
	}
	claim := playbookClaim(run.PlaybookID)
	if run.TriggeredBy == findingTriggerActor && len(p.AgentIDs) == 1 {
		claim = playbookEndpointClaim(run.PlaybookID, p.AgentIDs[0])
	}
	if !s.runs.claimFor(claim, run.ID) {
		return nil, httpError{code: http.StatusConflict,
			msg: run.Name + " has been started again and is still running: approve this run when that one has finished"}
	}
	return func() { s.runs.release(claim) }, nil
}

// stepInterrupted is the status of a step a server restart cut short. It
// counts against the endpoint whatever the step says about failing: the steps
// after it never ran.
const stepInterrupted = "interrupted"

const restartedDetail = "the server restarted during this run, so the remaining steps were not started"

// walkEndpoints takes endpoints through a run's steps from step from on, and
// settles the run if nothing else is still walking it. The caller has called
// s.walks.begin.
func (s *Server) walkEndpoints(ctx context.Context, runID, name string, steps []playbookStep, targets []store.AgentRecord, who string, from int) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, playbookConcurrency)
	for _, target := range targets {
		wg.Add(1)
		go func(target store.AgentRecord) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s.walkPlaybook(ctx, runID, steps, target, who, from)
		}(target)
	}
	wg.Wait()
	s.endWalk(ctx, runID, name, steps)
}

// endWalk ends one walk through a run and settles the run if it was the last.
// A run that could not be settled would stand as it is until the server
// restarts, so that is tried again.
func (s *Server) endWalk(ctx context.Context, runID, name string, steps []playbookStep) {
	for again := true; again; {
		again = false
		s.walks.end(runID, func() func() {
			announce, err := s.settlePlaybookRun(ctx, runID, name, steps)
			if err != nil {
				s.logger.Warn("playbook: could not settle a run; trying again", "run_id", runID, "error", err)
				again = true
			}
			return announce
		})
		if again {
			if !s.playbookRetryWait(ctx) {
				return
			}
			s.walks.begin(runID)
		}
	}
}

// playbookRetry is how long a playbook run waits before it tries again what
// the database did not do.
const playbookRetry = 10 * time.Second

// playbookRetryWait waits that long, and reports false when the server stops.
func (s *Server) playbookRetryWait(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(cmp.Or(s.playbookRetryEvery, playbookRetry)):
		return true
	}
}

// untilStored repeats what a decided run cannot go on without.
func (s *Server) untilStored(ctx context.Context, runID, what string, do func() error) bool {
	for {
		err := do()
		if err == nil {
			return true
		}
		s.logger.Warn("playbook: could not "+what+"; trying again", "run_id", runID, "error", err)
		if !s.playbookRetryWait(ctx) {
			return false
		}
	}
}

// playbookTally counts a run's endpoints by how they stand: through every
// step, or waiting at an approval. The rest did not get to the end.
func playbookTally(steps []playbookStep, rows []store.PlaybookStepResult) (succeeded, waiting int) {
	type endpoint struct{ through, failed, waiting bool }
	byAgent := map[string]*endpoint{}
	for _, r := range rows {
		e := byAgent[r.AgentID]
		if e == nil {
			e = &endpoint{}
			byAgent[r.AgentID] = e
		}
		if r.StepIndex < 0 || r.StepIndex >= len(steps) {
			continue
		}
		step := steps[r.StepIndex]
		switch r.Status {
		case "waiting":
			e.waiting = true
			continue
		case "running":
			continue
		case "succeeded", "skipped":
		case stepInterrupted:
			e.failed = true
		default:
			// "failed", or how a published package's job ended without
			// succeeding: timed out, expired, cancelled, unsupported.
			// Only a failure the author did not anticipate; see walkPlaybook.
			// A refused approval always stops the endpoint.
			e.failed = e.failed || step.Kind == "approval" || step.OnFailure != "continue"
		}
		if r.StepIndex == len(steps)-1 {
			e.through = true
		}
	}
	for _, e := range byAgent {
		switch {
		case e.waiting:
			waiting++
		case e.through && !e.failed:
			succeeded++
		}
	}
	return succeeded, waiting
}

// settlePlaybookRun records where a run stands once nothing is walking it:
// waiting for an approval, or finished. announce tells people.
func (s *Server) settlePlaybookRun(ctx context.Context, runID, name string, steps []playbookStep) (announce func(), err error) {
	nobody := func() {}
	run, err := s.store.GetPlaybookRun(ctx, runID)
	if err != nil {
		return nobody, err
	}
	if run == nil {
		s.logger.Warn("playbook: a run to settle is gone", "run_id", runID)
		return nobody, nil
	}
	rows, err := s.store.ListPlaybookStepResults(ctx, runID)
	if err != nil {
		return nobody, err
	}
	okCnt, parked := playbookTally(steps, rows)

	// A run with endpoints waiting at an approval step is not finished, and
	// must not be recorded as though it were. It stays open, and the
	// decision, which may come tomorrow, after a restart, resumes it from
	// the database rather than from a goroutine still being alive.
	if parked > 0 {
		if err := s.store.SetPlaybookRunStatus(ctx, runID, "awaiting_approval"); err != nil {
			return nobody, err
		}
		s.logger.Info("playbook run parked for approval", "playbook", name, "run_id", runID, "waiting", parked)
		return func() {
			s.notifyRequest(ctx, "notice", playbooksSource, name+" is waiting for approval",
				fmt.Sprintf("%d endpoint(s) have reached an approval step.", parked), "/playbooks#approvals", "playbook", runID, true)
		}, nil
	}

	badCnt := max(run.AgentCount-okCnt, 0)
	status := playbookRunStatus(okCnt, badCnt)
	finished, err := s.store.FinishPlaybookRun(ctx, runID, status)
	if err != nil {
		return nobody, err
	}
	s.logger.Info("playbook run finished", "playbook", name, "run_id", runID,
		"status", status, "succeeded", okCnt, "failed", badCnt)
	if !finished {
		return nobody, nil
	}
	return func() {
		outcome, severity := completedOutcome(okCnt, badCnt)
		s.emitCompleted("playbook", "Playbook finished: "+name, outcome, severity,
			fmt.Sprintf("%d of %d endpoints succeeded", okCnt, okCnt+badCnt), name, "/playbooks",
			map[string]any{"succeeded": okCnt, "failed": badCnt, "total": okCnt + badCnt, "run_id": runID})
		if badCnt > 0 {
			s.notify(ctx, "warning", playbooksSource,
				fmt.Sprintf("%s finished %s", name, status),
				fmt.Sprintf("%d of %d endpoints did not complete every step.", badCnt, okCnt+badCnt),
				"/playbooks#runs")
		}
	}, nil
}

// closeInterruptedPlaybookRuns settles the runs the last server process left
// open. Nothing walks them any more, so they would say "running" for ever. The
// steps are not taken up again: the one that was running may have done its
// work, and a restart or an install must not happen twice. Endpoints waiting
// for an approval keep waiting.
func (s *Server) closeInterruptedPlaybookRuns(ctx context.Context) {
	ids, err := s.store.OpenPlaybookRunIDs(ctx)
	if err != nil {
		s.logger.Warn("playbook: could not look for interrupted runs", "error", err)
		return
	}
	cut := 0
	for _, id := range ids {
		interrupted, err := s.closeInterruptedPlaybookRun(ctx, id)
		if err != nil {
			s.logger.Warn("playbook: could not close an interrupted run", "run_id", id, "error", err)
			continue
		}
		if interrupted {
			cut++
		}
	}
	if cut > 0 {
		s.notify(ctx, "warning", playbooksSource, "A server restart interrupted playbook runs",
			fmt.Sprintf("%d run(s) were stopped part of the way. Their endpoints were not taken through the remaining steps.", cut), "/playbooks#runs")
	}
}

func (s *Server) closeInterruptedPlaybookRun(ctx context.Context, runID string) (interrupted bool, err error) {
	run, err := s.store.GetPlaybookRun(ctx, runID)
	if err != nil || run == nil {
		return false, err
	}
	var steps []playbookStep
	if err := json.Unmarshal(run.Steps, &steps); err != nil || len(steps) == 0 {
		_, err := s.store.FinishPlaybookRun(ctx, runID, "failed")
		return true, err
	}
	rows, err := s.store.ListPlaybookStepResults(ctx, runID)
	if err != nil {
		return false, err
	}
	pending, err := s.store.PendingPlaybookPauses(ctx, runID)
	if err != nil {
		return false, err
	}
	stillWaits := func(r store.PlaybookStepResult) bool {
		return r.Status == "waiting" && slices.ContainsFunc(pending, func(p store.PlaybookPause) bool {
			return p.StepIndex == r.StepIndex && slices.Contains(p.AgentIDs, r.AgentID)
		})
	}
	last := map[string]store.PlaybookStepResult{}
	for _, r := range rows {
		if l, ok := last[r.AgentID]; !ok || r.StepIndex > l.StepIndex {
			last[r.AgentID] = r
		}
	}
	interrupted = len(last) < run.AgentCount
	for _, r := range last {
		if stillWaits(r) {
			continue
		}
		open := r.Status == "running" || r.Status == "waiting"
		if !open {
			if r.StepIndex >= len(steps)-1 {
				continue // it was through
			}
			// Between two steps: the next one is the one that was cut.
			r.StepIndex++
			r.StepName, r.Kind = steps[r.StepIndex].label(r.StepIndex), steps[r.StepIndex].Kind
			if err := s.store.StartPlaybookStep(ctx, r); err != nil {
				return true, err
			}
		}
		interrupted = true
		detail := restartedDetail
		if r.Status == "running" {
			detail = "the server restarted while this step was running; the endpoint may have finished it"
		}
		if err := s.store.FinishPlaybookStep(ctx, runID, r.AgentID, r.StepIndex, stepInterrupted, detail); err != nil {
			return true, err
		}
		s.skipPlaybookSteps(ctx, runID, steps, r.AgentID, r.Hostname, r.StepIndex+1, restartedDetail)
	}
	// One notice for all of them instead of one each.
	_, err = s.settlePlaybookRun(ctx, runID, run.Name, steps)
	return interrupted, err
}

// skipPlaybookSteps records every step from from on as skipped, with the
// reason, rather than leaving them absent: "why did nobody get the reboot" is
// answered by a row, and not at all by a gap in the table.
func (s *Server) skipPlaybookSteps(ctx context.Context, runID string, steps []playbookStep, agentID, hostname string, from int, why string) {
	for j := from; j < len(steps); j++ {
		_ = s.store.RecordSkippedPlaybookStep(ctx, store.PlaybookStepResult{
			RunID: runID, AgentID: agentID, Hostname: hostname,
			StepIndex: j, StepName: steps[j].label(j), Kind: steps[j].Kind,
		}, why)
	}
}
