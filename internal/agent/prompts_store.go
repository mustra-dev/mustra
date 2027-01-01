package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The message and the survey waiting for the person here, kept over a restart
// of the agent: an agent update or a reboot is exactly when nobody has got to
// them yet, and the server asks once.

type storedPrompts struct {
	Notification   *proto.EndUserNotification `json:"notification,omitempty"`
	ShownAt        time.Time                  `json:"shown_at,omitzero"`
	PostponedUntil time.Time                  `json:"postponed_until,omitzero"`
	Survey         *proto.SurveyPrompt        `json:"survey,omitempty"`
	SurveyShownAt  time.Time                  `json:"survey_shown_at,omitzero"`
	From           bootMark                   `json:"from,omitzero"`
}

// localDeadline is a message's deadline by this endpoint's clock. With one
// hours ahead it had passed on arrival, and nobody was shown the message.
func localDeadline(deadline *time.Time, sentAt, now time.Time) *time.Time {
	if deadline == nil || sentAt.IsZero() || now.Sub(sentAt).Abs() <= clockOff {
		return deadline
	}
	local := deadline.Add(now.Sub(sentAt))
	return &local
}

func (a *Agent) savePrompts() {
	if a.store == nil {
		return
	}
	// Read and written under one lock, so that two changes at once cannot
	// leave the older state on disk.
	a.promptsMu.Lock()
	defer a.promptsMu.Unlock()
	s := storedPrompts{From: markBoot(context.Background())}
	a.notification.mu.RLock()
	s.Notification, s.ShownAt, s.PostponedUntil = a.notification.msg, a.notification.shownAt, a.notification.postponeUnti
	a.notification.mu.RUnlock()
	a.survey.mu.RLock()
	s.Survey, s.SurveyShownAt = a.survey.prompt, a.survey.shownAt
	a.survey.mu.RUnlock()
	raw, err := json.Marshal(s)
	if err == nil {
		err = a.store.SavePrompts(raw)
	}
	if err != nil {
		a.logger.Warn("the message for the user will not survive an agent restart", "error", err)
	}
}

// loadPrompts puts back what was still waiting. boot is when the endpoint
// last started, zero when unknown. It returns the restart prompt that start
// satisfied, for the caller to report once it is connected.
func (a *Agent) loadPrompts(ctx context.Context, now, boot time.Time) (restarted *proto.EndUserNotification) {
	raw, err := a.store.LoadPrompts()
	if err != nil || len(raw) == 0 {
		return nil
	}
	var s storedPrompts
	if err := json.Unmarshal(raw, &s); err != nil {
		a.logger.Warn("could not read the stored messages for the user", "error", err)
		return nil
	}
	// One whose deadline has passed is not shown, and comes back all the same:
	// followPrompts reports it as not answered.
	if m := s.Notification; m != nil {
		rebooted := s.From.restartedSince(ctx, boot.After(s.ShownAt)) && (m.Deadline == nil || !now.After(*m.Deadline))
		switch {
		case rebooted && m.Kind == proto.EUNKindRestart:
			restarted = m
		case rebooted && opensSoftwareUpdate(m):
			// The restart may have installed that update; asking for it
			// again would be wrong more often than right.
		default:
			a.notification.mu.Lock()
			a.notification.msg, a.notification.shownAt, a.notification.postponeUnti = m, s.ShownAt, s.PostponedUntil
			a.notification.mu.Unlock()
		}
	}
	if p := s.Survey; p != nil {
		a.survey.mu.Lock()
		a.survey.prompt, a.survey.shownAt = p, s.SurveyShownAt
		a.survey.mu.Unlock()
	}
	return restarted
}

// promptCheckEvery is how soon the end of a postponement or a deadline is seen.
const promptCheckEvery = 30 * time.Second

// followPrompts does what falls due while a message or a survey waits for the
// person here.
func (a *Agent) followPrompts(ctx context.Context) {
	tick := time.NewTicker(promptCheckEvery)
	defer tick.Stop()
	for {
		a.checkPrompts(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// checkPrompts reports what was not answered in time, and shows a message again
// when its postponement has ended: the window alone would wait for somebody to
// open it.
func (a *Agent) checkPrompts(ctx context.Context, now time.Time) {
	const why = "not answered before its deadline"
	if m := a.notification.takeExpired(now); m != nil {
		a.reportUnanswered(ctx, "end_user_notification", m.RunID, m.ActionID, why)
		a.savePrompts()
	}
	if p := a.survey.takeExpired(now); p != nil {
		a.reportUnanswered(ctx, "survey", p.RunID, p.ActionID, why)
		a.savePrompts()
	}
	if m := a.notification.takeDue(now); m != nil {
		a.savePrompts()
		a.nativeToast(ctx, m)
	}
}

// reportUnanswered closes a message or a survey that can no longer be answered.
// OK, because nothing went wrong: a server from before 1.48.0, which does not
// know the status, would otherwise announce a failed patch run.
func (a *Agent) reportUnanswered(ctx context.Context, kind, runID, actionID, detail string) {
	if actionID == "" {
		return
	}
	a.reportActionResult(ctx, proto.AgentActionResult{
		RunID: runID, ActionID: actionID, Kind: kind, OK: true, Status: proto.PromptExpired, Detail: detail,
	})
}

func opensSoftwareUpdate(m *proto.EndUserNotification) bool {
	for _, b := range m.Buttons {
		if b.Action == actionOpenSoftwareUpdate {
			return true
		}
	}
	return false
}

// openPromptActions are the actions whose answer can still come, which the
// server must not close as lost with the previous process.
func (a *Agent) openPromptActions(restarted *proto.EndUserNotification) []string {
	var ids []string
	add := func(id string) {
		if id != "" {
			ids = append(ids, id)
		}
	}
	if restarted != nil {
		add(restarted.ActionID)
	}
	if m, _ := a.notification.get(); m != nil {
		add(m.ActionID)
	}
	if p := a.survey.get(); p != nil {
		add(p.ActionID)
	}
	return ids
}

// reportRestarted answers a restart prompt with the restart that happened,
// then forgets it. In that order: reporting twice is harmless, never is not.
func (a *Agent) reportRestarted(ctx context.Context, m *proto.EndUserNotification) {
	if m == nil {
		return
	}
	a.reportActionResult(ctx, proto.AgentActionResult{
		RunID: m.RunID, ActionID: m.ActionID, Kind: "end_user_notification",
		OK: true, Detail: "the endpoint restarted",
	})
	a.savePrompts()
}
