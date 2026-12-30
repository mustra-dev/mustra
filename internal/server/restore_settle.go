package server

import (
	"context"
	"fmt"
)

// settleRestore stops what a restored database still lists as outstanding,
// at the first start after a restore. A failure stops the start, which the
// restart policy tries again: going on would do that work a second time.
func (s *Server) settleRestore(ctx context.Context) error {
	r, err := s.store.SettleRestore(ctx)
	if err != nil || r == nil {
		return err
	}
	s.logger.Warn("settled a restored database", "stopped", *r)
	if r.Total() == 0 {
		return nil
	}
	s.audit(ctx, auditEvent{Action: "backup.restore_settled", Actor: "server", Target: "outstanding work", Severity: "notice",
		Detail: map[string]any{"one_time_schedules": r.OneTime, "recurring_schedules": r.Recurring, "queued_deployments": r.DeployJobs,
			"waiting_actions": r.Waiting, "rollouts": r.Rollouts, "mdm_commands": r.MDM, "armed_installs": r.Installs}})
	body := "It was outstanding when the backup was taken and may have been done since."
	for _, k := range []struct {
		n    int64
		what string
	}{
		{r.OneTime, "one-time schedule(s) whose time had passed were turned off"},
		{r.Recurring, "overdue schedule(s) were moved to their next time"},
		{r.DeployJobs + r.Waiting, "queued deployment(s) and waiting patch job(s) were cancelled"},
		{r.Rollouts, "rollout(s) were halted"},
		{r.MDM, "Apple MDM command(s) were cancelled"},
		{r.Installs, "armed install(s) were disarmed"},
	} {
		if k.n > 0 {
			body += fmt.Sprintf(" %d %s.", k.n, k.what)
		}
	}
	s.notify(ctx, "warning", "backup", "The restore stopped outstanding work", body+" Start again what is still needed.", "/backup")
	return nil
}
