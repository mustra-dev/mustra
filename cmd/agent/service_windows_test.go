//go:build windows

package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"golang.org/x/sys/windows/svc"
)

// Stopped sent from Execute reaches the service manager with exit code 0,
// before the code Execute returns. The agent that had failed then counted as
// stopped on purpose, and was not started again.
func TestAFailedServiceIsNotReportedAsStoppedCleanly(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		code uint32
	}{{"failed", errors.New("the store is locked"), 1}, {"ended", nil, 0}} {
		s := &agentService{run: func(context.Context) error { return c.err }, logger: slog.New(slog.DiscardHandler)}
		changes := make(chan svc.Status, 8)
		if _, code := s.Execute(nil, make(chan svc.ChangeRequest), changes); code != c.code {
			t.Errorf("%s: exit code %d, want %d", c.name, code, c.code)
		}
		close(changes)
		for st := range changes {
			if st.State == svc.Stopped {
				t.Errorf("%s: Execute reported Stopped itself", c.name)
			}
		}
	}
}
