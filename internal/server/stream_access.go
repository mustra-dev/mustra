package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// streamRecheckEvery is how long a stream can outlast the access it was
// opened with.
const streamRecheckEvery = 15 * time.Second

// whileAllowed returns r's context for a request that stays open: it also
// ends once the caller has signed out, was deactivated or had their token
// revoked, or once allowed, if there is one, says no for what they may do by
// then. use is as for auth.Recheck. A check that fails ends nothing: a
// restart of the database is no reason to cut everybody's streams.
func (s *Server) whileAllowed(r *http.Request, use bool, allowed func(context.Context) (bool, error)) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(r.Context())
	if s.auth == nil { // only in tests of a handler alone
		return ctx, cancel
	}
	every := s.streamRecheck
	if every <= 0 {
		every = streamRecheckEvery
	}
	recheck := s.auth.Recheck(r, use)
	check := func() (bool, error) {
		now, err := recheck(ctx)
		if errors.Is(err, auth.ErrSignedOut) {
			return false, nil
		}
		if err != nil || allowed == nil {
			return err == nil, err
		}
		return allowed(now)
	}
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			ok, err := check()
			switch {
			case ctx.Err() != nil:
				return
			case err != nil:
				s.logger.Warn("an open stream's access could not be checked", "path", r.URL.Path, "error", err)
			case !ok:
				cancel()
				return
			}
		}
	}()
	return ctx, cancel
}

// mayUseRemoteSession reports whether the caller may still have the desktop
// of a remote session open, by the checks opening it made.
func (s *Server) mayUseRemoteSession(ctx context.Context, id string) (bool, error) {
	if ok, err := s.auth.HasPermission(ctx, auth.CurrentUser(ctx), auth.PermDeployManage); err != nil || !ok {
		return false, err
	}
	rs, err := s.store.GetRemoteSession(ctx, id)
	if err != nil || rs == nil {
		return false, err
	}
	scope, err := s.endpointScope(ctx)
	if err != nil {
		return false, err
	}
	ceiling, err := s.actionCeiling(ctx, "shell")
	if err != nil {
		return false, err
	}
	return (scope == nil || scope[rs.AgentID]) && (ceiling == nil || ceiling[rs.AgentID]), nil
}
