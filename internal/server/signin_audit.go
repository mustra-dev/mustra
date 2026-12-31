package server

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// Anybody who can reach the sign-in page can fail on it as often as they
// like, so failures get a limited number of rows: the first ones in a window
// each have their own, and the rest share one when the window ends.
const (
	signInFailureWindow = 10 * time.Minute
	signInFailureRows   = 20
	signInNamesListed   = 20
)

type signInFailures struct {
	mu        sync.Mutex
	open      bool
	rows      int
	more      int
	accounts  []string
	addresses []string
}

// listed reports whether a failure gets a row of its own, and counts it
// otherwise. closing is called once per window, when it opens.
func (f *signInFailures) listed(e auth.SignIn, closing func()) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.open {
		f.open = true
		closing()
	}
	// Refused unread, an attempt says nothing the one before it did not.
	if !e.Throttled && f.rows < signInFailureRows {
		f.rows++
		return true
	}
	f.more++
	f.accounts = addName(f.accounts, e.Username)
	f.addresses = addName(f.addresses, e.IP)
	return false
}

func addName(names []string, n string) []string {
	if n == "" || len(names) >= signInNamesListed || slices.Contains(names, n) {
		return names
	}
	return append(names, n)
}

func (s *Server) auditSignIn(ctx context.Context, e auth.SignIn) {
	detail := map[string]any{"method": e.Method, "from": e.IP}
	if e.Provider != "" {
		detail["provider"] = e.Provider
	}
	if e.OK {
		s.audit(ctx, auditEvent{Action: "auth.sign_in", Actor: e.Username, Target: e.Username, Detail: detail})
		return
	}
	if !s.signInFailures.listed(e, func() { time.AfterFunc(signInFailureWindow, s.closeSignInFailures) }) {
		return
	}
	detail["reason"] = safeTruncate(e.Reason, 300)
	target := firstNonEmpty(e.Username, safeTruncate(e.Identity, 200), "unknown account")
	// The actor stays empty: a failed sign-in does not show who it was.
	s.audit(ctx, auditEvent{Action: "auth.sign_in_failed", Target: target, Outcome: "denied", Severity: "notice", Detail: detail})
}

// closeSignInFailures ends a window, with one row for the failures that had
// none.
func (s *Server) closeSignInFailures() {
	f := &s.signInFailures
	f.mu.Lock()
	more, accounts, addresses := f.more, f.accounts, f.addresses
	f.open, f.rows, f.more, f.accounts, f.addresses = false, 0, 0, nil, nil
	f.mu.Unlock()
	if more == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.audit(ctx, auditEvent{Action: "auth.sign_in_failed", Target: "more attempts", Outcome: "denied", Severity: "warning",
		Detail: map[string]any{"attempts": more, "accounts": accounts, "from": addresses}})
}
