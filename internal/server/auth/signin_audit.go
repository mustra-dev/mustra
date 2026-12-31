package auth

import (
	"context"
	"net/http"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// SignIn is one attempt to get a session, for the audit log.
type SignIn struct {
	// Username is an account that exists, or empty: people type their
	// password into the name field, so a name nobody has is not passed on.
	Username string
	// Identity is who an identity provider vouched for, when that person
	// was refused without an account being looked up.
	Identity string
	Provider string
	Method   string // password | code | recovery code | sso
	IP       string
	OK       bool
	Reason   string
	// Throttled attempts were refused before anything was checked.
	Throttled bool
}

// SetSignInAudit sets who is told about sign-ins.
func (a *Auth) SetSignInAudit(f func(context.Context, SignIn)) { a.signIns = f }

func (a *Auth) recordSignIn(r *http.Request, e SignIn) {
	if a.signIns == nil {
		return
	}
	// Whoever hangs up before the answer is recorded all the same.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	e.IP = ClientIP(r)
	a.signIns(ctx, e)
}

func usernameOf(u *store.User) string {
	if u == nil {
		return ""
	}
	return u.Username
}
