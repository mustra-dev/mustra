package auth

import (
	"context"
	"errors"
	"net/http"

	"github.com/mustra-dev/mustra/internal/store"
)

// ErrSignedOut is Recheck's answer once the credential a request came with is
// no longer good. Any other error says nothing about the credential.
var ErrSignedOut = errors.New("signed out")

// Recheck returns a function that answers again, as often as it is called,
// whom r was sent by, with what they may do by then. RequireAuth decides only
// when a request begins, and a stream goes on for hours after that.
//
// With use, each call counts as use of the session, as a request would.
// Without, the session still ends when nobody has used the console for the
// idle limit.
func (a *Auth) Recheck(r *http.Request, use bool) func(context.Context) (context.Context, error) {
	if _, byToken := TokenPermissions(r.Context()); byToken {
		info, _ := Token(r.Context())
		return func(ctx context.Context) (context.Context, error) {
			if info == nil {
				return nil, ErrSignedOut
			}
			out, err := a.TokenContext(ctx, info.ID)
			if errors.Is(err, ErrTokenNotLive) {
				return nil, ErrSignedOut
			}
			return out, err
		}
	}
	session := ""
	if c, err := r.Cookie(a.cookieName); err == nil && c.Value != "" {
		session = HashSessionToken(c.Value)
	}
	return func(ctx context.Context) (context.Context, error) {
		if session == "" {
			return nil, ErrSignedOut
		}
		var user *store.User
		var err error
		if use {
			user, err = a.store.GetSessionUser(ctx, session, a.sessionIdle)
		} else {
			user, err = a.store.PeekSessionUser(ctx, session, a.sessionIdle)
		}
		if err != nil {
			return nil, err
		}
		if user == nil {
			return nil, ErrSignedOut
		}
		return withUser(ctx, user), nil
	}
}
