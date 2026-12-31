package auth

import (
	"context"
	"fmt"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// signInClaims are the claims a sign-in is judged by. A provider may leave
// the address, the names and the groups out of the ID token and answer them
// at its userinfo endpoint only (OpenID Connect Core, 5.4), so what is
// missing is asked for there. The ID token is signed, so what it says wins.
func (a *Auth) signInClaims(ctx context.Context, p *oidc.Provider, token *oauth2.Token, subject string, claims map[string]any, policy OIDCPolicy) map[string]any {
	wanted := []string{"email", "name", "preferred_username"}
	if len(policy.AllowedGroups) > 0 {
		wanted = append(wanted, policy.groupsClaim())
	}
	missing := false
	for _, c := range wanted {
		missing = missing || emptyClaim(claims[c])
	}
	if p == nil || !missing || p.UserInfoEndpoint() == "" {
		return claims
	}
	more := map[string]any{}
	info, err := p.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err == nil && info.Subject != subject {
		err = fmt.Errorf("it answered for another account")
	}
	if err == nil {
		err = info.Claims(&more)
	}
	if err != nil {
		// The ID token may be enough for the allowlist.
		a.logger.Warn("asking the identity provider's userinfo endpoint failed", "endpoint", p.UserInfoEndpoint(), "error", err)
		return claims
	}
	out := map[string]any{}
	for k, v := range claims {
		out[k] = v
	}
	for _, c := range wanted {
		if emptyClaim(out[c]) && !emptyClaim(more[c]) {
			out[c] = more[c]
			if c == "email" {
				// Of this address, not of one the ID token did not give.
				out["email_verified"] = more["email_verified"]
			}
		}
	}
	return out
}

func emptyClaim(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
	}
	return false
}
