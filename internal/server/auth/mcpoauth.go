package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// Tokens an AI client got by a person signing in and consenting (OAuth 2.1,
// see internal/server/mcp_oauth.go). Such a token is the narrowest kind of
// API token there is: it reaches the MCP endpoint only, and its permissions
// are the granted scope's as far as the person holds them at that moment.

// MCPTokenPrefix marks an OAuth access token.
const MCPTokenPrefix = "mstro_"

// MCPGrantPrefix marks an OAuth grant's ID, where an API token's ID stands
// otherwise (TokenInfo.ID, an approval request's token).
const MCPGrantPrefix = "mcpg-"

// Scopes. Asking files an approval request for somebody else to decide;
// neither scope lets a client change anything itself.
const (
	MCPScopeRead    = "mcp:read"
	MCPScopeRequest = "mcp:request"
)

// MCPScopePermissions is what a space-separated scope may use at most.
func MCPScopePermissions(scope string) []string {
	var out []string
	for _, s := range strings.Fields(scope) {
		switch s {
		case MCPScopeRead:
			out = append(out, PermFleetRead)
		case MCPScopeRequest:
			out = append(out, PermDeployManage, PermPatchesManage)
		}
	}
	return out
}

// SetMCPResource installs the lookup of the MCP endpoint's public URL,
// which is what OAuth tokens are issued for. It answers "" while OAuth is
// turned off, and then no such token works.
func (a *Auth) SetMCPResource(f func(context.Context) string) { a.mcpResource = f }

func (a *Auth) currentMCPResource(ctx context.Context) string {
	if a.mcpResource == nil {
		return ""
	}
	return a.mcpResource(ctx)
}

// authenticateMCPToken is authenticateToken for an OAuth access token.
func (a *Auth) authenticateMCPToken(ctx context.Context, token string) (*store.User, tokenGrant, error) {
	sec, g, err := a.store.FindMCPOAuthSecret(ctx, store.MCPSecretAccess, HashSessionToken(token))
	if err != nil {
		return nil, tokenGrant{}, err
	}
	if sec == nil || !sec.ExpiresAt.After(time.Now()) {
		return nil, tokenGrant{}, ErrTokenNotLive
	}
	user, grant, err := a.mcpGrant(ctx, g)
	if err != nil {
		return nil, tokenGrant{}, err
	}
	if err := a.store.TouchMCPOAuthGrant(ctx, g.ID); err != nil {
		a.logger.Warn("recording mcp client use failed", "grant", g.ID, "error", err)
	}
	return user, grant, nil
}

// mcpGrant decides what a grant may do right now. The person is re-read on
// every use, by the same rules as an API token's creator.
func (a *Auth) mcpGrant(ctx context.Context, g *store.MCPOAuthGrant) (*store.User, tokenGrant, error) {
	resource := a.currentMCPResource(ctx)
	if resource == "" || !g.Live(time.Now()) || g.Resource != resource {
		return nil, tokenGrant{}, ErrTokenNotLive
	}
	user, grant, err := a.grantToken(ctx, store.APITokenCandidate{ID: g.ID, Name: g.ClientName,
		Permissions: MCPScopePermissions(g.Scope), CreatedByID: g.UserID, MCPOnly: true})
	if err != nil {
		return nil, tokenGrant{}, err
	}
	// The person's name, not the client's: the client chose its own, and
	// this one stands in the audit log and on approval requests.
	user.Username = "mcp:" + grant.info.CreatorUsername
	return user, grant, nil
}

// mcpGrantContext is TokenContext for an OAuth grant.
func (a *Auth) mcpGrantContext(ctx context.Context, id string) (context.Context, error) {
	g, err := a.store.GetMCPOAuthGrant(ctx, id)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, ErrTokenNotLive
	}
	user, grant, err := a.mcpGrant(ctx, g)
	if err != nil {
		return nil, err
	}
	return WithToken(withUser(ctx, user), grant.perms, grant.info), nil
}

// challengeMCP tells a client that came to the MCP endpoint without a valid
// token where to get one (RFC 9728), while OAuth is on.
func (a *Auth) challengeMCP(w http.ResponseWriter, r *http.Request, invalid bool) {
	if r.URL.Path != MCPPath {
		return
	}
	resource := a.currentMCPResource(r.Context())
	if resource == "" {
		return
	}
	v := `Bearer resource_metadata="` + strings.TrimSuffix(resource, MCPPath) + "/.well-known/oauth-protected-resource" + MCPPath + `", scope="` + MCPScopeRead + `"`
	if invalid {
		v += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", v)
}
