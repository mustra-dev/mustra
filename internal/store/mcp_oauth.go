package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// MCPOAuthClient is a program that may ask people for access to the MCP
// endpoint. Everything but its kind and creation time is its own claim.
type MCPOAuthClient struct {
	ID           string
	Kind         string // registered | metadata
	Name         string
	RedirectURIs []string
	CreatedAt    time.Time
}

// MCPOAuthGrant is one person letting one client reach the MCP endpoint.
type MCPOAuthGrant struct {
	ID          string
	ClientID    string
	ClientName  string
	UserID      string
	Username    string // read from users; not stored
	RedirectURI string
	Resource    string
	Scope       string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	ActivatedAt *time.Time
	LastUsedAt  *time.Time
	RevokedAt   *time.Time
}

// Live reports whether the grant's tokens may still work.
func (g *MCPOAuthGrant) Live(now time.Time) bool {
	return g != nil && g.RevokedAt == nil && g.ExpiresAt.After(now)
}

// MCPOAuthSecret is a stored code or token: its hash and what it is for.
type MCPOAuthSecret struct {
	Hash          string
	Kind          string // code | access | refresh
	GrantID       string
	CodeChallenge string
	ExpiresAt     time.Time
	UsedAt        *time.Time
}

const (
	MCPSecretCode    = "code"
	MCPSecretAccess  = "access"
	MCPSecretRefresh = "refresh"
)

// RegisterMCPOAuthClient stores a client that registered itself. Anybody
// can register, so clients nobody ever let in are kept only up to
// keepUnused of them: the oldest make room.
func (s *Store) RegisterMCPOAuthClient(ctx context.Context, c MCPOAuthClient, keepUnused int) error {
	if _, err := s.pool.Exec(ctx, `INSERT INTO mcp_oauth_clients (id, kind, name, redirect_uris) VALUES ($1, 'registered', $2, $3)`,
		c.ID, c.Name, c.RedirectURIs); err != nil {
		return fmt.Errorf("register mcp client: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
DELETE FROM mcp_oauth_clients WHERE id IN (
  SELECT c.id FROM mcp_oauth_clients c
  WHERE NOT EXISTS (SELECT 1 FROM mcp_oauth_grants g WHERE g.client_id = c.id)
  ORDER BY c.created_at DESC, c.id OFFSET $1)`, keepUnused); err != nil {
		return fmt.Errorf("trim unused mcp clients: %w", err)
	}
	return nil
}

// GetMCPOAuthClient returns nil when there is no such client.
func (s *Store) GetMCPOAuthClient(ctx context.Context, id string) (*MCPOAuthClient, error) {
	var c MCPOAuthClient
	err := s.pool.QueryRow(ctx, `SELECT id, kind, name, redirect_uris, created_at FROM mcp_oauth_clients WHERE id = $1`, id).
		Scan(&c.ID, &c.Kind, &c.Name, &c.RedirectURIs, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp client: %w", err)
	}
	return &c, nil
}

// CreateMCPOAuthGrant stores a grant together with the code that activates
// it, and with its client when that is known only by its metadata document.
func (s *Store) CreateMCPOAuthGrant(ctx context.Context, c MCPOAuthClient, g MCPOAuthGrant, code MCPOAuthSecret) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if c.Kind == "metadata" {
			if _, err := tx.Exec(ctx, `INSERT INTO mcp_oauth_clients (id, kind, name, redirect_uris) VALUES ($1, 'metadata', $2, $3)
ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, redirect_uris = EXCLUDED.redirect_uris`, c.ID, c.Name, c.RedirectURIs); err != nil {
				return fmt.Errorf("save mcp client: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mcp_oauth_grants (id, client_id, client_name, user_id, redirect_uri, resource, scope, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, g.ID, g.ClientID, g.ClientName, g.UserID, g.RedirectURI, g.Resource, g.Scope, g.ExpiresAt); err != nil {
			return fmt.Errorf("create mcp grant: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mcp_oauth_secrets (hash, kind, grant_id, code_challenge, expires_at) VALUES ($1, 'code', $2, $3, $4)`,
			code.Hash, g.ID, code.CodeChallenge, code.ExpiresAt); err != nil {
			return fmt.Errorf("store mcp code: %w", err)
		}
		return nil
	})
}

// AddMCPOAuthTokens stores a new pair of token hashes for a grant.
func (s *Store) AddMCPOAuthTokens(ctx context.Context, grantID string, tokens ...MCPOAuthSecret) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, t := range tokens {
			if _, err := tx.Exec(ctx, `INSERT INTO mcp_oauth_secrets (hash, kind, grant_id, expires_at) VALUES ($1, $2, $3, $4)`,
				t.Hash, t.Kind, grantID, t.ExpiresAt); err != nil {
				return fmt.Errorf("store mcp token: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE mcp_oauth_grants SET activated_at = COALESCE(activated_at, now()) WHERE id = $1`, grantID); err != nil {
			return fmt.Errorf("activate mcp grant: %w", err)
		}
		return nil
	})
}

const mcpGrantColumns = `g.id, g.client_id, g.client_name, g.user_id, COALESCE(u.username, ''), g.redirect_uri, g.resource, g.scope,
  g.created_at, g.expires_at, g.activated_at, g.last_used_at, g.revoked_at`

func scanMCPGrant(row pgx.Row, more ...any) (*MCPOAuthGrant, error) {
	var g MCPOAuthGrant
	if err := row.Scan(append([]any{&g.ID, &g.ClientID, &g.ClientName, &g.UserID, &g.Username, &g.RedirectURI, &g.Resource, &g.Scope,
		&g.CreatedAt, &g.ExpiresAt, &g.ActivatedAt, &g.LastUsedAt, &g.RevokedAt}, more...)...); err != nil {
		return nil, err
	}
	return &g, nil
}

// FindMCPOAuthSecret returns the stored secret with this hash and its
// grant, whether or not either is still good, or nils.
func (s *Store) FindMCPOAuthSecret(ctx context.Context, kind, hash string) (*MCPOAuthSecret, *MCPOAuthGrant, error) {
	sec := MCPOAuthSecret{Hash: hash, Kind: kind}
	g, err := scanMCPGrant(s.pool.QueryRow(ctx, `SELECT `+mcpGrantColumns+`, t.code_challenge, t.expires_at, t.used_at
FROM mcp_oauth_secrets t JOIN mcp_oauth_grants g ON g.id = t.grant_id LEFT JOIN users u ON u.id = g.user_id
WHERE t.hash = $1 AND t.kind = $2`, hash, kind), &sec.CodeChallenge, &sec.ExpiresAt, &sec.UsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("find mcp token: %w", err)
	}
	sec.GrantID = g.ID
	return &sec, g, nil
}

// SpendMCPOAuthSecret marks a code or refresh token used. Of any number of
// simultaneous callers exactly one gets true.
func (s *Store) SpendMCPOAuthSecret(ctx context.Context, hash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mcp_oauth_secrets SET used_at = now() WHERE hash = $1 AND used_at IS NULL AND kind <> 'access'`, hash)
	if err != nil {
		return false, fmt.Errorf("spend mcp token: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// GetMCPOAuthGrant returns nil when there is no such grant.
func (s *Store) GetMCPOAuthGrant(ctx context.Context, id string) (*MCPOAuthGrant, error) {
	g, err := scanMCPGrant(s.pool.QueryRow(ctx, `SELECT `+mcpGrantColumns+` FROM mcp_oauth_grants g LEFT JOIN users u ON u.id = g.user_id WHERE g.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp grant: %w", err)
	}
	return g, nil
}

// ListMCPOAuthGrants lists the grants in force, one person's or (with an
// empty userID) everybody's.
func (s *Store) ListMCPOAuthGrants(ctx context.Context, userID string) ([]MCPOAuthGrant, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mcpGrantColumns+` FROM mcp_oauth_grants g LEFT JOIN users u ON u.id = g.user_id
WHERE g.activated_at IS NOT NULL AND g.revoked_at IS NULL AND g.expires_at > now() AND ($1 = '' OR g.user_id = $1)
ORDER BY g.created_at DESC, g.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list mcp grants: %w", err)
	}
	defer rows.Close()
	var out []MCPOAuthGrant
	for rows.Next() {
		g, err := scanMCPGrant(rows)
		if err != nil {
			return nil, fmt.Errorf("scan mcp grant: %w", err)
		}
		out = append(out, *g)
	}
	return out, rows.Err()
}

// RevokeMCPOAuthGrant ends a grant and every token under it. It reports
// whether the grant was in force until now.
func (s *Store) RevokeMCPOAuthGrant(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mcp_oauth_grants SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, fmt.Errorf("revoke mcp grant: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// TouchMCPOAuthGrant records that a grant was used, at most once a minute:
// a client calls many tools in a row.
func (s *Store) TouchMCPOAuthGrant(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mcp_oauth_grants SET last_used_at = now()
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return err
}

// PruneMCPOAuth deletes what no longer does anything: grants nobody
// completed and expired codes and tokens after a day, ended grants after
// thirty, and clients without any grant a day after they registered. A
// spent refresh token stays as long as its grant is in force and it would
// have been valid itself, so using it again is still noticed.
func (s *Store) PruneMCPOAuth(ctx context.Context, now time.Time) (int64, error) {
	day, month := now.Add(-24*time.Hour), now.Add(-30*24*time.Hour)
	var n int64
	for _, q := range []struct {
		sql string
		arg []any
	}{
		{`DELETE FROM mcp_oauth_secrets WHERE expires_at < $1`, []any{day}},
		{`DELETE FROM mcp_oauth_grants WHERE (activated_at IS NULL AND created_at < $1) OR revoked_at < $2 OR expires_at < $2`, []any{day, month}},
		{`DELETE FROM mcp_oauth_clients c WHERE c.created_at < $1 AND NOT EXISTS (SELECT 1 FROM mcp_oauth_grants g WHERE g.client_id = c.id)`, []any{day}},
	} {
		tag, err := s.pool.Exec(ctx, q.sql, q.arg...)
		if err != nil {
			return n, fmt.Errorf("prune mcp oauth: %w", err)
		}
		n += tag.RowsAffected()
	}
	return n, nil
}
