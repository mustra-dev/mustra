package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ContainerRegistry is a stored login to one container registry, without its
// secret, and how the server's last check with it went.
type ContainerRegistry struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	// SignInHost is the other host the login may be sent to, for a registry
	// whose sign-in service is not on its own; empty for none.
	SignInHost string `json:"sign_in_host,omitempty"`
	// Images is how many different images the endpoints run from it.
	Images int `json:"images"`
	// CheckedAt is when the server last looked for updates there; null when
	// it has not yet.
	CheckedAt *time.Time `json:"checked_at"`
	// Error is why the last check could not answer for some image.
	Error     string    `json:"error,omitempty"`
	CreatedBy string    `json:"created_by"`
	UpdatedAt time.Time `json:"updated_at"`
	// SecretCipher is the sealed password or token.
	SecretCipher []byte `json:"-"`
}

const containerRegistryColumns = `host, username, sign_in_host, images, checked_at, error, created_by, updated_at, secret_cipher`

func scanContainerRegistry(row pgx.CollectableRow) (ContainerRegistry, error) {
	var r ContainerRegistry
	err := row.Scan(&r.Host, &r.Username, &r.SignInHost, &r.Images, &r.CheckedAt, &r.Error, &r.CreatedBy, &r.UpdatedAt, &r.SecretCipher)
	return r, err
}

func (s *Store) ListContainerRegistries(ctx context.Context) ([]ContainerRegistry, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+containerRegistryColumns+` FROM container_registries ORDER BY host`)
	if err != nil {
		return nil, fmt.Errorf("list container registries: %w", err)
	}
	return pgx.CollectRows(rows, scanContainerRegistry)
}

// SaveContainerRegistry stores a login, replacing the host's previous one, and
// forgets how checks with that went.
func (s *Store) SaveContainerRegistry(ctx context.Context, r ContainerRegistry) (*ContainerRegistry, error) {
	rows, err := s.pool.Query(ctx, `INSERT INTO container_registries (host, username, sign_in_host, secret_cipher, created_by) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (host) DO UPDATE SET username=EXCLUDED.username, sign_in_host=EXCLUDED.sign_in_host, secret_cipher=EXCLUDED.secret_cipher, created_by=EXCLUDED.created_by,
		checked_at=NULL, error='', images=0, updated_at=now() RETURNING `+containerRegistryColumns, r.Host, r.Username, r.SignInHost, r.SecretCipher, r.CreatedBy)
	if err != nil {
		return nil, fmt.Errorf("save container registry: %w", err)
	}
	out, err := pgx.CollectExactlyOneRow(rows, scanContainerRegistry)
	if err != nil {
		return nil, fmt.Errorf("save container registry: %w", err)
	}
	return &out, nil
}

// DeleteContainerRegistry reports whether there was one.
func (s *Store) DeleteContainerRegistry(ctx context.Context, host string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM container_registries WHERE host = $1`, host)
	if err != nil {
		return false, fmt.Errorf("delete container registry: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// SetContainerRegistryStatus records a check made with the login as it was
// saved at updatedAt; one replaced meanwhile keeps its own status.
func (s *Store) SetContainerRegistryStatus(ctx context.Context, host string, updatedAt time.Time, images int, failure string) error {
	_, err := s.pool.Exec(ctx, `UPDATE container_registries SET images = $3, error = $4, checked_at = now() WHERE host = $1 AND updated_at = $2`,
		host, updatedAt, images, failure)
	if err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("set container registry status: %w", err)
	}
	return nil
}
