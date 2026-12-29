package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// AnsibleFileSet is an uploaded archive an Ansible policy sends with its
// playbook: roles, templates, files. It is named by its checksum, so the same
// files are stored once. It is a few megabytes at most and lives in the
// database, where a backup of the policies has it too.
type AnsibleFileSet struct {
	SHA256    string    `json:"sha256"`
	Name      string    `json:"name"`
	Size      int64     `json:"size"`
	Files     []string  `json:"files"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

// SaveAnsibleFileSet stores an archive and removes those no policy has used
// for a day: an upload is saved before the policy that names it.
func (s *Store) SaveAnsibleFileSet(ctx context.Context, f AnsibleFileSet, data []byte) error {
	if _, err := s.pool.Exec(ctx, `
INSERT INTO enforce_ansible_files (sha256, name, files, data, created_by) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (sha256) DO UPDATE SET created_at = now()`, f.SHA256, f.Name, nonNilStrings(f.Files), data, f.CreatedBy); err != nil {
		return fmt.Errorf("save ansible files: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
DELETE FROM enforce_ansible_files f WHERE f.created_at < now() - interval '1 day'
  AND NOT EXISTS (SELECT 1 FROM enforce_policies p WHERE p.config->'files'->>'sha256' = f.sha256)`); err != nil {
		return fmt.Errorf("remove unused ansible files: %w", err)
	}
	return nil
}

// GetAnsibleFileSet returns what is known of an archive, or nil.
func (s *Store) GetAnsibleFileSet(ctx context.Context, sha string) (*AnsibleFileSet, error) {
	var f AnsibleFileSet
	err := s.pool.QueryRow(ctx, `SELECT sha256, name, octet_length(data), files, created_at, created_by FROM enforce_ansible_files WHERE sha256 = $1`, sha).
		Scan(&f.SHA256, &f.Name, &f.Size, &f.Files, &f.CreatedAt, &f.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get ansible files: %w", err)
	}
	return &f, nil
}

// AnsibleFileSetData is the archive itself, or nil.
func (s *Store) AnsibleFileSetData(ctx context.Context, sha string) ([]byte, error) {
	var data []byte
	err := s.pool.QueryRow(ctx, `SELECT data FROM enforce_ansible_files WHERE sha256 = $1`, sha).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read ansible files: %w", err)
	}
	return data, nil
}
