package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Bounds on what one person's conversations can take up. Past them the
// oldest goes: whole conversations by last use, then turns within one.
const (
	AIConversationsPerUser    = 50
	AIConversationMaxBytes    = 256 << 10
	AIConversationMaxMessages = 200
)

// AIConversation is a kept conversation with the assistant, without its
// messages.
type AIConversation struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt is when its last answer was kept.
	UpdatedAt time.Time `json:"updated_at"`
	// Permissions are those of the tools whose results are in the answers.
	Permissions []string `json:"-"`
}

const aiConversationColumns = `id, title, created_at, updated_at, permissions`

func scanAIConversation(row pgx.Row, more ...any) (*AIConversation, error) {
	var c AIConversation
	if err := row.Scan(append([]any{&c.ID, &c.Title, &c.CreatedAt, &c.UpdatedAt, &c.Permissions}, more...)...); err != nil {
		return nil, err
	}
	return &c, nil
}

// ListAIConversations lists a user's conversations, last used first.
func (s *Store) ListAIConversations(ctx context.Context, userID string) ([]AIConversation, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+aiConversationColumns+` FROM ai_conversations WHERE user_id = $1 ORDER BY updated_at DESC, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list ai conversations: %w", err)
	}
	defer rows.Close()
	out := []AIConversation{}
	for rows.Next() {
		c, err := scanAIConversation(rows)
		if err != nil {
			return nil, fmt.Errorf("scan ai conversation: %w", err)
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// GetAIConversation returns a user's conversation and its messages as a
// JSON array, or nil when they have none by that ID.
func (s *Store) GetAIConversation(ctx context.Context, userID, id string) (*AIConversation, json.RawMessage, error) {
	var messages string
	c, err := scanAIConversation(s.pool.QueryRow(ctx, `SELECT `+aiConversationColumns+`, messages FROM ai_conversations WHERE user_id = $1 AND id = $2`,
		userID, id), &messages)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get ai conversation: %w", err)
	}
	return c, json.RawMessage(messages), nil
}

// KeepAITurn adds one question and its answer, each a JSON object, and the
// permissions behind the answer to a user's conversation. A title starts a
// new conversation under id; past the user's limit their least recently
// used ones are then deleted. The oldest turns go when the conversation
// outgrows its bounds. It reports false when the user has no such
// conversation (any longer).
func (s *Store) KeepAITurn(ctx context.Context, userID, id, title string, question, answer json.RawMessage, permissions []string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("begin keep ai turn: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if title != "" {
		// The user's row is the lock that keeps two at once within the limit.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID); err != nil {
			return false, fmt.Errorf("lock ai conversation owner: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ai_conversations (id, user_id, title) VALUES ($1,$2,$3)`, id, userID, title); err != nil {
			return false, fmt.Errorf("create ai conversation: %w", err)
		}
		if _, err := tx.Exec(ctx, `
DELETE FROM ai_conversations WHERE user_id = $1 AND id <> $2 AND id NOT IN (
  SELECT id FROM ai_conversations WHERE user_id = $1 AND id <> $2 ORDER BY updated_at DESC, id LIMIT $3)`,
			userID, id, AIConversationsPerUser-1); err != nil {
			return false, fmt.Errorf("limit ai conversations: %w", err)
		}
	}
	var raw string
	var held []string
	err = tx.QueryRow(ctx, `SELECT messages, permissions FROM ai_conversations WHERE user_id = $1 AND id = $2 FOR UPDATE`, userID, id).Scan(&raw, &held)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read ai conversation: %w", err)
	}
	var messages []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &messages); err != nil {
		return false, fmt.Errorf("parse ai conversation: %w", err)
	}
	messages = append(messages, question, answer)
	size := 0
	for _, m := range messages {
		size += len(m) + 1
	}
	// Turns are stored in pairs, so they leave in pairs. The new one always
	// stays: its caller bounds it.
	for len(messages) > 2 && (size > AIConversationMaxBytes || len(messages) > AIConversationMaxMessages) {
		size -= len(messages[0]) + len(messages[1]) + 2
		messages = messages[2:]
	}
	packed, err := json.Marshal(messages)
	if err != nil {
		return false, fmt.Errorf("pack ai conversation: %w", err)
	}
	for _, p := range permissions {
		if !slices.Contains(held, p) {
			held = append(held, p)
		}
	}
	if held == nil {
		held = []string{}
	}
	if _, err := tx.Exec(ctx, `UPDATE ai_conversations SET messages = $3, permissions = $4, updated_at = now() WHERE user_id = $1 AND id = $2`,
		userID, id, strings.ToValidUTF8(string(packed), "\uFFFD"), held); err != nil {
		return false, fmt.Errorf("keep ai turn: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit ai turn: %w", err)
	}
	return true, nil
}

// RenameAIConversation reports whether the user has such a conversation.
func (s *Store) RenameAIConversation(ctx context.Context, userID, id, title string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE ai_conversations SET title = $3 WHERE user_id = $1 AND id = $2`, userID, id, title)
	if err != nil {
		return false, fmt.Errorf("rename ai conversation: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// DeleteAIConversation reports whether the user had such a conversation.
func (s *Store) DeleteAIConversation(ctx context.Context, userID, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ai_conversations WHERE user_id = $1 AND id = $2`, userID, id)
	if err != nil {
		return false, fmt.Errorf("delete ai conversation: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// PruneAIConversations deletes everybody's conversations last used before
// a time.
func (s *Store) PruneAIConversations(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM ai_conversations WHERE updated_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("prune ai conversations: %w", err)
	}
	return tag.RowsAffected(), nil
}
