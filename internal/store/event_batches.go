package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// EventBatch is one message of real-time events from an endpoint, with the
// findings its events led to.
type EventBatch struct {
	AgentID string
	// MessageID is the same each time the message is delivered. Without one
	// the batch is always recorded.
	MessageID string

	Files     []FileEvent
	Processes []ProcessEvent
	Recorder  []RecorderEvent

	Signals []SignalFinding
	Rules   []RuleFinding
	IOCs    []IOCFinding
}

// EventBatchResult says what RecordEventBatch did.
type EventBatchResult struct {
	// Duplicate means that this message was recorded before, so nothing was.
	Duplicate bool
	// The signals, rules and indicators with a finding that is new here, or
	// for the first two was acknowledged and is open again; the
	// values are the matched values of the indicator's new findings.
	NewSignals, NewRules map[string]bool
	NewIOCs              map[string][]string
}

// EventMessageRetention is how long a recorded message is remembered. The
// broker delivers one again within a minute, or as the server starts.
const EventMessageRetention = time.Hour

// RecordEventBatch records the events and their findings, all or none, and
// once per message: a message that is delivered again, because recording it
// failed or because its acknowledgement was lost, is not counted again.
func (s *Store) RecordEventBatch(ctx context.Context, b EventBatch) (EventBatchResult, error) {
	res := EventBatchResult{NewSignals: map[string]bool{}, NewRules: map[string]bool{}, NewIOCs: map[string][]string{}}
	queue := &pgx.Batch{}
	queueFileEvents(queue, b.Files)
	queueProcessEvents(queue, b.Processes)
	queueRecorderEvents(queue, b.Recorder)
	if queue.Len() == 0 {
		return res, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return res, fmt.Errorf("record events: %w", err)
	}
	defer tx.Rollback(ctx)
	if b.MessageID != "" {
		tag, err := tx.Exec(ctx, `INSERT INTO event_messages (agent_id, message_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, b.AgentID, b.MessageID)
		if err != nil {
			return res, fmt.Errorf("record event message: %w", err)
		}
		if tag.RowsAffected() == 0 {
			res.Duplicate = true
			return res, nil
		}
	}
	if err := tx.SendBatch(ctx, queue).Close(); err != nil {
		return res, fmt.Errorf("insert events: %w", err)
	}
	// In one order everywhere, so that two endpoints' batches that raise the
	// same rules wait for each other instead of deadlocking.
	for _, f := range mergeFindings(b.Signals, func(f SignalFinding) string { return f.SignalID },
		func(sum *SignalFinding, f SignalFinding) {
			sum.Count, sum.Kind, sum.Summary = max(sum.Count, 1)+max(f.Count, 1), f.Kind, f.Summary
		}) {
		isNew, err := recordSignalFinding(ctx, tx, f)
		if err != nil {
			return res, err
		}
		if isNew {
			res.NewSignals[f.SignalID] = true
		}
	}
	for _, f := range mergeFindings(b.Rules, func(f RuleFinding) string { return f.RuleID + "\x00" + f.MatchedValue },
		func(sum *RuleFinding, f RuleFinding) {
			sum.Count, sum.Context, sum.Detail = max(sum.Count, 1)+max(f.Count, 1), f.Context, f.Detail
		}) {
		isNew, err := recordRuleFinding(ctx, tx, f)
		if err != nil {
			return res, err
		}
		if isNew {
			res.NewRules[f.RuleID] = true
		}
	}
	for _, f := range mergeFindings(b.IOCs, func(f IOCFinding) string { return f.IOCID + "\x00" + f.MatchedValue },
		func(sum *IOCFinding, f IOCFinding) {
			sum.Context, sum.Happened = f.Context, sum.Happened || f.Happened
		}) {
		isNew, err := recordIOCFinding(ctx, tx, f)
		if err != nil {
			return res, err
		}
		if isNew {
			res.NewIOCs[f.IOCID] = append(res.NewIOCs[f.IOCID], f.MatchedValue)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return res, fmt.Errorf("record events: %w", err)
	}
	return res, nil
}

// mergeFindings adds up the findings with the same key, and sorts by it.
func mergeFindings[F any](list []F, key func(F) string, add func(sum *F, f F)) []F {
	at := map[string]int{}
	out := make([]F, 0, len(list))
	for _, f := range list {
		if i, ok := at[key(f)]; ok {
			add(&out[i], f)
			continue
		}
		at[key(f)] = len(out)
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b F) int { return cmp.Compare(key(a), key(b)) })
	return out
}

// PruneEventMessages forgets messages that are not delivered again any more.
func (s *Store) PruneEventMessages(ctx context.Context, olderThan time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM event_messages WHERE recorded_at < now() - make_interval(secs => $1)`, olderThan.Seconds())
	if err != nil {
		return 0, fmt.Errorf("prune event messages: %w", err)
	}
	return tag.RowsAffected(), nil
}

// sendEvents runs queued inserts on their own, outside a message's batch.
func (s *Store) sendEvents(ctx context.Context, queue *pgx.Batch) error {
	if queue.Len() == 0 {
		return nil
	}
	if err := s.pool.SendBatch(ctx, queue).Close(); err != nil {
		return fmt.Errorf("insert events: %w", err)
	}
	return nil
}

// queryer is the pool or a transaction.
type queryer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// newRow reads the "was it inserted" of a finding's upsert. No row means
// that what the finding is of was deleted since its events were matched:
// that is not a reason to refuse the events.
func newRow(row pgx.Row) (isNew, gone bool, err error) {
	err = row.Scan(&isNew)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, true, nil
	}
	return isNew, false, err
}
