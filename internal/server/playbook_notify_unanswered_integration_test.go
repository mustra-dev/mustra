package server

import (
	"context"
	"testing"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A message that may have arrived was recorded as failed.
func TestPlaybookMessageWithoutAnAnswerIsNotAFailure(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	s.nc = &gonats.Conn{}
	msg := store.EUNMessage{ID: idgen.New("eun-"), Kind: "notice", Name: "n", Title: "n", PostponeMinutes: []int{}}
	if _, err := st.UpsertEUNMessage(t.Context(), msg); err != nil {
		t.Fatal(err)
	}
	pool := testPool(t)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM eun_messages WHERE id = $1`, msg.ID) })
	for _, c := range []struct {
		err  error
		want string
	}{{context.DeadlineExceeded, "no_response"}, {gonats.ErrNoResponders, "failed"}} {
		s.agentRequest = func(context.Context, string, []byte) ([]byte, error) { return nil, c.err }
		run := idgen.New("pbr-")
		got, detail := s.stepNotify(t.Context(), run, playbookStep{MessageID: msg.ID}, store.AgentRecord{AgentID: ids[0]}, "x")
		counts, err := st.RunOutcomeCounts(t.Context(), []string{run})
		if got != c.want || err != nil || counts[run][c.want] != 1 {
			t.Errorf("%v: step %s (%s), action %v %v", c.err, got, detail, counts, err)
		}
	}
}
