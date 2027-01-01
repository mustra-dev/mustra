package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestAListAskedForTooMuchGivesItsMost(t *testing.T) {
	s, st, agents := rolloutFixture(t)
	ctx := context.Background()
	events := make([]store.FileEvent, 1005)
	for i := range events {
		events[i] = store.FileEvent{AgentID: agents[0], Path: fmt.Sprintf("/tmp/%d", i), Op: "create", At: time.Now()}
	}
	if err := st.InsertFileEvents(ctx, events); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{"": 200, "&limit=5": 5, "&limit=1000": 1000, "&limit=5000": 1000, "&limit=-1": 200} {
		rec := httptest.NewRecorder()
		s.handleListFileEvents(rec, httptest.NewRequest("GET", "/api/file-events?agent="+agents[0]+query, nil))
		var out struct{ Events []json.RawMessage }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Events) != want {
			t.Errorf("%q: %d events, want %d (%v)", query, len(out.Events), want, err)
		}
	}
}
