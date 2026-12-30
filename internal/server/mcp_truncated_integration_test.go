package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// The lists behind these tools hold the newest rows only. An AI client that
// is told it has seen everything reports that nothing older exists.
func TestMCPListsSayWhenOlderRowsExist(t *testing.T) {
	f := newMCPFixture(t)
	mark := idgen.New("trunc-")
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close(context.Background())
		for _, table := range []string{"notifications", "patch_job_runs"} {
			if _, err := c.Exec(context.Background(), `DELETE FROM `+table+` WHERE id LIKE $1`, mark+"-%"); err != nil {
				t.Error(err)
			}
		}
	})
	for i := range notificationListRows + 1 {
		if err := f.st.CreateNotification(f.ctx, store.Notification{ID: fmt.Sprintf("%s-%d", mark, i), Severity: "info", Title: mark}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range deploymentListRuns + 1 {
		if err := f.st.RecordPatchJobRun(f.ctx, store.PatchJobRun{ID: fmt.Sprintf("%s-%d", mark, i), ScheduleName: mark}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"list_notifications", "list_deployments"} {
		var got struct {
			Total     int  `json:"total"`
			Truncated bool `json:"truncated"`
		}
		text := toolText(f.call(auth.WithUser(context.Background(), f.requester), tool, `{"limit":500}`))
		if err := json.Unmarshal([]byte(text), &got); err != nil {
			t.Fatalf("%s: %v: %.200s", tool, err, text)
		}
		if got.Total == 0 || !got.Truncated {
			t.Errorf("%s: %d rows, truncated %v; there are older ones", tool, got.Total, got.Truncated)
		}
	}
}
