package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

func verifyForTest(t *testing.T, v patchVerification) (results []proto.AgentActionResult, left int) {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := New(Config{})
	a.store, a.agentID = st, "agt-test"
	a.pub = newDurablePublisher(&gonats.Conn{}, nil, st, slog.Default()) // never connected: reports are buffered
	v.RunID, v.ActionID = "run", "act"
	if v.Saved.IsZero() {
		v.Saved = time.Now().Add(-2 * time.Hour)
	}
	oldBoot := hostBootTime
	defer func() { hostBootTime = oldBoot }()
	hostBootTime = func(context.Context) (uint64, error) { return uint64(time.Now().Add(-time.Hour).Unix()), nil }
	a.savePatchVerifications([]patchVerification{v})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	a.verifyPatchesAfterRestart(ctx)
	batch, err := st.PeekBatch(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range batch {
		var res proto.AgentActionResult
		if json.Unmarshal(e.Msg.Payload, &res) == nil && res.ActionID == "act" {
			results = append(results, res)
		}
	}
	return results, len(a.loadPatchVerifications())
}

// Right after a restart the update service may not answer yet. Asked once,
// the job stayed open until the server gave it up as a half-hung endpoint.
func TestPatchCheckAfterRestartIsRepeated(t *testing.T) {
	fakeAptSystem(t, map[string]string{"apt-get": "", "apt-mark": "", "apt": `[ -e "$LOG.second" ] && exit 0
: >"$LOG.second"
exit 100`})
	oldBudget, oldRetry := patchVerifyBudget, patchVerifyRetry
	t.Cleanup(func() { patchVerifyBudget, patchVerifyRetry = oldBudget, oldRetry })
	patchVerifyBudget, patchVerifyRetry = 10*time.Second, 20*time.Millisecond
	res, left := verifyForTest(t, patchVerification{Names: []string{"demo"}})
	if len(res) != 1 || !res[0].OK || left != 0 {
		t.Errorf("reported %+v, %d left", res, left)
	}

	fakeAptSystem(t, map[string]string{"apt-get": "", "apt-mark": "", "apt": "exit 100"})
	patchVerifyBudget = 200 * time.Millisecond
	res, left = verifyForTest(t, patchVerification{Names: []string{"demo"}, Restarting: true})
	if len(res) != 1 || res[0].OK || !strings.Contains(res[0].Detail, "could not be checked") || left != 0 {
		t.Errorf("a job the server waits for: reported %+v, %d left", res, left)
	}
	res, left = verifyForTest(t, patchVerification{Names: []string{"demo"}})
	if len(res) != 0 || left != 1 {
		t.Errorf("a job nobody waits for is checked at the next start: reported %+v, %d left", res, left)
	}
}
