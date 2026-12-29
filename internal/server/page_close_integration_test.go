package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// closing is a request whose page is closed by calling the second result,
// as net/http cancels the context of a client that went away.
func closing(method, body, id string, u *store.User) (*http.Request, context.CancelFunc) {
	ctx, cancel := context.WithCancel(auth.WithUser(context.Background(), u))
	r := httptest.NewRequest(method, "/", strings.NewReader(body)).WithContext(ctx)
	r.SetPathValue("id", id)
	return r, cancel
}

// withoutTable makes every read of a table fail while during runs, as a
// passing database error does.
func withoutTable(t *testing.T, table string, during func()) {
	t.Helper()
	db, err := pgx.Connect(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	rename := func(from, to string) {
		if _, err := db.Exec(context.Background(), `ALTER TABLE `+from+` RENAME TO `+to); err != nil {
			t.Fatal(err)
		}
	}
	rename(table, table+"_away")
	defer rename(table+"_away", table)
	during()
}

// The windows are read for whoever asks first and kept for every caller.
// Somebody who closes the page in the middle must not leave everybody else
// with an error, which lets every deployment through.
func TestClosedPageDoesNotOpenMaintenanceWindows(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	f.closedWindow(f.ids[0])
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	s.invalidateWindowGate()
	if v := s.windowCheck(gone, f.ids[0], "patch", time.Now()); v.Allowed {
		t.Error("the closed page's own check let the endpoint through")
	}
	if v := s.windowCheck(context.Background(), f.ids[0], "patch", time.Now()); v.Allowed {
		t.Error("a closed window lets a deployment through after somebody closed a page")
	}
}

// Closing the page while the endpoint thinks must not turn what the
// endpoint did into "did not respond".
func TestClosedPageKeepsEndpointOutcomes(t *testing.T) {
	f := newMCPFixture(t)
	admin := &store.User{ID: "usr-root", Username: "root", Active: true, IsAdmin: true}
	var leave context.CancelFunc
	f.s.agentRequest = func(ctx context.Context, _ string, _ []byte) ([]byte, error) {
		leave()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return json.Marshal(proto.AgentCommandResult{OK: true, Output: "done"})
	}

	r, cancel := closing("POST", `{"reason":"beaconing"}`, f.agent, admin)
	leave = cancel
	f.s.handleQuarantine(httptest.NewRecorder(), r)
	q, err := f.st.GetEndpointQuarantine(f.ctx, f.agent)
	if err != nil || q == nil || q.State != store.QuarantineQuarantining {
		t.Errorf("quarantine after closing the page: %+v %v", q, err)
	}
}

// leaving makes the page behind a request close as soon as an endpoint has
// the command and before it answers.
func (f *softwareRolloutFixture) leaving(cancel context.CancelFunc) {
	f.broker.mu.Lock()
	defer f.broker.mu.Unlock()
	f.broker.received = func() { cancel(); time.Sleep(100 * time.Millisecond) }
}

func TestClosedPageKeepsKillOutcome(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	r, cancel := closing("POST", `{"pid":42,"name":"miner"}`, f.ids[0], f.author)
	defer cancel()
	f.leaving(cancel)
	s.handleKillProcess(httptest.NewRecorder(), r)
	actions, err := f.st.ListAgentActions(context.Background(), f.ids[0], 10)
	if err != nil || len(actions) != 1 || actions[0].Status != "succeeded" {
		t.Errorf("a process that was killed reads as %+v %v", actions, err)
	}
}

// A wake that was sent is on record, also when the page closed meanwhile.
func TestClosedPageKeepsWakeRun(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermEndpointsWake, auth.PermFleetRead)
	asleep := f.ids[2]
	f.sleeping(asleep)
	r, cancel := closing("POST", `{"agent_ids":["`+asleep+`"]}`, "", who)
	defer cancel()
	f.leaving(cancel)
	s.handleWake(httptest.NewRecorder(), r)
	runs, err := f.st.ListWakeRuns(context.Background(), asleep, 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("wake runs on record: %+v %v", runs, err)
	}
}

// Resolving an item tells its ticket, also when the page closed meanwhile.
func TestClosedPageStillTellsTheTicket(t *testing.T) {
	h := newTriageHarness(t)
	op := h.user(auth.PermAlertsTriage, auth.PermFleetRead)
	var leave context.CancelFunc
	snow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		leave()
		time.Sleep(200 * time.Millisecond) // the server notices before the answer
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{}}`))
	}))
	defer snow.Close()
	in := store.Integration{ID: idgen.New("int-"), Kind: "servicenow", Name: "ServiceNow " + h.tag, Enabled: true,
		Config: map[string]string{"url": snow.URL}, Events: []string{"alert"}, MinSeverity: "warning"}
	sealed, err := h.s.sealSetting("integration/"+in.ID, "svc:secret")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.SaveIntegration(h.ctx, in, &sealed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.st.DeleteIntegration(context.Background(), in.ID) })
	var created triageItemResponse
	h.call(h.s.handleCreateTriage, op, "POST", "/x", `{"source":"servicenow","external_ref":"`+sysID()+`","external_number":"INC0100",
		"integration_id":"`+in.ID+`","title":"disk full"}`, nil, &created)

	for _, c := range []struct {
		name, method, body string
		do                 http.HandlerFunc
	}{
		{"resolve", "PUT", `{"status":"resolved","note":"Cleaned up."}`, h.s.handleUpdateTriage},
		{"send again", "POST", "", h.s.handleTriageSync},
	} {
		r, cancel := closing(c.method, c.body, created.Item.ID, op)
		leave = cancel
		c.do(httptest.NewRecorder(), r)
		if it := h.item(created.Item.ID); it.Status != "resolved" || it.SyncState != "sent" {
			t.Errorf("%s: item is %q, sync %q %q", c.name, it.Status, it.SyncState, it.SyncError)
		}
		if err := h.st.SetTriageSync(h.ctx, created.Item.ID, "", ""); err != nil {
			t.Fatal(err)
		}
	}
}
