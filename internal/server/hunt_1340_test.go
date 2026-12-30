package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A live query that could not be sent must not shift the answers to the
// others onto the wrong sensor.
func TestLiveAnswersStayWithTheirSensor(t *testing.T) {
	qm := newQueryManager(nil, slog.Default())
	sends := 0
	qm.publish = func(string, []byte) error {
		if sends++; sends == 1 {
			return errors.New("connection lost")
		}
		qm.mu.Lock()
		defer qm.mu.Unlock()
		for _, aq := range qm.active {
			aq.results = []proto.QueryResult{{QueryID: aq.ID, AgentID: "agt-1", Services: []proto.ServiceInfo{{Name: "sshd"}}}}
			aq.responded["agt-1"] = true
		}
		return nil
	}
	s := &Server{logger: slog.Default(), queryMgr: qm}
	fresh, sum := s.askLive(context.Background(), []string{"processes", "services"}, 1)
	got := fresh["agt-1"]
	if _, wrong := got["processes"]; wrong || len(got["services"]) != 1 || !slices.Equal(sum.Sensors, []string{"services"}) || sum.Answered != 1 {
		t.Errorf("rows %v, summary %+v", got, sum)
	}
}

func TestInstallThatWentQuietEnds(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		status, agent string
		until         time.Duration
		want          string
	}{
		{"installing", "", time.Hour, "installing"},
		{"installing", "", -time.Hour, "stalled"},
		{"answer_served", "", -time.Hour, "stalled"},
		{"installing", "agt-1", -time.Hour, "enrolled"},
		{"installed", "", -time.Hour, "installed"},
		{"failed", "", -time.Hour, "failed"},
	} {
		in := store.ProvisioningInstall{Status: c.status, AgentID: c.agent, StatusExpiresAt: now.Add(c.until)}
		if got := installState(in, now); got != c.want {
			t.Errorf("%s, agent %q, until %v: %s, want %s", c.status, c.agent, c.until, got, c.want)
		}
	}
}

func TestQuietInstallIsListedAsStalled(t *testing.T) {
	f := newMCPFixture(t)
	id := idgen.New("pin-")
	db := f.sql(t)
	t.Cleanup(func() { _, _ = db.Exec(context.Background(), `DELETE FROM provisioning_installs WHERE id = $1`, id) })
	if _, err := db.Exec(f.ctx, `INSERT INTO provisioning_installs (id, machine_id, mac, hostname, image_id, image_name, family, answer_token_hash, status_token_hash, answer_expires_at, status_expires_at, status)
		VALUES ($1, 'm', 'm', 'h', 'i', 'i', 'ubuntu', $1 || 'a', $1 || 's', now() - interval '24 hours', now() - interval '1 hour', 'installing')`, id); err != nil {
		t.Fatal(err)
	}
	for _, r := range answerOf(t, f.s.handleListProvisioningInstalls, httptest.NewRequest("GET", "/", nil))["installs"].([]any) {
		if r := r.(map[string]any); r["id"] == id {
			if r["state"] != "stalled" {
				t.Errorf("state %v", r["state"])
			}
			return
		}
	}
	t.Error("not listed")
}

// An import that is refused has changed nothing.
func TestRefusedPatchListImportSavesNothing(t *testing.T) {
	f := newMCPFixture(t)
	name := idgen.New("list-")
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"patch_lists": [{"name": "`+name+`", "kind": "block", "rules": {"severities": ["security"]}}, {"name": "second", "kind": "nonsense"}]}`))
	f.s.handleImportPatchPolicies(w, r.WithContext(auth.WithUser(f.ctx, f.requester)))
	lists, err := f.st.ListPatchPolicies(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	saved := slices.ContainsFunc(lists, func(p store.PatchPolicy) bool { return p.Name == name })
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "second") || saved {
		t.Errorf("%d %s, first list saved: %v", w.Code, w.Body, saved)
	}
}

// A Mac takes a 401 as the end of its enrollment, so a database that is away
// must not answer one.
func TestMacIsNotTurnedAwayWhileTheDatabaseIs(t *testing.T) {
	f := newMCPFixture(t)
	away, err := store.Open(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	away.Close()
	ident := &store.MDMIdentity{Serial: "01", UDID: "UDID-1340"}
	msg := &mdm.CheckinMessage{MessageType: mdm.MsgTokenUpdate, UDID: ident.UDID, Topic: "com.apple.mgmt.x"}
	for _, c := range []struct {
		st   *store.Store
		want int
	}{{away, http.StatusServiceUnavailable}, {f.st, http.StatusUnauthorized}} {
		s := &Server{logger: slog.Default(), store: c.st}
		w := httptest.NewRecorder()
		s.mdmCheckinTokenUpdate(w, httptest.NewRequest("PUT", "/mdm/checkin", nil), &store.MDMConfig{PushTopic: msg.Topic}, ident, msg)
		if w.Code != c.want {
			t.Errorf("%d, want %d", w.Code, c.want)
		}
	}
}

// The example's two open choices are asked for by name.
func TestPlaybookStepsNameTheMissingChoice(t *testing.T) {
	for kind, want := range map[string]string{"notify": "choose a message", "package": "choose a package"} {
		s := &Server{logger: slog.Default()}
		_, err := s.validatePlaybookSteps(httptest.NewRequest("POST", "/", nil), []playbookStep{{Kind: kind, Name: "Warn"}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

func TestDeployThatStartsNothingAnswersAList(t *testing.T) {
	f := newMCPFixture(t)
	started, failed := f.s.deployPatchesToAgents(f.ctx, nil, "me", "run", false, patchRestart{}, nil)
	if started == nil || failed == nil {
		t.Errorf("started %v, failed %v", started, failed)
	}
}

// The preview counts the endpoints Deploy now would run on, not the fleet.
func TestPatchPreviewStaysWithinManagementRights(t *testing.T) {
	f := newMCPFixture(t)
	mine := f.online("mine")
	f.online("other")
	for name, c := range map[string]struct {
		members []string
		want    int
	}{"one endpoint": {[]string{mine}, 1}, "none": {nil, 0}} {
		u := f.scopedUser(f.staticGroup(c.members...), auth.PermPatchesManage)
		w := f.route(u, "POST /api/patches/deploy/preview", "", "{}")
		var got patchDeployPreviewResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		if got.Matched != c.want || len(got.Endpoints) != c.want || got.Totals["outside_rights"] == 0 {
			t.Errorf("%s: matched %d, totals %v", name, got.Matched, got.Totals)
		}
	}
}
