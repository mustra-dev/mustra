package server

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// Updates of a retired endpoint were listed as pending, and the guests of a
// retired Proxmox node as overdue, with nobody able to do anything about it.
func TestPatchAndBackupListsLeaveOutEndpointsThatAreGone(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	id := f.ids[0]
	for name, data := range map[string]string{
		"patches": `[{"name":"openssl","new_version":"9"}]`,
		"backups": `[{"vmid":101,"name":"guest-` + id + `","covered":true}]`,
	} {
		if err := f.st.UpsertSensorData(t.Context(), id, name, time.Now(), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want bool) {
		t.Helper()
		sum, err := s.patchesSummary(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(sum.Agents, func(a patchAgentSummary) bool { return a.AgentID == id }); got != want {
			t.Errorf("%s: in the summary = %v", when, got)
		}
		guests, err := s.backupStatuses(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.ContainsFunc(guests, func(b backupStatus) bool { return b.HostAgentID == id }); got != want {
			t.Errorf("%s: guests listed = %v", when, got)
		}
		res, merr := s.mcpListPendingUpdates(t.Context(), json.RawMessage(`{}`))
		if merr != nil {
			t.Fatal(merr)
		}
		b, _ := json.Marshal(res)
		if got := strings.Contains(string(b), id); got != want {
			t.Errorf("%s: told to AI clients = %v", when, got)
		}
	}
	check("there", true)
	f.exec(`UPDATE agents SET managed=false, retired_reason='offline', retired_at=now()-interval '3 days' WHERE agent_id=$1`, id)
	check("offline for days", true)
	f.exec(`UPDATE agents SET managed=false, retired_reason='', retired_at=now() WHERE agent_id=$1`, id)
	check("retired", false)
}

// The step said the endpoint had a message that no endpoint shows.
func TestPlaybookRefusesAMessagePastItsDeadline(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	past := time.Now().Add(-time.Hour)
	msg := store.EUNMessage{ID: idgen.New("eun-"), Kind: "notice", Name: "Old", Title: "Old", DeadlineAt: &past, PostponeMinutes: []int{}}
	if _, err := f.st.UpsertEUNMessage(t.Context(), msg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(`DELETE FROM eun_messages WHERE id=$1`, msg.ID) })
	status, detail := f.server().stepNotify(t.Context(), "run-x", playbookStep{MessageID: msg.ID}, store.AgentRecord{AgentID: f.ids[0]}, "somebody")
	if status != "failed" || !strings.Contains(detail, "deadline") {
		t.Errorf("%s: %s", status, detail)
	}
}
