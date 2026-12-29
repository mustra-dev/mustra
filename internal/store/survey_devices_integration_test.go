package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// Upgrading a server that already has survey devices must not announce them:
// the columns arrive marking existing rows as known, and later ones as not.
func TestSurveyDeviceColumnsUpgrade(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	s.testExec(t, `ALTER TABLE network_survey_devices DROP COLUMN label, DROP COLUMN ignored, DROP COLUMN alerted, DROP COLUMN baseline`)
	before, after := idgen.New("up-"), idgen.New("up-")
	s.testExec(t, `INSERT INTO network_survey_devices (key) VALUES ($1)`, before)
	defer s.testExec(t, `DELETE FROM network_survey_devices WHERE key = ANY($1)`, []string{before, after})
	for range 2 { // and a second start changes nothing
		if _, err := s.pool.Exec(ctx, schemaSQL); err != nil {
			t.Fatal(err)
		}
	}
	s.testExec(t, `INSERT INTO network_survey_devices (key) VALUES ($1)`, after)
	for key, want := range map[string]bool{before: true, after: false} {
		var alerted, baseline bool
		if err := s.pool.QueryRow(ctx, `SELECT alerted, baseline FROM network_survey_devices WHERE key = $1`, key).Scan(&alerted, &baseline); err != nil {
			t.Fatal(err)
		}
		if alerted != want || baseline != want {
			t.Errorf("row from before the upgrade %v: alerted %v, baseline %v", want, alerted, baseline)
		}
	}
}

// What somebody chose for a survey's device follows it: from its address to
// its MAC, and into the neighbour tables' memory.
func TestSurveyDeviceChoicesFollowTheDevice(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	n := time.Now().UnixNano()
	mac := func(i byte) string {
		return fmt.Sprintf("00:%02x:%02x:%02x:%02x:%02x", byte(n>>24), byte(n>>16), byte(n>>8), byte(n), i)
	}
	ip := func(i int) string { return fmt.Sprintf("10.%d.%d.%d", byte(n>>16), byte(n>>8), i) }
	survey := NetworkSurvey{ID: idgen.New("nsv-"), Name: "choices", AgentIDs: []string{"agt-a"}, Subnets: []string{"10.0.0.0/8"}, Protocols: []string{"snmp"}}
	if err := s.SaveNetworkSurvey(ctx, survey); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.testExec(t, `DELETE FROM network_survey_devices WHERE survey_id = $1`, survey.ID)
		s.testExec(t, `DELETE FROM network_devices WHERE mac LIKE $1`, mac(0)[:14]+"%")
		_, _ = s.DeleteNetworkSurvey(ctx, survey.ID)
	})
	report := func(devs ...NetworkSurveyDevice) {
		t.Helper()
		run := NetworkSurveyRun{ID: idgen.New("nsr-"), SurveyID: survey.ID, AgentID: "agt-a", Status: "running", BudgetSeconds: 1}
		if err := s.CreateNetworkSurveyRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		run.Status = "succeeded"
		for i := range devs {
			devs[i].SurveyID, devs[i].Device = survey.ID, json.RawMessage(`{}`)
		}
		if err := s.FinishNetworkSurveyRun(ctx, run, devs, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	get := func(key string) *NetworkSurveyDevice {
		t.Helper()
		devs, err := s.ListNetworkSurveyDevices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(devs, func(d NetworkSurveyDevice) bool { return d.Key == key }); i >= 0 {
			return &devs[i]
		}
		return nil
	}
	set := func(key, label string, ignored bool) {
		t.Helper()
		if ok, err := s.UpdateNetworkDevice(ctx, key, &label, &ignored); err != nil || !ok {
			t.Fatalf("update %s: %v %v", key, ok, err)
		}
	}
	claimed := func() []string {
		t.Helper()
		devs, err := s.ClaimNewSurveyDevices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, d := range devs {
			if d.SurveyID == survey.ID {
				out = append(out, d.Key)
			}
		}
		return out
	}

	report(NetworkSurveyDevice{Key: "ip:" + ip(1), IP: ip(1)}, NetworkSurveyDevice{Key: mac(2), MAC: mac(2), IP: ip(2), Baseline: true},
		NetworkSurveyDevice{Key: "ip:" + ip(3), IP: ip(3)}, NetworkSurveyDevice{Key: mac(4), MAC: mac(4), IP: ip(4)})
	if got := claimed(); !slices.Equal(got, []string{mac(4), "ip:" + ip(1), "ip:" + ip(3)}) {
		t.Fatalf("claimed %v: the baseline one is not news", got)
	}
	if got := claimed(); len(got) != 0 {
		t.Fatalf("claimed again: %v", got)
	}

	// Its MAC is learned: the same device, still labelled, not news again.
	set("ip:"+ip(1), "Lobby printer", true)
	report(NetworkSurveyDevice{Key: mac(1), MAC: mac(1), IP: ip(1), Baseline: false})
	if d := get(mac(1)); d == nil || d.Label != "Lobby printer" || !d.Ignored || get("ip:"+ip(1)) != nil {
		t.Fatalf("after its MAC was learned: %+v", d)
	}
	// A later report does not undo a choice.
	report(NetworkSurveyDevice{Key: mac(1), MAC: mac(1), IP: ip(1)})
	if d := get(mac(1)); d.Label != "Lobby printer" || !d.Ignored {
		t.Fatalf("after another report: %+v", d)
	}
	if got := claimed(); len(got) != 0 {
		t.Fatalf("announced again: %v", got)
	}

	// Neighbour tables list them later. By MAC it is the same device, known
	// already; by address the choice carries, and the MAC is still news.
	set("ip:"+ip(3), "Badge reader", false)
	created, err := s.ObserveNetworkDevices(ctx, []NetworkDevice{
		{MAC: mac(1), IP: ip(1), SeenBy: []string{"a"}, LastSeen: time.Now()}, {MAC: mac(2), IP: ip(2), SeenBy: []string{"a"}, LastSeen: time.Now()},
		{MAC: mac(3), IP: ip(3), SeenBy: []string{"a"}, LastSeen: time.Now()}, {MAC: mac(9), IP: ip(9), SeenBy: []string{"a"}, LastSeen: time.Now()}})
	if err != nil || !slices.Equal(created, []string{mac(3), mac(9)}) {
		t.Fatalf("new to the neighbour tables: %v %v", created, err)
	}
	known, err := s.ListNetworkDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byMAC := map[string]NetworkDevice{}
	for _, d := range known {
		byMAC[d.MAC] = d
	}
	if d := byMAC[mac(1)]; d.Label != "Lobby printer" || !d.Ignored || !d.FirstSeen.Equal(get(mac(1)).FirstSeen) {
		t.Errorf("by MAC: %+v", d)
	}
	if !byMAC[mac(2)].Baseline || byMAC[mac(3)].Label != "Badge reader" || byMAC[mac(9)].Label != "" || byMAC[mac(9)].Baseline {
		t.Errorf("%+v / %+v / %+v", byMAC[mac(2)], byMAC[mac(3)], byMAC[mac(9)])
	}
	// Cleared once, cleared in both memories.
	set(mac(1), "", false)
	if d := get(mac(1)); d.Label != "" || d.Ignored {
		t.Errorf("the survey still remembers %+v", d)
	}
	// One the neighbour tables know is not a survey's find.
	report(NetworkSurveyDevice{Key: mac(9), MAC: mac(9), IP: ip(9)})
	if got := claimed(); len(got) != 0 {
		t.Errorf("announced a device the neighbour tables already had: %v", got)
	}
	if ok, err := s.UpdateNetworkDevice(ctx, "ip:"+ip(200), nil, nil); ok || err != nil {
		t.Errorf("an unknown device: %v %v", ok, err)
	}
}
