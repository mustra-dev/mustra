package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Stopping a survey: an endpoint running it closes its own run with its
// report, one that is not running it has the run closed, and one that does
// not answer keeps it open, because it may still be probing.
func TestCancelNetSurvey(t *testing.T) {
	s, ids := sensorIngestFixture(t, 3)
	s.routes()
	ctx := context.Background()
	stops, idle, silent := ids[0], ids[1], ids[2]
	n := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: idgen.New("floor-"), AgentIDs: ids, Subnets: []string{"10.40.7.0/24"}, Protocols: []string{"snmp"}, Enabled: true}
	if err := s.store.SaveNetworkSurvey(ctx, n); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.store.DeleteNetworkSurvey(ctx, n.ID) })
	runs := map[string]string{}
	for _, id := range ids {
		runs[id] = idgen.New("nsr-")
		if err := s.store.CreateNetworkSurveyRun(ctx, store.NetworkSurveyRun{ID: runs[id], SurveyID: n.ID, AgentID: id, Status: "running", Subnets: n.Subnets, BudgetSeconds: 900}); err != nil {
			t.Fatal(err)
		}
	}
	for id, output := range map[string]string{stops: "survey cancelled", idle: "no such survey is running"} {
		if _, err := s.nc.Subscribe(bnats.Cmd(id), func(m *nats.Msg) {
			var cmd proto.AgentCommand
			_ = json.Unmarshal(m.Data, &cmd)
			res := proto.AgentCommandResult{OK: cmd.Cmd == "cancel_network_survey" && cmd.ActionID == runs[id], Output: output}
			b, _ := json.Marshal(res)
			_ = m.Respond(b)
		}); err != nil {
			t.Fatal(err)
		}
	}
	admin := &store.User{ID: "usr-1", Username: "root", IsAdmin: true, Active: true}
	const route = "POST /api/discover/surveys/{id}/cancel"
	rec := serveGated(s, route, "POST", "/api/discover/surveys/"+n.ID+"/cancel", "", admin, map[string]string{"id": n.ID})
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	var got cancelNetSurveyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string][2]string{stops: {"stopping", "running"}, idle: {"cancelled", "cancelled"}, silent: {"no_response", "running"}}
	if len(got.Runs) != 3 {
		t.Fatalf("%+v", got)
	}
	for _, v := range got.Runs {
		run, err := s.store.GetNetworkSurveyRun(ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		if w := want[v.AgentID]; v.Status != w[0] || run.Status != w[1] {
			t.Errorf("answered %s with the run %s, want %v", v.Status, run.Status, w)
		}
	}

	// The report that was already on its way still counts.
	report := func(run string, probes int) {
		data, _ := json.Marshal(proto.NetSurveyReport{RunID: run, HostsPlanned: 254, Probes: probes, Devices: []proto.NetSurveyDevice{}})
		if err := s.recordNetSurveyReport(ctx, proto.SensorSnapshot{AgentID: idle, Sensor: proto.SensorNetSurvey, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	report(runs[idle], 40)
	report(runs[idle], 99) // delivered again: the outcome stands
	if run, _ := s.store.GetNetworkSurveyRun(ctx, runs[idle]); run.Status != "succeeded" || run.Probes != 40 {
		t.Errorf("late report: %s with %d probes", run.Status, run.Probes)
	}

	for _, id := range []string{stops, silent} {
		if err := s.store.SetNetworkSurveyRunStatus(ctx, runs[id], "cancelled", "", true); err != nil {
			t.Fatal(err)
		}
	}
	if rec = serveGated(s, route, "POST", "/api/discover/surveys/"+n.ID+"/cancel", "", admin, map[string]string{"id": n.ID}); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "not running") {
		t.Errorf("nothing running: %d %s", rec.Code, rec.Body)
	}
	if rec = serveGated(s, route, "POST", "/api/discover/surveys/nsv-none/cancel", "", admin, map[string]string{"id": "nsv-none"}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown survey: %d", rec.Code)
	}
}

// An endpoint that answered the start command too late ran the survey all the
// same, and its report counts.
func TestNetSurveyReportAfterALateAnswer(t *testing.T) {
	s, ids := sensorIngestFixture(t, 1)
	ctx := context.Background()
	n := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: idgen.New("floor-"), AgentIDs: ids, Subnets: []string{"10.40.7.0/24"}, Protocols: []string{"snmp"}, Enabled: true}
	if err := s.store.SaveNetworkSurvey(ctx, n); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.store.DeleteNetworkSurvey(ctx, n.ID) })
	run := idgen.New("nsr-")
	if err := s.store.CreateNetworkSurveyRun(ctx, store.NetworkSurveyRun{ID: run, SurveyID: n.ID, AgentID: ids[0], Status: "dispatched", Subnets: n.Subnets, BudgetSeconds: 900}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetNetworkSurveyRunStatus(ctx, run, "no_response", "the endpoint did not answer", true); err != nil {
		t.Fatal(err)
	}
	for _, probes := range []int{40, 99} { // the second is a redelivery: the outcome stands
		data, _ := json.Marshal(proto.NetSurveyReport{RunID: run, HostsPlanned: 254, Probes: probes, Devices: []proto.NetSurveyDevice{{IP: "10.40.7.9", MAC: "02:00:5e:10:00:09"}}})
		if err := s.recordNetSurveyReport(ctx, proto.SensorSnapshot{AgentID: ids[0], Sensor: proto.SensorNetSurvey, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.store.GetNetworkSurveyRun(ctx, run); err != nil || got.Status != "succeeded" || got.Probes != 40 || got.DevicesFound != 1 {
		t.Errorf("%+v %v", got, err)
	}
}
