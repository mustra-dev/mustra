package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// sensorOn saves a custom sensor and answers a function that records one
// result of it, and what is on record afterwards. An agent from 1.47.0 also says
// when it sent the message.
func sensorOn(t *testing.T, f *mcpFixture, output proto.SensorOutput, fields ...proto.SensorField) (record func(raw string, collected, arrived time.Time, sent ...time.Time) *store.SensorRecord) {
	t.Helper()
	c, err := f.st.UpsertCustomSensor(f.ctx, store.CustomSensor{ID: idgen.New("csn-"), Name: idgen.New("results "), Commands: map[string]string{"linux": "true"},
		Platforms: map[string]proto.SensorPlatform{"linux": {Language: "shell", Output: output}}, Fields: fields, Enabled: true, IntervalSeconds: 60, TimeoutSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteCustomSensor(f.ctx, c.ID) })
	return func(raw string, collected, arrived time.Time, sent ...time.Time) *store.SensorRecord {
		t.Helper()
		data, _ := json.Marshal(proto.CustomSensorResult{Raw: &raw, Revision: c.Revision("linux")})
		msg, _ := json.Marshal(proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorKind(c.SensorKind()), Timestamp: collected, Data: data})
		it := &ingestItem{subject: bnats.AgentSensor(f.agent, c.SensorKind()), data: msg, at: arrived}
		if len(sent) > 0 {
			it.sentAt = sent[0]
		}
		if err := f.s.ingestSensorMessage(f.ctx, it); err != nil {
			t.Errorf("the result was refused: %v", err)
		}
		good, err := f.st.LastCustomSuccess(f.ctx, f.agent, c.SensorKind())
		if err != nil {
			t.Fatal(err)
		}
		now, err := f.st.GetSensorData(f.ctx, f.agent, c.SensorKind())
		if err != nil {
			t.Fatal(err)
		}
		if good == nil || now == nil || string(good.Data) != string(now.Data) {
			t.Errorf("the last result and the last good one differ: %+v, %+v", now, good)
			return &store.SensorRecord{}
		}
		return now
	}
}

func rawOf(t *testing.T, r *store.SensorRecord) string {
	t.Helper()
	var res proto.CustomSensorResult
	if err := json.Unmarshal(r.Data, &res); err != nil || res.Raw == nil {
		return ""
	}
	return *res.Raw
}

// What a sensor prints can hold a NUL, as /proc/1/cmdline does, which
// Postgres refuses in JSON too.
func TestCustomSensorOutputWithANULIsRecorded(t *testing.T) {
	f := newMCPFixture(t)
	now := time.Now()
	if got := rawOf(t, sensorOn(t, f, proto.SensorOutput{})("/sbin/init\x00splash\x00", now, now)); got != "/sbin/initsplash" {
		t.Errorf("on record: %q", got)
	}
	// In JSON output it is an escape, which only becomes a NUL once parsed.
	row := sensorOn(t, f, proto.SensorOutput{Format: "json"}, proto.SensorField{Name: "name", Type: "string"})(`[{"name":"a\u0000b\\u0000"}]`, now, now)
	var res proto.CustomSensorResult
	if err := json.Unmarshal(row.Data, &res); err != nil || len(res.Rows) != 1 || res.Rows[0]["name"] != `ab\u0000` {
		t.Errorf("on record: %s (%v)", row.Data, err)
	}
}

// Results are kept in the order they arrive. By the endpoint's own clock, one
// that ran ahead for a while kept its old result until that time came.
func TestCustomSensorResultsAfterAClockThatRanAhead(t *testing.T) {
	f := newMCPFixture(t)
	record := sensorOn(t, f, proto.SensorOutput{})
	now := time.Now().UTC()
	record("ahead", now.AddDate(1, 0, 0), now)
	if got := rawOf(t, record("set right", now.Add(time.Minute), now.Add(time.Minute))); got != "set right" {
		t.Errorf("on record: %q", got)
	}
	// One that arrives again, late, does not come back.
	if got := rawOf(t, record("ahead", now.AddDate(1, 0, 0), now)); got != "set right" {
		t.Errorf("after an old one was delivered again: %q", got)
	}
}

// A result counts until it is too old. Dated in the future, it counted for as
// long as the endpoint's clock was ahead after the sensor had stopped.
func TestCustomSensorResultFromTheFutureStillGoesStale(t *testing.T) {
	f := newMCPFixture(t)
	record := sensorOn(t, f, proto.SensorOutput{})
	arrived := time.Now().UTC().Truncate(time.Second)
	if got := record("ahead", arrived.Add(5*time.Hour), arrived).CollectedAt; !got.Equal(arrived) {
		t.Errorf("collected at %s, after it arrived at %s", got, arrived)
	}
	// One that waited in the agent's outbox keeps the time it was collected.
	collected := arrived.Add(-time.Hour)
	if got := record("waited", collected, arrived.Add(time.Second)).CollectedAt; !got.Equal(collected) {
		t.Errorf("collected at %s, want %s", got, collected)
	}
}

// A sensor that just ran on an endpoint whose clock is slow read as stale, and
// its result left computer groups.
func TestCustomSensorResultOfASlowClockIsCurrent(t *testing.T) {
	f := newMCPFixture(t)
	record := sensorOn(t, f, proto.SensorOutput{})
	arrived := time.Now().UTC().Truncate(time.Second)
	for name, off := range map[string]time.Duration{"slow": -5 * time.Hour, "right": 0, "fast": 5 * time.Hour} {
		endpoint := arrived.Add(off)
		if got := record(name, endpoint, arrived, endpoint).CollectedAt; !got.Equal(arrived) {
			t.Errorf("%s clock: collected at %s, want %s", name, got, arrived)
		}
		// How long it waited in the outbox holds by any clock.
		arrived = arrived.Add(time.Second)
		if got := record(name+" waited", endpoint.Add(-2*time.Hour), arrived, endpoint).CollectedAt; !got.Equal(arrived.Add(-2 * time.Hour)) {
			t.Errorf("%s clock: one that waited two hours is dated %s, want %s", name, got, arrived.Add(-2*time.Hour))
		}
		arrived = arrived.Add(time.Second)
	}
}

// The check of the updates is compared with the list it describes, so both are
// dated by the same clock: with a slow one a failing check did not show.
func TestPatchCheckOfASlowClock(t *testing.T) {
	f := newMCPFixture(t)
	arrived := time.Now().UTC().Truncate(time.Second)
	slow := arrived.Add(-5 * time.Hour)
	for _, m := range []struct {
		kind proto.SensorKind
		data any
	}{{proto.SensorPatches, []proto.PatchInfo{}}, {proto.SensorPatchStatus, proto.PatchStatus{Error: "no network", CheckedAt: slow}}} {
		data, _ := json.Marshal(m.data)
		msg, _ := json.Marshal(proto.SensorSnapshot{AgentID: f.agent, Sensor: m.kind, Timestamp: slow, Data: data})
		if err := f.s.ingestSensorMessage(f.ctx, &ingestItem{subject: bnats.AgentSensor(f.agent, string(m.kind)), data: msg, at: arrived, sentAt: slow}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := f.st.GetSensorData(f.ctx, f.agent, string(proto.SensorPatches))
	if err != nil || list == nil {
		t.Fatal(list, err)
	}
	status, err := f.st.GetSensorData(f.ctx, f.agent, string(proto.SensorPatchStatus))
	if err != nil || status == nil {
		t.Fatal(status, err)
	}
	var st proto.PatchStatus
	if err := json.Unmarshal(status.Data, &st); err != nil || st.CheckedAt.Before(list.CollectedAt) || !st.CheckedAt.Equal(arrived) ||
		st.FailingSince == nil || !st.FailingSince.Equal(arrived) {
		t.Errorf("checked at %s, failing since %v, the list is from %s; want %s (%v)", st.CheckedAt, st.FailingSince, list.CollectedAt, arrived, err)
	}
}

// An agent that is told "no sensors" stops them, and runs them all at once
// when they are back. That the server could not look is not that answer.
func TestCustomSensorsAreNotDroppedWhenTheyCannotBeRead(t *testing.T) {
	f := newMCPFixture(t)
	if reply := f.s.customSensorsFor(f.ctx, f.agent, 3); reply.Error != "" {
		t.Errorf("read: %+v", reply)
	}
	f.st.Close()
	if reply := f.s.customSensorsFor(f.ctx, f.agent, 3); reply.Error == "" {
		t.Error("the database is away, and the agent is told that there are no sensors")
	}
}
