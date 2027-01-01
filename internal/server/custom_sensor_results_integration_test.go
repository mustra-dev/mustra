package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// sensorOn saves a custom sensor and answers a function that records one
// result of it, and what is on record afterwards.
func sensorOn(t *testing.T, f *mcpFixture, output proto.SensorOutput, fields ...proto.SensorField) (record func(raw string, collected, arrived time.Time) *store.SensorRecord) {
	t.Helper()
	c, err := f.st.UpsertCustomSensor(f.ctx, store.CustomSensor{ID: idgen.New("csn-"), Name: idgen.New("results "), Commands: map[string]string{"linux": "true"},
		Platforms: map[string]proto.SensorPlatform{"linux": {Language: "shell", Output: output}}, Fields: fields, Enabled: true, IntervalSeconds: 60, TimeoutSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteCustomSensor(f.ctx, c.ID) })
	return func(raw string, collected, arrived time.Time) *store.SensorRecord {
		t.Helper()
		data, _ := json.Marshal(proto.CustomSensorResult{Raw: &raw, Revision: c.Revision("linux")})
		if err := f.s.recordSnapshot(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorKind(c.SensorKind()), Timestamp: collected, Data: data}, arrived); err != nil {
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
