package server

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Only a count that is there and covers the whole day is a sample.
func TestStabilitySamplesAreNeverAFalseZero(t *testing.T) {
	at := time.Date(2026, 12, 1, 12, 3, 0, 0, time.UTC)
	for _, c := range []struct {
		name, data string
		want       map[string]float64
	}{
		{"both", `{"crashes":0,"crashes_hours":24,"service_restarts":7,"restarts_hours":24}`, map[string]float64{"crashes": 0, "service_restarts": 7}},
		{"not available", `{"crashes_unavailable":"this is a container","service_restarts":7,"restarts_hours":24}`, map[string]float64{"service_restarts": 7}},
		{"not a day yet", `{"crashes":0,"crashes_hours":23,"service_restarts":0}`, nil},
		{"forged", `{"crashes":-5,"crashes_hours":24,"service_restarts":1e99,"restarts_hours":24}`, nil},
		{"nothing", `null`, nil},
		{"not a summary", `["x"]`, nil},
	} {
		got := map[string]float64{}
		for _, s := range stabilitySamples(store.SensorSummary{AgentID: "a", CollectedAt: at, Data: json.RawMessage(c.data)}) {
			if s.AgentID != "a" || !s.At.Equal(at.Truncate(5*time.Minute)) {
				t.Errorf("%s: %+v", c.name, s)
			}
			got[s.Metric] = s.Value
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		for k, v := range c.want {
			if n, ok := got[k]; !ok || n != v {
				t.Errorf("%s: %s = %v (%v), want %v", c.name, k, n, ok, v)
			}
		}
	}
}

// A group rule on a count skips the endpoints that have none, whichever way
// it is asked.
func TestStabilityGroupRules(t *testing.T) {
	device := func(info *proto.StabilityInfo) groups.Device {
		d := groups.Device{Sensors: map[string][]map[string]any{}}
		if info != nil {
			raw, _ := json.Marshal([]proto.StabilityInfo{*info})
			rows, err := sensorRows(raw)
			if err != nil {
				t.Fatal(err)
			}
			d.Sensors["stability"] = rows
		}
		return d
	}
	zero, five := 0, 5
	for _, c := range []struct {
		op, value                     string
		none, old, zeroCount, crashes bool
	}{
		{groups.OpGT, "3", false, false, false, true},
		{groups.OpLT, "3", false, false, true, false},
		{groups.OpEquals, "0", false, false, true, false},
		{groups.OpNotEquals, "0", false, false, false, true},
	} {
		rule := []groups.Rule{{Field: "stability.crashes", Op: c.op, Value: c.value}}
		if err := rule[0].Validate(); err != nil {
			t.Fatal(err)
		}
		for name, x := range map[string]struct {
			d    groups.Device
			want bool
		}{
			"not available": {device(&proto.StabilityInfo{CrashesUnavailable: "container"}), c.none},
			"older agent":   {device(nil), c.old},
			"zero":          {device(&proto.StabilityInfo{Crashes: &zero}), c.zeroCount},
			"five":          {device(&proto.StabilityInfo{Crashes: &five}), c.crashes},
		} {
			if got := groups.Matches(x.d, rule, true); got != x.want {
				t.Errorf("%s %s on %s: %v, want %v", c.op, c.value, name, got, x.want)
			}
		}
	}
}
