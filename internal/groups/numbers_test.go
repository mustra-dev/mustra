package groups

import (
	"encoding/json"
	"testing"
)

// Sensor rows arrive as JSON, so every number in them is a float64. From a
// million on, plain formatting writes it with an exponent, which no rule says.
func TestSensorFieldMatchesLargeNumbers(t *testing.T) {
	var rows []map[string]any
	if err := json.Unmarshal([]byte(`[{"kb": 5000000, "ids": [1048576]}]`), &rows); err != nil {
		t.Fatal(err)
	}
	d := Device{AgentID: "a", Sensors: map[string][]map[string]any{"custom_disk": rows}}
	for _, c := range []struct {
		field, op, value string
		want             bool
	}{
		{"custom_disk.kb", OpEquals, "5000000", true},
		{"custom_disk.kb", OpNotEquals, "5000000", false},
		{"custom_disk.kb", OpIn, "1,5000000", true},
		{"custom_disk.kb", OpNotEquals, "6000000", true},
		{"custom_disk.kb", OpGT, "4999999", true},
		{"custom_disk.ids", OpEquals, "1048576", true},
	} {
		if got := Matches(d, []Rule{{c.field, c.op, c.value}}, true); got != c.want {
			t.Errorf("%s %s %s = %v, want %v", c.field, c.op, c.value, got, c.want)
		}
	}
}
