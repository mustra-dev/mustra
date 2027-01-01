package groups

import "testing"

// A number is the same number however it is written. Text made of digits and
// dots, a version, is not a number: 1.1 and 1.10 are two releases.
func TestNumbersAreComparedAsNumbers(t *testing.T) {
	d := Device{CPUCount: 4, MemTotalMB: 16000, Sensors: map[string][]map[string]any{
		"disks":    {{"mountpoint": "/", "used_percent": 95.0}, {"mountpoint": "/home", "used_percent": 9.0}},
		"software": {{"name": "tool", "version": "1.10"}},
		"patches":  {},
	}}
	for _, c := range []struct {
		field, op, value string
		want             bool
	}{
		{"disks.used_percent", OpEquals, "95", true},
		{"disks.used_percent", OpEquals, "95.0", true},
		{"disks.used_percent", OpEquals, " 95 ", true},
		{"disks.used_percent", OpEquals, "9.5", false},
		{"disks.used_percent", OpEquals, "", false},
		{"disks.used_percent", OpNotEquals, "95.0", false},
		{"disks.used_percent", OpNotEquals, "96.0", true},
		{"disks.used_percent", OpIn, "1, 95.0", true},
		{"disks.used_percent", OpIn, "1, 2", false},
		{"disks.used_percent", OpNotIn, "1, 95.0", false},
		{"disks.used_percent", OpNotIn, "1, 2", true},
		{"disks.used_percent", OpGT, "94.9", true},
		{"disks.used_percent", OpGT, "100", false}, // as text, "95" and "9" are greater
		{"disks.used_percent", OpLT, "10", true},
		{"disks.used_percent", OpStartsWith, "9", true},
		{"software.version", OpEquals, "1.1", false},
		{"software.version", OpNotEquals, "1.1", true},
		{"software.version", OpIn, "1.1, 1.100", false},
		{"cpu_count", OpEquals, "4.0", true},
		{"cpu_count", OpGT, "10", false},
		{"cpu_count", OpIn, "2, 4", true},
		{"cpu_count", OpIn, "2, 4.0", true},
		{"cpu_count", OpNotIn, "2, 4", false},
		{"cpu_count", OpNotIn, "2, 8", true},
		{"mem_total_mb", OpStartsWith, "16", true},
		{"mem_total_mb", OpNotContain, "16", false},
		{"disks.count", OpIn, "2, 3", true},
		{"disks.count", OpNotIn, "2, 3", false},
		{"disks.count", OpExists, "", true},
		{"disks.count", OpNotExists, "", false},
		{"patches.count", OpExists, "", true}, // none is a count
		{"services.count", OpExists, "", false},
		{"services.count", OpNotIn, "2", false}, // never reported
		{"services.count", OpNotExists, "", false},
	} {
		r := Rule{Field: c.field, Op: c.op, Value: c.value}
		if got := r.matches(d); got != c.want {
			t.Errorf("%s %s %q: %v, want %v", c.field, c.op, c.value, got, c.want)
		}
	}
}
