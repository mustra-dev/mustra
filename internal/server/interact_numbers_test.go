package server

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/groups"
)

// The per-record view shows a large number as every other view does.
func TestRecordRowsShowLargeNumbers(t *testing.T) {
	d := groups.Device{AgentID: "a", Sensors: map[string][]map[string]any{"custom_disk": {{"kb": float64(5000000)}}}}
	reporting := 0
	rows := recordQuestionRows([]groups.Device{d}, questionRequest{Get: []string{"custom_disk.kb"}, RecordSensor: "custom_disk"}, &reporting)
	if len(rows) != 1 || rows[0].Values[0] != "5000000" {
		t.Errorf("rows: %+v", rows)
	}
}
