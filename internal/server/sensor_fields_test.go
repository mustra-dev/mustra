package server

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// keptFields is what sensorFieldRows has to answer, taken the long way.
func keptFields(data []byte, keys map[string]bool) ([]map[string]any, error) {
	rows, err := sensorRows(data)
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, row := range rows {
		kept := map[string]any{}
		for k, v := range row {
			if keys[k] {
				kept[k] = v
			}
		}
		out = append(out, kept)
	}
	return out, nil
}

func checkFieldRows(t *testing.T, data []byte) {
	t.Helper()
	keys := map[string]bool{"name": true, "n": true}
	want, wantErr := keptFields(data, keys)
	rows, err := sensorFieldRows(data, keys, new(sharedRows))
	if (err != nil) != (wantErr != nil) {
		t.Fatalf("%q: error %v, want %v", data, err, wantErr)
	}
	if err != nil {
		return
	}
	got := []map[string]any{}
	for _, row := range rows { // a snapshot of another shape comes whole
		kept := map[string]any{}
		for k, v := range row {
			if keys[k] {
				kept[k] = v
			}
		}
		got = append(got, kept)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q: got %v, want %v", data, got, want)
	}
}

var fieldRowSeeds = []string{
	`[{"name":"curl","version":"8","n":1},{"n":12345678901234567890,"x":{"name":"inner"}}]`,
	`[]`, `null`, ``, `{}`, `{"name":"one row"}`, `[1,2]`, `[{"name":"a"},null]`, `[{"name":"a"}`, `[{"name":"a"}] trailing`,
	`[{"name":"a","name":"b"}]`, `[{"name":["x",{"n":1}],"n":null}]`, "[{\"name\":\"\xff\"}]", `[{"n\u0061me":"escaped key"}]`,
	`[{"Name":"other case"}]`, `[{"n":1e400}]`, `[{"x":tru}]`,
}

// Reading only some fields of a snapshot gives those as reading all does.
func TestSensorFieldRows(t *testing.T) {
	for _, data := range fieldRowSeeds {
		checkFieldRows(t, []byte(data))
	}
	rows, err := sensorFieldRows([]byte(fieldRowSeeds[0]), map[string]bool{"name": true}, new(sharedRows))
	if err != nil || len(rows) != 2 || len(rows[0]) != 1 || len(rows[1]) != 0 {
		t.Errorf("fields nobody asked for were kept: %v, %v", rows, err)
	}
}

func FuzzSensorFieldRows(f *testing.F) {
	for _, data := range fieldRowSeeds {
		f.Add([]byte(data))
	}
	f.Fuzz(checkFieldRows)
}

func TestEachSnapshotKeepsTheOrder(t *testing.T) {
	rows := make([]store.AgentSensorRow, 500)
	for i := range rows {
		rows[i].Data = json.RawMessage(fmt.Sprint(i))
	}
	for i, got := range eachSnapshot(rows, func(r store.AgentSensorRow) string { return string(r.Data) }) {
		if got != fmt.Sprint(i) {
			t.Fatalf("row %d answered %s", i, got)
		}
	}
	if got := eachSnapshot(nil, func(store.AgentSensorRow) int { return 1 }); len(got) != 0 {
		t.Errorf("no rows gave %v", got)
	}
}
