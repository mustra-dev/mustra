package sensoroutput

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

const nestedDoc = `{"site":"east","hosts":[
 {"name":"a","tags":["x","y"],"disks":[{"dev":"sda","parts":[{"n":1},{"n":2}]},{"dev":"sdb"}]},
 {"name":"b","tags":[]},
 {"name":"c","disks":null},
 {"name":"d","disks":{"dev":"nvme0","parts":[{"n":7}]}}]}`

func fieldsOf(names string) (fs []proto.SensorField) {
	for _, n := range strings.Fields(names) {
		n, kind, ok := strings.Cut(n, ":")
		if !ok {
			kind = "string"
		}
		fs = append(fs, proto.SensorField{Name: n, Type: kind})
	}
	return fs
}

func TestNestedRows(t *testing.T) {
	type paths = map[string]string
	for _, c := range []struct {
		raw, row, fields string
		paths            paths
		want, err        string
	}{
		{nestedDoc, "hosts[].disks[]", "dev host site", paths{"host": "../name", "site": "../../site"},
			`[{"dev":"sda","host":"a","site":"east"},{"dev":"sdb","host":"a","site":"east"},{"dev":"nvme0","host":"d","site":"east"}]`, ""},
		{nestedDoc, "hosts[].tags", "host tag", paths{"host": "../name", "tag": "$"}, `[{"host":"a","tag":"x"},{"host":"a","tag":"y"}]`, ""},
		{nestedDoc, "hosts", "name site", paths{"site": "../site"}, `[{"name":"a","site":"east"},{"name":"b","site":"east"},{"name":"c","site":"east"},{"name":"d","site":"east"}]`, ""},
		{nestedDoc, "hosts[]", "name", nil, `[{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"}]`, ""},
		{`{"hosts":[{"disks":[{"parts":[{"n":1},{"n":2}]},{}]}]}`, "hosts[].disks[].parts[]", "n:number", nil, `[{"n":1},{"n":2}]`, ""},
		{`[[1,2],[],[3]]`, "[][]", "value:number", nil, `[{"value":1},{"value":2},{"value":3}]`, ""},
		// Arrays side by side stay apart: only the one named gives rows.
		{`{"a":[{"x":1},{"x":2}],"b":[{"y":1}]}`, "a[]", "x:number y:number", nil, `[{"x":1,"y":null},{"x":2,"y":null}]`, ""},
		// A name with brackets is still reached by a JSON Pointer.
		{`{"a[]":[{"x":1}]}`, "/a[]", "x:number", nil, `[{"x":1}]`, ""},
		{nestedDoc, "hosts[].disks[].parts[]", "n:number", nil, "", `"disks" is not an array`},
		{nestedDoc, "racks[].hosts", "n", nil, "", `"racks" not found`},
		{nestedDoc, "hosts[].tags", "host tag", paths{"host": "../name"}, "", "expected an object"},
		{nestedDoc, "hosts", "site", paths{"site": "../../site"}, "", "too far"},
	} {
		rows, err := Parse(c.raw, proto.SensorOutput{Format: "json", RowPath: c.row, Paths: c.paths}, fieldsOf(c.fields))
		got, _ := json.Marshal(rows)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) || rows != nil {
				t.Errorf("%s: %s %v, want %q", c.row, got, err, c.err)
			}
		} else if err != nil || string(got) != c.want {
			t.Errorf("%s:\n got %s %v\nwant %s", c.row, got, err, c.want)
		}
	}
}

func TestValidateNestedPaths(t *testing.T) {
	for _, c := range []struct{ format, row, path, err string }{
		{"json", "hosts[].disks[]", "../../site", ""},
		{"jsonl", "hosts", "../site", ""},
		{"json", "hosts[].disks", "../../../x", "goes up 3 levels"},
		{"json", "hosts[]disks", "x", "after []"},
		{"json", "hosts[]..", "x", ""}, // an empty name, as before
		{"json", "hosts[].", "x", "after []"},
		// A column can be called anything.
		{"delimited", "", "../../x", ""},
	} {
		o := proto.SensorOutput{Format: c.format, RowPath: c.row, Paths: map[string]string{"f": c.path}, Delimiter: ","}
		err := Validate(fieldsOf("f"), map[string]proto.SensorPlatform{"linux": {Output: o}})
		if c.err == "" && err != nil || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s %s: %v, want %q", c.row, c.path, err, c.err)
		}
	}
}
