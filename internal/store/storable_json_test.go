package store

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestStorableJSON(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":"x\u0000y"}`:       `{"a":"xy"}`,
		`{"a":"x\\u0000y"}`:      `{"a":"x\\u0000y"}`,
		`{"a":"x\\\u0000y"}`:     `{"a":"x\\y"}`,
		`{"a":"\u0000\u0000\\"}`: `{"a":"\\"}`,
		`["\"\u0000","\u0001"]`:  `["\"","\u0001"]`,
		`[1,2]`:                  `[1,2]`,
	} {
		if got := string(storableJSON([]byte(in))); got != want {
			t.Errorf("%s became %s, want %s", in, got, want)
		}
	}
}

// The JSON stays what it was, but for the NULs in it.
func FuzzStorableJSON(f *testing.F) {
	for _, s := range []string{`{"a":"x\u0000y"}`, `["\\u0000","\\\u0000"]`, `"\u0000"`, `\`, `{"\u0000":1}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out := storableJSON(data)
		var was, is any
		if json.Unmarshal(data, &was) != nil {
			return
		}
		if err := json.Unmarshal(out, &is); err != nil {
			t.Fatalf("%q became %q: %v", data, out, err)
		}
		if s, ok := was.(string); ok && strings.ReplaceAll(s, "\x00", "") != is {
			t.Fatalf("%q became %q", s, is)
		}
		if !strings.Contains(string(data), `\u0000`) && !reflect.DeepEqual(was, is) {
			t.Fatalf("%q changed to %q", data, out)
		}
		if again, _ := json.Marshal(is); strings.Contains(strings.ReplaceAll(string(again), `\\`, ""), `\u0000`) {
			t.Fatalf("a NUL is left in %q", out)
		}
	})
}
