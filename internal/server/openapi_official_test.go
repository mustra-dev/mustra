package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// officialSchema compiles the OpenAPI Initiative's 3.2 schema from
// testdata. Nothing is fetched: a reference to a file that is not there
// fails.
func officialSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	files, err := filepath.Glob("testdata/oas-3.2/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no schemas: %v", err)
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(jsonschema.SchemeURLLoader{})
	root := ""
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		id, _ := doc.(map[string]any)["$id"].(string)
		if err := c.AddResource(id, doc); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if strings.Contains(id, "/schema-base/") {
			root = id
		}
	}
	sch, err := c.Compile(root)
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

// The API document is a valid OpenAPI 3.2 document by the specification's
// own schema, which also checks every schema in it against the OpenAPI
// dialect.
func TestOpenAPIMatchesTheOfficialSchema(t *testing.T) {
	s := &Server{logger: slog.Default()}
	s.routes()
	raw, err := json.Marshal(s.openAPISpec())
	if err != nil {
		t.Fatal(err)
	}
	sch := officialSchema(t)
	check := func(raw []byte) error {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		return sch.Validate(doc)
	}
	if err := check(raw); err != nil {
		t.Errorf("%.4000v", err)
	}

	// The check has to be able to fail, in the document's own shape and in
	// a schema inside it.
	for what, broken := range map[string]string{
		"a parameter in no known place": `{"openapi":"3.2.0","info":{"title":"x","version":"1"},"paths":{"/a":{"get":{"parameters":[{"name":"n","in":"nowhere","schema":{}}]}}}}`,
		"a schema of no known type":     `{"openapi":"3.2.0","info":{"title":"x","version":"1"},"paths":{},"components":{"schemas":{"A":{"type":"text"}}}}`,
	} {
		if check([]byte(broken)) == nil {
			t.Errorf("%s passed", what)
		}
	}
}
