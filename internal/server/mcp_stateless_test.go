package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"testing"
)

const mcpModernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"t","version":"1"}}`

func mcpModern(method, params string) string {
	if params != "" {
		params += ","
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{%s%s}}`, method, params, mcpModernMeta)
}

func mcpModernHeaders(method string, more ...string) []string {
	return append([]string{"MCP-Protocol-Version", "2026-07-28", "Mcp-Method", method}, more...)
}

func TestMCPWithoutAHandshake(t *testing.T) {
	s := &Server{}
	discover, rpcErr := mcpResult(t, mcpCall(t, s, mcpModern("server/discover", ""), mcpModernHeaders("server/discover")...))
	if rpcErr != nil {
		t.Fatal(rpcErr)
	}
	if got := fmt.Sprint(discover["supportedVersions"]); got != "[2026-07-28 2025-11-25 2025-06-18 2025-03-26]" {
		t.Error(got)
	}
	if !reflect.DeepEqual(discover["capabilities"], map[string]any{"tools": map[string]any{}}) || discover["instructions"] != mcpInstructions {
		t.Errorf("%v", discover)
	}

	list, rpcErr := mcpResult(t, mcpCall(t, s, mcpModern("tools/list", ""), mcpModernHeaders("tools/list")...))
	if rpcErr != nil || len(list["tools"].([]any)) == 0 {
		t.Fatal(list, rpcErr)
	}
	for name, got := range map[string]map[string]any{"server/discover": discover, "tools/list": list} {
		info, _ := got["_meta"].(map[string]any)["io.modelcontextprotocol/serverInfo"].(map[string]any)
		if got["resultType"] != "complete" || got["cacheScope"] != "private" || got["ttlMs"].(float64) <= 0 || info["name"] != "mustra" {
			t.Errorf("%s: %v", name, got)
		}
	}
	// The older way knows none of these fields.
	old, _ := mcpResult(t, mcpCall(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, "MCP-Protocol-Version", "2025-11-25"))
	if len(old) != 1 || !reflect.DeepEqual(old["tools"], list["tools"]) {
		t.Errorf("tools/list for an older client: %d fields", len(old))
	}

	call := mcpModern("tools/call", `"name":"list_containers","arguments":{"update":"nonsense"}`)
	for _, name := range []string{"list_containers", "=?base64?" + base64.StdEncoding.EncodeToString([]byte("list_containers")) + "?="} {
		got, rpcErr := mcpResult(t, mcpCall(t, s, call, mcpModernHeaders("tools/call", "Mcp-Name", name)...))
		if rpcErr != nil || got["resultType"] != "complete" || got["isError"] != true || got["ttlMs"] != nil {
			t.Errorf("%s: %v %v", name, got, rpcErr)
		}
	}
	if rec := mcpCall(t, s, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{`+mcpModernMeta+`}}`, mcpModernHeaders("notifications/cancelled")...); rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Errorf("a notification: %d %s", rec.Code, rec.Body)
	}
}

func TestMCPStatelessRefusals(t *testing.T) {
	s := &Server{}
	list, call := mcpModern("tools/list", ""), mcpModern("tools/call", `"name":"list_containers"`)
	future := `{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2031-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}`
	for name, c := range map[string]struct {
		body    string
		headers []string
		status  int
		code    int
	}{
		"no headers":                    {list, nil, 400, mcpHeaderMismatch},
		"no version header":             {list, []string{"Mcp-Method", "tools/list"}, 400, mcpHeaderMismatch},
		"another version in the header": {list, []string{"MCP-Protocol-Version", "2025-11-25", "Mcp-Method", "tools/list"}, 400, mcpHeaderMismatch},
		"no method header":              {list, []string{"MCP-Protocol-Version", "2026-07-28"}, 400, mcpHeaderMismatch},
		"another method in the header":  {call, mcpModernHeaders("tools/list", "Mcp-Name", "list_containers"), 400, mcpHeaderMismatch},
		"no tool in the header":         {call, mcpModernHeaders("tools/call"), 400, mcpHeaderMismatch},
		"another tool in the header":    {call, mcpModernHeaders("tools/call", "Mcp-Name", "list_endpoints"), 400, mcpHeaderMismatch},
		"a damaged tool in the header":  {call, mcpModernHeaders("tools/call", "Mcp-Name", "=?base64?!!?="), 400, mcpHeaderMismatch},
		"no _meta":                      {`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, mcpModernHeaders("tools/list"), 400, mcpInvalidParams},
		"no capabilities":               {`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, mcpModernHeaders("tools/list"), 400, mcpInvalidParams},
		"a later version":               {future, []string{"MCP-Protocol-Version", "2031-01-01", "Mcp-Method", "tools/list"}, 400, mcpUnsupportedVersion},
		"a later version, older way":    {`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, []string{"MCP-Protocol-Version", "2031-01-01"}, 400, mcpUnsupportedVersion},
		"initialize":                    {mcpModern("initialize", ""), mcpModernHeaders("initialize"), 404, mcpMethodNotFound},
		"ping":                          {mcpModern("ping", ""), mcpModernHeaders("ping"), 404, mcpMethodNotFound},
		"resources/list":                {mcpModern("resources/list", ""), mcpModernHeaders("resources/list"), 404, mcpMethodNotFound},
	} {
		rec := mcpCall(t, s, c.body, c.headers...)
		_, rpcErr := mcpResult(t, rec)
		if rec.Code != c.status || rpcErr == nil || rpcErr.Code != c.code || rec.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
			continue
		}
		if c.code == mcpUnsupportedVersion {
			data, _ := json.Marshal(rpcErr.Data)
			if string(data) != `{"requested":"2031-01-01","supported":["2026-07-28","2025-11-25","2025-06-18","2025-03-26"]}` {
				t.Errorf("%s: %s", name, data)
			}
		}
	}
	// A tool that does not exist is refused as before.
	if _, rpcErr := mcpResult(t, mcpCall(t, s, mcpModern("tools/call", `"name":"nothing"`), mcpModernHeaders("tools/call", "Mcp-Name", "nothing")...)); rpcErr == nil || rpcErr.Code != mcpInvalidParams {
		t.Error(rpcErr)
	}
}
