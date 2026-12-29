package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/mustra-dev/mustra/internal/version"
)

// The protocol since its revision of 2026-07-28 has no handshake: each request
// says in its _meta which revision it speaks and what the client can do, and
// repeats in headers what a proxy may want to route by. This server never kept
// a session, so both ways are served side by side at one address: a request
// with that _meta is answered here, initialize begins the older way.

const (
	mcpStatelessVersion = "2026-07-28"

	mcpHeaderMismatch     = -32020
	mcpUnsupportedVersion = -32022

	mcpMetaVersion      = "io.modelcontextprotocol/protocolVersion"
	mcpMetaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	mcpMetaServer       = "io.modelcontextprotocol/serverInfo"

	// mcpListFresh is how long a client may keep the list of tools. It
	// depends on the caller's permissions, which can be taken away.
	mcpListFresh = 5 * 60 * 1000
)

func mcpServerInfo() map[string]any {
	return map[string]any{"name": "mustra", "version": version.Version}
}

// mcpVersions are all the revisions spoken here, newest first.
func mcpVersions() []string {
	return append([]string{mcpStatelessVersion}, mcpProtocolVersions...)
}

func mcpVersionError(asked string) *mcpError {
	return &mcpError{Code: mcpUnsupportedVersion, Message: "Unsupported protocol version",
		Data: map[string]any{"supported": mcpVersions(), "requested": asked}}
}

// mcpStateless reports whether a request is of the newer kind, and its _meta.
func mcpStateless(r *http.Request, req mcpRequest) (map[string]json.RawMessage, bool) {
	var params struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	_ = json.Unmarshal(req.Params, &params) // what is missing is found missing
	_, ok := params.Meta[mcpMetaVersion]
	return params.Meta, ok || r.Header.Get("MCP-Protocol-Version") == mcpStatelessVersion
}

// mcpCheckStateless holds a request to what the newer protocol requires of it.
// The headers must say what the body says: a proxy that let a request pass by
// its headers must not have let through another one.
func mcpCheckStateless(r *http.Request, req mcpRequest, meta map[string]json.RawMessage) *mcpError {
	var asked string
	if json.Unmarshal(meta[mcpMetaVersion], &asked) != nil || asked == "" {
		return &mcpError{Code: mcpInvalidParams, Message: "_meta needs " + mcpMetaVersion}
	}
	if h := r.Header.Get("MCP-Protocol-Version"); h != asked {
		return &mcpError{Code: mcpHeaderMismatch, Message: "the MCP-Protocol-Version header does not match the request's _meta"}
	}
	if asked != mcpStatelessVersion {
		return mcpVersionError(asked)
	}
	var capabilities map[string]json.RawMessage
	if json.Unmarshal(meta[mcpMetaCapabilities], &capabilities) != nil || capabilities == nil {
		return &mcpError{Code: mcpInvalidParams, Message: "_meta needs " + mcpMetaCapabilities}
	}
	if r.Header.Get("Mcp-Method") != req.Method {
		return &mcpError{Code: mcpHeaderMismatch, Message: "the Mcp-Method header does not match the request's method"}
	}
	if req.Method == "tools/call" {
		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &params)
		if name, ok := mcpHeaderValue(r.Header.Get("Mcp-Name")); !ok || name == "" || name != params.Name {
			return &mcpError{Code: mcpHeaderMismatch, Message: "the Mcp-Name header does not match the tool's name"}
		}
	}
	return nil
}

// mcpHeaderValue undoes the encoding for values a header cannot hold.
func mcpHeaderValue(v string) (string, bool) {
	inner, ok := strings.CutPrefix(v, "=?base64?")
	if !ok {
		return v, true
	}
	inner, ok = strings.CutSuffix(inner, "?=")
	raw, err := base64.StdEncoding.DecodeString(inner)
	return string(raw), ok && err == nil
}

// mcpAnswerStateless answers a request of the newer kind.
func (s *Server) mcpAnswerStateless(w http.ResponseWriter, r *http.Request, req mcpRequest, meta map[string]json.RawMessage) {
	resp := mcpResponse{JSONRPC: "2.0", ID: req.ID}
	if len(resp.ID) == 0 {
		resp.ID = json.RawMessage("null")
	}
	if resp.Error = mcpCheckStateless(r, req, meta); resp.Error != nil {
		writeJSONStatus(w, http.StatusBadRequest, resp)
		return
	}
	if len(req.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var result any
	switch req.Method {
	case "server/discover":
		result = map[string]any{
			"supportedVersions": mcpVersions(),
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"instructions":      mcpInstructions,
		}
	case "tools/list", "tools/call":
		result, resp.Error = s.mcpDispatch(r, req)
	default:
		resp.Error = &mcpError{Code: mcpMethodNotFound, Message: "Method not found"}
		writeJSONStatus(w, http.StatusNotFound, resp)
		return
	}
	if fields, ok := result.(map[string]any); ok && resp.Error == nil {
		fields["resultType"] = "complete"
		fields["_meta"] = map[string]any{mcpMetaServer: mcpServerInfo()}
		if req.Method != "tools/call" {
			fields["ttlMs"], fields["cacheScope"] = mcpListFresh, "private"
		}
	}
	resp.Result = result
	writeJSONResponse(w, resp)
}
