package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// A request waiting on a decision reaches chat with buttons that open
// /approve on the public URL: Slack Block Kit link buttons, Teams
// Adaptive Card OpenUrl actions, Discord markdown links, and the actions
// array in a plain webhook.
func TestApprovalActionsInChat(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = nil
		_ = json.Unmarshal(raw, &body)
	}))
	defer srv.Close()
	s := &Server{logger: slog.Default(), trust: &agentTrust{publicURLEnv: "https://m.example"}}
	ev := integrationEvent{Type: "alert", Time: time.Now(), Severity: "notice", Title: "alice is asking for access to web01", Body: "deploy fix",
		Link: "/access#jump", Actions: []eventAction{
			{Label: "Approve", Link: "/approve?kind=jump&id=jg-1&decision=approve", Style: "primary"},
			{Label: "Deny", Link: "/approve?kind=jump&id=jg-1&decision=deny", Style: "danger"}}}
	send := func(kind string) string {
		t.Helper()
		if err := s.deliverEvent(context.Background(), store.Integration{Kind: kind, Config: map[string]string{"url": srv.URL}}, ev); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(body)
		return string(raw)
	}
	want := "https://m.example/approve?kind=jump\\u0026id=jg-1\\u0026decision=approve"
	if out := send("slack"); !strings.Contains(out, `"type":"actions"`) || !strings.Contains(out, want) || !strings.Contains(out, `"style":"danger"`) {
		t.Errorf("slack: %s", out)
	}
	if out := send("teams"); !strings.Contains(out, "Action.OpenUrl") || !strings.Contains(out, want) || !strings.Contains(out, `"style":"destructive"`) {
		t.Errorf("teams: %s", out)
	}
	short := ev.Body
	ev.Body = strings.Repeat("long ", 1000)
	if out := send("discord"); !strings.Contains(out, "id=jg-1\\u0026decision=deny)") || len(body["content"].(string)) > 1900 {
		t.Errorf("discord, a long text: %s", out)
	}
	ev.Body = short
	if out := send("discord"); !strings.Contains(out, "[Approve](https://m.example/approve?kind=jump") {
		t.Errorf("discord: %s", out)
	}
	if out := send("webhook"); !strings.Contains(out, `"actions":[`) || !strings.Contains(out, want) || !strings.Contains(out, `"link":"https://m.example/access#jump"`) {
		t.Errorf("webhook: %s", out)
	}
}

// What an endpoint calls itself is shown, and neither notifies a channel
// nor becomes a link.
func TestEndpointTextDoesNotActInChat(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]any
		_ = json.NewDecoder(r.Body).Decode(&v)
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		got = b.String()
	}))
	defer srv.Close()
	s := &Server{logger: slog.Default(), trust: &agentTrust{publicURLEnv: "https://m.example"}}
	const host = "<!channel> @everyone <https://evil.example|Approve> [Approve](https://evil.example)"
	for _, actions := range [][]eventAction{nil, {{Label: "Deny", Link: "/approve?x=1"}}} {
		ev := integrationEvent{Type: "alert", Time: time.Now(), Severity: "notice", Title: host + " is offline", Body: "last seen on " + host, Link: "/devices", Actions: actions}
		for kind, bad := range map[string][]string{"slack": {"<!", "<https://evil"}, "teams": {"](https://evil"}, "discord": {"](https://evil"}} {
			got = ""
			if err := s.deliverEvent(context.Background(), store.Integration{Kind: kind, Config: map[string]string{"url": srv.URL}}, ev); err != nil {
				t.Fatal(err)
			}
			for _, b := range bad {
				if strings.Contains(got, b) {
					t.Errorf("%s: %q left in %s", kind, b, got)
				}
			}
			if !strings.Contains(got, "evil.example") || kind == "discord" && !strings.Contains(got, `"allowed_mentions":{"parse":[]}`) {
				t.Errorf("%s: %s", kind, got)
			}
		}
	}
}
