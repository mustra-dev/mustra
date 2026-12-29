package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// Without a public URL a chat message names the console page in words. Slack
// answers 400 to a button whose address is a path, so the message was lost.
func TestChatWithoutAPublicURL(t *testing.T) {
	s, st := provisioningTestServer(t)
	ctx := context.Background()
	if err := st.SetSetting(ctx, settingAgentPublicURL, "", "test"); err != nil {
		t.Fatal(err)
	}
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var v any
		_ = json.Unmarshal(raw, &v)
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(v)
		got = b.String()
	}))
	defer srv.Close()
	plain := integrationEvent{Type: "alert", Time: time.Now(), Severity: "warning", Title: "Disk full", Body: "95 %", Link: "/alerts"}
	asking := plain
	asking.Actions = []eventAction{{Label: "Approve", Link: "/approve?id=1&decision=approve", Style: "primary"}}
	for _, kind := range []string{"slack", "discord", "teams"} {
		in := store.Integration{Kind: kind, Config: map[string]string{"url": srv.URL}}
		for want, ev := range map[string]integrationEvent{
			`In Mustra: /alerts`: plain,
			`Approve in Mustra: /approve?id=1&decision=approve`: asking,
		} {
			got = ""
			if err := s.deliverEvent(ctx, in, ev); err != nil {
				t.Fatal(err)
			}
			if kind == "slack" {
				want = slackText(want) // which Slack shows as the plain path
			}
			if !strings.Contains(got, want) || strings.Contains(got, `"url":`) || strings.Contains(got, "](") || strings.Contains(got, "</") {
				t.Errorf("%s: %s", kind, got)
			}
		}
	}
}
