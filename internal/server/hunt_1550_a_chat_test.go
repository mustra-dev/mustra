package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/store"
)

// An incremental export moves past what it delivered, so the rows a chat
// message had no room for were never sent.
func TestAChatExportSendsEveryRow(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		_ = json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m["content"]+m["text"])
	}))
	defer srv.Close()
	t.Setenv("MUSTRA_WEBHOOK_ALLOWED_HOSTS", "127.0.0.1")
	s := &Server{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	send := func(style string, rows int) {
		t.Helper()
		got = nil
		var body strings.Builder
		for i := range rows {
			fmt.Fprintf(&body, "row-%04d é%s\n", i, strings.Repeat("x", 80))
		}
		if err := s.deliverWebhook(t.Context(), store.ExportConfig{Target: srv.URL, WebhookStyle: style}, []byte(body.String()), "text/csv"); err != nil {
			t.Fatal(err)
		}
		for _, m := range got {
			if n := utf8.RuneCountInString(m); n > 2000 || !utf8.ValidString(m) {
				t.Errorf("a message of %d characters", n)
			}
		}
	}
	for _, style := range []string{"discord", "slack"} {
		send(style, 60)
		all := strings.Join(got, "\n")
		for i := range 60 {
			if strings.Count(all, fmt.Sprintf("row-%04d é%s\n", i, strings.Repeat("x", 80))) != 1 {
				t.Errorf("%s: row %d was not sent whole, once", style, i)
			}
		}
		if strings.Contains(all, "Cut here") {
			t.Errorf("%s: says it was cut", style)
		}
	}
	send("slack", 1)
	if len(got) != 1 {
		t.Errorf("one row took %d messages", len(got))
	}
	// Too much for a chat: it says how much is missing.
	send("discord", 500)
	sent := strings.Count(strings.Join(got, ""), "row-")
	if want := fmt.Sprintf("Cut here: %d more lines", 500-sent); len(got) != chatMessagesMax || !strings.Contains(got[len(got)-1], want) {
		t.Errorf("%d messages, %d rows, the last one: %s", len(got), sent, got[len(got)-1])
	}
}

func FuzzChatMessages(f *testing.F) {
	f.Add("a\nb")
	f.Add(strings.Repeat("é", 2000))
	f.Add(strings.Repeat("\n", 4000) + "x\xff")
	f.Fuzz(func(t *testing.T, body string) {
		out := chatMessages(body)
		if len(out) == 0 || len(out) > chatMessagesMax {
			t.Fatalf("%d messages", len(out))
		}
		for _, m := range out {
			if !utf8.ValidString(m) || utf8.RuneCountInString(m) > 2000 {
				t.Fatalf("message %q", m)
			}
		}
	})
}
