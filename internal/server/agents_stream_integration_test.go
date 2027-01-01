package server

import (
	"bufio"
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A change broadcast while a page's first listing is being read reached
// nobody: the page subscribed only afterwards.
func TestAgentStreamMissesNoUpdateWhileListing(t *testing.T) {
	f := newStreamFixture(t)
	conn, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(f.ctx)
	tx, err := conn.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	session := f.session(f.requester)
	// The listing waits for this lock, as it would on a busy database.
	if _, err := tx.Exec(f.ctx, `LOCK TABLE agents IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	lines := make(chan string, 100)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, "GET", f.url+"/api/agents/stream", nil)
		req.Header = cookieOf(session)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		for sc := bufio.NewScanner(resp.Body); sc.Scan(); {
			lines <- sc.Text()
		}
	}()
	for end := time.Now().Add(2 * time.Second); !f.s.agentHub.HasSubscribers() && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	f.s.agentHub.Publish([]byte(`{"changed":"meanwhile"}`))
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	for deadline := time.After(3 * time.Second); ; {
		select {
		case l := <-lines:
			if strings.Contains(l, "meanwhile") {
				return
			}
		case <-deadline:
			t.Fatal("the update sent during the first listing never arrived")
		}
	}
}

// A page that reads slowly still ends up with the newest list.
func TestHubKeepsTheNewestUpdate(t *testing.T) {
	h := newHub()
	ch := h.Subscribe()
	for _, p := range []string{"1", "2", "3", "4", "5", "6"} {
		h.Publish([]byte(p))
	}
	got := ""
	for len(ch) > 0 {
		got += string(<-ch)
	}
	if got != "3456" {
		t.Errorf("a full subscriber has %q, want the newest four", got)
	}
}
