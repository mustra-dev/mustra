package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
)

func keepTurn(t *testing.T, s *Store, user, id, title, question string, perms ...string) bool {
	t.Helper()
	q, _ := json.Marshal(map[string]string{"role": "user", "content": question})
	ok, err := s.KeepAITurn(context.Background(), user, id, title, q, json.RawMessage(`{"role":"assistant","content":"yes \u0000"}`), perms)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestAIConversationBounds(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	u, err := s.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("ai-"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteUser(ctx, u.ID) })
	first := idgen.New("aiv-")
	keepTurn(t, s, u.ID, first, "first", "0", "fleet.read")
	keepTurn(t, s, u.ID, first, "", "1", "fleet.read", "deploy.manage")
	if keepTurn(t, s, "usr-nobody", first, "", "2") || keepTurn(t, s, u.ID, "aiv-gone", "", "2") {
		t.Error("a turn was added to somebody else's, or a deleted, conversation")
	}

	// Oldest turns go first, by size and by number, and in pairs.
	messages := func() []map[string]string {
		c, raw, err := s.GetAIConversation(ctx, u.ID, first)
		if err != nil || c == nil {
			t.Fatal(c, err)
		}
		if strings.Join(c.Permissions, " ") != "fleet.read deploy.manage" {
			t.Errorf("permissions %v", c.Permissions)
		}
		var m []map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := messages(); len(m) != 4 || m[1]["content"] != "yes \x00" {
		t.Errorf("messages %v", m)
	}
	for i := range AIConversationMaxMessages {
		keepTurn(t, s, u.ID, first, "", fmt.Sprint(i))
	}
	if m := messages(); len(m) != AIConversationMaxMessages || m[0]["role"] != "user" {
		t.Errorf("%d messages, starting with %v", len(m), m[0])
	}
	big := strings.Repeat("x", AIConversationMaxBytes/3)
	for range 4 {
		keepTurn(t, s, u.ID, first, "", big)
	}
	if m := messages(); len(m) != 4 || m[0]["content"] != big {
		t.Errorf("%d messages past the size limit", len(m))
	}

	// One more conversation than allowed drops the least recently used.
	for i := range AIConversationsPerUser {
		keepTurn(t, s, u.ID, idgen.New("aiv-"), fmt.Sprint("c", i), "q")
	}
	list, err := s.ListAIConversations(ctx, u.ID)
	if err != nil || len(list) != AIConversationsPerUser || list[0].Title != fmt.Sprint("c", AIConversationsPerUser-1) {
		t.Fatalf("%d conversations, %v", len(list), err)
	}
	if s.testExists(t, "ai_conversations", "id", first) {
		t.Error("the oldest conversation is still there")
	}
}

// A database from before conversations were kept gets the table, and
// starting again leaves what is in it.
func TestAIConversationsSchemaUpgrade(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	s.testExec(t, `DROP TABLE ai_conversations`)
	u, err := s.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("ai-"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteUser(ctx, u.ID) })
	id := idgen.New("aiv-")
	for i := range 2 {
		again, err := Open(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			keepTurn(t, again, u.ID, id, "kept", "q")
		}
		again.Close()
	}
	if !s.testExists(t, "ai_conversations", "id", id) {
		t.Error("the conversation did not survive a restart")
	}
}
