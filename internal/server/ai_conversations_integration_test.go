package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

// aiChatFixture is a server with the assistant on, answered by a stand-in
// OpenAI-compatible provider.
type aiChatFixture struct {
	*mcpFixture
	owner *store.User
}

func newAIChatFixture(t *testing.T, provider http.HandlerFunc) *aiChatFixture {
	f := &aiChatFixture{mcpFixture: newMCPFixture(t)}
	key, _ := vault.GenerateKey()
	v, err := vault.New(f.st, key)
	if err != nil {
		t.Fatal(err)
	}
	f.s.vault = v
	t.Setenv("MUSTRA_WEBHOOK_ALLOWED_HOSTS", "127.0.0.1")
	for _, c := range mustList(t, f.st) {
		_, _ = f.st.DeleteAIConnection(f.ctx, c.ID)
	}
	srv := httptest.NewServer(provider)
	t.Cleanup(srv.Close)
	id := idgen.New("aic-")
	if err := f.st.UpsertAIConnection(f.ctx, store.AIConnection{ID: id, Name: "Local", Provider: aiOpenAICompatible, BaseURL: srv.URL + "/v1", Model: "m"}); err != nil {
		t.Fatal(err)
	}
	set := func(k, v string) {
		if err := f.st.SetSetting(context.Background(), k, v, "test"); err != nil {
			t.Error(err)
		}
	}
	set(settingAIEnabled, "true")
	set(settingAIKeepDays, "30")
	t.Cleanup(func() {
		_, _ = f.st.DeleteAIConnection(context.Background(), id)
		set(settingAIEnabled, "false")
		set(settingAIKeepDays, "30")
	})
	f.owner = f.user(auth.PermFleetRead, auth.PermAIUse)
	return f
}

func (f *aiChatFixture) do(u *store.User, method, path, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequestWithContext(auth.WithUser(f.ctx, u), method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	f.s.routeLog.ServeMux.ServeHTTP(rec, r)
	return rec
}

// ask keeps a turn and returns the answer.
func (f *aiChatFixture) ask(u *store.User, conversation, question string) aiChatResponse {
	f.t.Helper()
	rec := f.do(u, "POST", "/api/ai/chat", fmt.Sprintf(`{"keep":true,"conversation_id":%q,"messages":[{"role":"user","content":%s}]}`, conversation, mustJSONString(question)))
	var out aiChatResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		f.t.Fatalf("ask: %d %s", rec.Code, rec.Body)
	}
	return out
}

func (f *aiChatFixture) list(u *store.User) []store.AIConversation {
	f.t.Helper()
	var out listAIConversationsResponse
	rec := f.do(u, "GET", "/api/ai/conversations", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		f.t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	return out.Conversations
}

// parse reads the events of a finished stream.
func parseChatEvents(t *testing.T, body string) []aiChatEvent {
	t.Helper()
	var out []aiChatEvent
	for _, part := range strings.Split(body, "\n\n") {
		if data, ok := strings.CutPrefix(part, "data: "); ok {
			var ev aiChatEvent
			if err := json.Unmarshal([]byte(data), &ev); err != nil {
				t.Fatalf("%s: %v", data, err)
			}
			out = append(out, ev)
		}
	}
	return out
}

// toolThenAnswer calls list_endpoints and then answers, streamed or whole.
func toolThenAnswer(host string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, call := string(raw), `[{"index":0,"id":"a","function":{"name":"list_endpoints","arguments":"{\"search\":\"secret-arg\"}"}}]`
		answered := strings.Contains(body, `"role":"tool"`)
		switch stream := strings.Contains(body, `"stream":true`); {
		case stream && !answered:
			sse(w, events(`{"choices":[{"delta":{"tool_calls":`+call+`},"finish_reason":"tool_calls"}]}`, `[DONE]`), 11)
		case stream:
			sse(w, events(`{"choices":[{"delta":{"content":"All "}}]}`, `{"choices":[{"delta":{"content":"fine."},"finish_reason":"stop"}]}`,
				`{"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":2}}`, `[DONE]`), 11)
		case !answered:
			_, _ = io.WriteString(w, `{"choices":[{"message":{"tool_calls":`+call+`}}]}`)
		default:
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"All fine."}}]}`)
		}
	}
}

// A kept conversation is its owner's alone, holds what the page showed and
// not what the tools read, and goes when its owner deletes it, or is
// deleted.
func TestAIConversationsBelongToTheirOwner(t *testing.T) {
	f := newAIChatFixture(t, toolThenAnswer(""))
	first := f.ask(f.owner, "", "  Is it\nfine? \x00")
	if first.ConversationID == "" {
		t.Fatal("not kept")
	}
	if again := f.ask(f.owner, first.ConversationID, "And now?"); again.ConversationID != first.ConversationID {
		t.Errorf("the second turn went to %q", again.ConversationID)
	}
	path := "/api/ai/conversations/" + first.ConversationID
	var got aiConversationResponse
	rec := f.do(f.owner, "GET", path, "")
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || len(got.Messages) != 4 {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	if a := got.Messages[1]; got.Title != "Is it fine?" || a.Role != "assistant" || a.Content != "All fine." || a.Connection != "Local" ||
		len(a.ToolCalls) != 1 || !a.ToolCalls[0].OK || got.Messages[2].Content != "And now?" {
		t.Errorf("kept %+v", got)
	}
	// list_endpoints answers with "total"; none of its result is stored.
	if _, raw, err := f.st.GetAIConversation(f.ctx, f.owner.ID, first.ConversationID); err != nil || strings.Contains(string(raw), "total") {
		t.Errorf("stored %s %v", raw, err)
	}

	admin := &store.User{ID: f.approver.ID, Username: f.approver.Username, IsAdmin: true, Active: true}
	other := f.user(auth.PermFleetRead, auth.PermAIUse)
	for _, u := range []*store.User{admin, other} {
		if l := f.list(u); len(l) != 0 {
			t.Errorf("%s lists %+v", u.Username, l)
		}
		for _, c := range [][3]string{{"GET", path, ""}, {"PUT", path, `{"title":"mine"}`}, {"DELETE", path, ""},
			{"POST", "/api/ai/chat", `{"keep":true,"conversation_id":"` + first.ConversationID + `","messages":[{"role":"user","content":"hi"}]}`}} {
			if rec := f.do(u, c[0], c[1], c[2]); rec.Code != http.StatusNotFound {
				t.Errorf("%s by somebody else: %d %s", c[0], rec.Code, rec.Body)
			}
		}
	}

	if rec := f.do(f.owner, "PUT", path, `{"title":" \n "}`); rec.Code != 400 {
		t.Errorf("empty title: %d", rec.Code)
	}
	if rec := f.do(f.owner, "PUT", path, `{"title":"Web servers"}`); rec.Code != 204 {
		t.Errorf("rename: %d %s", rec.Code, rec.Body)
	}
	if l := f.list(f.owner); len(l) != 1 || l[0].Title != "Web servers" {
		t.Errorf("after renaming: %+v", l)
	}
	if rec := f.do(f.owner, "DELETE", path, ""); rec.Code != 204 {
		t.Errorf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do(f.owner, "GET", path, ""); rec.Code != 404 {
		t.Errorf("opened after deleting: %d", rec.Code)
	}

	id := f.ask(other, "", "mine").ConversationID
	if err := f.st.DeleteUser(f.ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if c, _, err := f.st.GetAIConversation(f.ctx, other.ID, id); c != nil || err != nil {
		t.Errorf("outlived its owner: %+v %v", c, err)
	}
	// Without keep, as an API client asks, nothing is kept.
	if rec := f.do(f.owner, "POST", "/api/ai/chat", `{"messages":[{"role":"user","content":"hi"}]}`); rec.Code != 200 || strings.Contains(rec.Body.String(), "conversation_id") || len(f.list(f.owner)) != 0 {
		t.Errorf("kept unasked: %s", rec.Body)
	}
}

// Losing the permission an answer was read with locks the conversation;
// it can still be deleted, and opens again with the permission.
func TestAIConversationLocksWithoutItsPermission(t *testing.T) {
	f := newAIChatFixture(t, toolThenAnswer(""))
	u := f.user(auth.PermAIUse)
	role, err := f.st.CreateRole(f.ctx, idgen.New("role-"), idgen.New("ai-role-"), "", []string{auth.PermFleetRead}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
	if err := f.st.AssignUserRole(f.ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	id := f.ask(u, "", "Is it fine?").ConversationID
	path := "/api/ai/conversations/" + id
	if rec := f.do(u, "GET", path, ""); rec.Code != 200 {
		t.Fatalf("open: %d %s", rec.Code, rec.Body)
	}
	if err := f.st.RemoveUserRole(f.ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	for _, rec := range []*httptest.ResponseRecorder{f.do(u, "GET", path, ""),
		f.do(u, "POST", "/api/ai/chat", `{"keep":true,"conversation_id":"`+id+`","messages":[{"role":"user","content":"hi"}]}`)} {
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), auth.PermFleetRead) || strings.Contains(rec.Body.String(), "All fine") {
			t.Errorf("without the permission: %d %s", rec.Code, rec.Body)
		}
	}
	if err := f.st.AssignUserRole(f.ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(u, "GET", path, ""); rec.Code != 200 {
		t.Errorf("with it again: %d", rec.Code)
	}
	if err := f.st.RemoveUserRole(f.ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	if rec := f.do(u, "DELETE", path, ""); rec.Code != 204 {
		t.Errorf("delete while locked: %d %s", rec.Code, rec.Body)
	}
}

// Turning keeping off deletes everything at once; a change that leaves the
// setting out keeps it.
func TestAIConversationKeepingTurnedOff(t *testing.T) {
	f := newAIChatFixture(t, toolThenAnswer(""))
	admin := &store.User{ID: f.approver.ID, Username: f.approver.Username, IsAdmin: true, Active: true}
	f.ask(f.owner, "", "Is it fine?")
	for _, bad := range []string{"-1", "366"} {
		if rec := f.do(admin, "PUT", "/api/ai/settings", `{"enabled":true,"conversation_days":`+bad+`}`); rec.Code != 400 {
			t.Errorf("%s days: %d", bad, rec.Code)
		}
	}
	if rec := f.do(admin, "PUT", "/api/ai/settings", `{"enabled":true}`); !strings.Contains(rec.Body.String(), `"conversation_days":30`) || len(f.list(f.owner)) != 1 {
		t.Errorf("left out: %s", rec.Body)
	}
	if rec := f.do(admin, "PUT", "/api/ai/settings", `{"enabled":true,"conversation_days":0}`); rec.Code != 200 || len(f.list(f.owner)) != 0 {
		t.Errorf("off: %d %s, still kept %+v", rec.Code, rec.Body, f.list(f.owner))
	}
	if out := f.ask(f.owner, "aiv-gone", "Still answering?"); out.ConversationID != "" || out.Reply != "All fine." || len(f.list(f.owner)) != 0 {
		t.Errorf("while off: %+v", out)
	}
	if rec := f.do(f.owner, "GET", "/api/ai/status", ""); !strings.Contains(rec.Body.String(), `"conversation_days":0`) {
		t.Errorf("status: %s", rec.Body)
	}
	// Never set: the default.
	if err := f.st.SetSetting(f.ctx, settingAIKeepDays, "", "test"); err != nil {
		t.Fatal(err)
	}
	if got := f.s.aiKeepDays(f.ctx); got != aiDefaultKeepDays {
		t.Errorf("default %d", got)
	}
	// The hourly pass keeps what is within the limit, and not what is past.
	f.ask(f.owner, "", "Is it fine?")
	f.s.pruneRecords(f.ctx, time.Now().AddDate(0, 0, aiDefaultKeepDays-1))
	if len(f.list(f.owner)) != 1 {
		t.Error("pruned too early")
	}
	f.s.pruneRecords(f.ctx, time.Now().AddDate(0, 0, aiDefaultKeepDays+1))
	if len(f.list(f.owner)) != 0 {
		t.Error("not pruned")
	}
}

// The stream, through every wrapper of the real server and by API token:
// the tool call as it starts and ends, the text in pieces, then the whole
// answer. A token keeps no conversation.
func TestAIChatStreamsThroughTheServer(t *testing.T) {
	f := newAIChatFixture(t, toolThenAnswer(""))
	srv := httptest.NewServer(f.s.routes())
	defer srv.Close()
	_, secret := f.token(f.owner, false, auth.PermAIUse, auth.PermFleetRead)
	post := func(body string) (*http.Response, string) {
		req, _ := http.NewRequest("POST", srv.URL+"/api/ai/chat", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(raw)
	}
	resp, body := post(`{"stream":true,"keep":true,"messages":[{"role":"user","content":"Is it fine?"}]}`)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("%d %v %s", resp.StatusCode, resp.Header, body)
	}
	kinds := ""
	evs := parseChatEvents(t, body)
	for _, ev := range evs {
		kinds += ev.Type + " "
	}
	if kinds != "tool tool_result text text done " {
		t.Fatalf("events %s: %s", kinds, body)
	}
	last := evs[4].Answer
	if evs[0].Call.Tool != "list_endpoints" || !evs[1].Call.OK || evs[2].Text+evs[3].Text != "All fine." || last.Reply != "All fine." ||
		len(last.ToolCalls) != 1 || last.Usage == nil || *last.Usage != (aiUsage{9, 2}) || last.ConversationID != "" {
		t.Errorf("events: %s", body)
	}
	// The same question without stream answers as it always did.
	resp, body = post(`{"messages":[{"role":"user","content":"Is it fine?"}]}`)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") || !strings.Contains(body, `"reply":"All fine."`) {
		t.Errorf("whole: %v %s", resp.Header, body)
	}
}

// A provider that fails before anything was sent is an ordinary error
// status; one that fails later ends the stream with an error event. The
// question is not kept either way.
func TestAIChatStreamErrors(t *testing.T) {
	late := false
	f := newAIChatFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if late {
			sse(w, events(`{"choices":[{"delta":{"content":"Half"}}]}`, `{"error":{"message":"overloaded"}}`), 13)
			return
		}
		w.Header().Set("Retry-After", "17")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	})
	ask := `{"stream":true,"keep":true,"messages":[{"role":"user","content":"hi"}]}`
	if rec := f.do(f.owner, "POST", "/api/ai/chat", ask); rec.Code != 429 || rec.Header().Get("Retry-After") != "17" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Errorf("early: %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	late = true
	rec := f.do(f.owner, "POST", "/api/ai/chat", ask)
	if evs := parseChatEvents(t, rec.Body.String()); rec.Code != 200 || len(evs) != 2 || evs[0].Text != "Half" || evs[1].Type != "error" || !strings.Contains(evs[1].Error, "overloaded") {
		t.Errorf("late: %d %s", rec.Code, rec.Body)
	}
	if l := f.list(f.owner); len(l) != 0 {
		t.Errorf("kept %+v", l)
	}
}

// Closing the page ends the provider call, streamed or not, and what
// nobody read is not kept.
func TestAIChatClosingThePageCancelsTheProvider(t *testing.T) {
	asked, ended := make(chan struct{}, 1), make(chan struct{}, 1)
	f := newAIChatFixture(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), `"stream":true`) {
			sse(w, events(`{"choices":[{"delta":{"content":"Half"}}]}`), 1<<20)
		}
		asked <- struct{}{}
		<-r.Context().Done()
		ended <- struct{}{}
	})
	f.s.logger = slog.New(slog.DiscardHandler)
	done := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.s.routeLog.ServeMux.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), f.owner)))
		done <- struct{}{}
	}))
	defer srv.Close()
	for _, stream := range []bool{true, false} {
		ctx, closePage := context.WithCancel(f.ctx)
		// Chunked, as some proxies send it on: its end arrives by itself.
		body := io.MultiReader(strings.NewReader(fmt.Sprintf(`{"stream":%t,"keep":true,"messages":[{"role":"user","content":"hi"}]}`, stream)))
		req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+"/api/ai/chat", body)
		go func() {
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			_, _ = bufio.NewReader(resp.Body).ReadString(0)
		}()
		wait := func(c chan struct{}, what string) {
			t.Helper()
			select {
			case <-c:
			case <-time.After(20 * time.Second):
				t.Fatalf("stream %t: %s", stream, what)
			}
		}
		wait(asked, "the provider was not asked")
		closePage()
		wait(ended, "the provider call went on")
		wait(done, "the request went on")
	}
	if l := f.list(f.owner); len(l) != 0 {
		t.Errorf("kept %+v", l)
	}
}
