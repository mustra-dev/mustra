package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Kept conversations with the assistant. Each belongs to one person:
// everybody else, administrators included, is told it does not exist.
//
// An answer holds what its reader was allowed to read when they asked. A
// conversation therefore remembers the permissions its tools needed, and
// its owner can open it only while they hold all of them. One they lost
// locks it rather than deleting it: they can still delete it themselves,
// and a permission given back opens it again.

const (
	aiDefaultKeepDays = 30
	aiMaxKeepDays     = 365
	aiMaxTitleBytes   = 120
	// aiMaxKeptAnswerBytes bounds one kept answer, and the list of its tool
	// calls, so that a turn fits a conversation.
	aiMaxKeptAnswerBytes = 96 << 10
)

// aiKeepDaysSetting is how long conversations are kept; 0 keeps none.
func (s *Server) aiKeepDaysSetting(ctx context.Context) (int, error) {
	v, err := s.store.GetSetting(ctx, settingAIKeepDays)
	if err != nil {
		return 0, err
	}
	if v == "" {
		return aiDefaultKeepDays, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s is not a number: %q", settingAIKeepDays, v)
	}
	return n, nil
}

// aiKeepDays is that setting, or 0 when it cannot be read: then nothing
// new is kept. Deleting goes by the setting itself.
func (s *Server) aiKeepDays(ctx context.Context) int {
	if s.store == nil {
		return 0
	}
	n, _ := s.aiKeepDaysSetting(ctx)
	return n
}

// aiKeepDaysFor is aiKeepDays for the caller: an API token is no person to
// keep a conversation for.
func (s *Server) aiKeepDaysFor(ctx context.Context) int {
	u := auth.CurrentUser(ctx)
	if _, isToken := auth.Token(ctx); isToken || u == nil || u.ID == auth.APITokenUserID {
		return 0
	}
	return s.aiKeepDays(ctx)
}

// pruneAIConversations applies the retention limit; at 0 days it deletes
// every conversation.
func (s *Server) pruneAIConversations(ctx context.Context, now time.Time) (int64, error) {
	days, err := s.aiKeepDaysSetting(ctx)
	if err != nil {
		return 0, err
	}
	before := now.AddDate(0, 0, -days)
	if days <= 0 {
		// The database's clock may be ahead of this one.
		before = now.AddDate(1, 0, 0)
	}
	return s.store.PruneAIConversations(ctx, before)
}

// aiKeptMessage is one message of a kept conversation: what the page
// showed, without what the tools read.
type aiKeptMessage struct {
	Role    string `json:"role"` // user | assistant
	Content string `json:"content"`
	// The rest is an answer's, as POST /api/ai/chat gave it.
	ToolCalls  []aiToolCallView `json:"tool_calls,omitempty"`
	Connection string           `json:"connection,omitempty"`
	Stopped    string           `json:"stopped,omitempty"`
	Usage      *aiUsage         `json:"usage,omitempty"`
}

// keepAITurn stores a question and its answer and returns the
// conversation's ID, or "" when it was not kept: the answer is worth
// giving all the same.
func (s *Server) keepAITurn(ctx context.Context, id string, question aiKeptMessage, out aiChatResponse, permissions []string) string {
	// Read again: an administrator may have turned keeping off meanwhile.
	if s.aiKeepDaysFor(ctx) <= 0 {
		return ""
	}
	answer := aiKeptMessage{Role: "assistant", Content: clip(out.Reply, aiMaxKeptAnswerBytes), Connection: out.Connection,
		Stopped: out.Stopped, Usage: out.Usage}
	room := aiMaxKeptAnswerBytes
	for _, call := range out.ToolCalls {
		if room -= len(call.Tool) + len(call.Arguments) + len(call.Error) + 64; room < 0 {
			break
		}
		answer.ToolCalls = append(answer.ToolCalls, call)
	}
	title := ""
	if id == "" {
		id, title = idgen.New("aiv-"), firstNonEmpty(aiTitle(question.Content), "Conversation")
	}
	q, err := json.Marshal(question)
	if err == nil {
		var a []byte
		if a, err = json.Marshal(answer); err == nil {
			var kept bool
			if kept, err = s.store.KeepAITurn(ctx, auth.CurrentUser(ctx).ID, id, title, q, a, permissions); err == nil && kept {
				return id
			}
		}
	}
	if err != nil {
		s.logger.Warn("assistant: could not keep the conversation", "error", err)
	}
	return ""
}

// aiTitle is a title on one line, cut to length; "" when nothing is left.
func aiTitle(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > aiMaxTitleBytes {
		s = clipUTF8(s, aiMaxTitleBytes) + "…"
	}
	return s
}

// openAIConversation loads the caller's conversation, or answers why it
// cannot be opened and returns nil.
func (s *Server) openAIConversation(w http.ResponseWriter, r *http.Request, id string) (*store.AIConversation, json.RawMessage) {
	u := auth.CurrentUser(r.Context())
	c, messages, err := s.store.GetAIConversation(r.Context(), u.ID, id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return nil, nil
	}
	if c == nil {
		http.Error(w, "no such conversation", http.StatusNotFound)
		return nil, nil
	}
	for _, p := range c.Permissions {
		ok, err := s.auth.HasPermission(r.Context(), u, p)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return nil, nil
		}
		if !ok {
			http.Error(w, fmt.Sprintf("this conversation holds answers read with the %q permission, which you no longer have; you can still delete it", p), http.StatusForbidden)
			return nil, nil
		}
	}
	return c, messages
}

// listAIConversationsResponse is what GET /api/ai/conversations answers.
type listAIConversationsResponse struct {
	// Conversations are the caller's own, last used first.
	Conversations []store.AIConversation `json:"conversations"`
}

func (s *Server) handleListAIConversations(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListAIConversations(r.Context(), auth.CurrentUser(r.Context()).ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listAIConversationsResponse{Conversations: list})
}

// aiConversationResponse is what GET /api/ai/conversations/{id} answers.
type aiConversationResponse struct {
	store.AIConversation
	// Messages are oldest first. The oldest are dropped once a
	// conversation grows past its bounds.
	Messages []aiKeptMessage `json:"messages"`
}

func (s *Server) handleGetAIConversation(w http.ResponseWriter, r *http.Request) {
	c, raw := s.openAIConversation(w, r, r.PathValue("id"))
	if c == nil {
		return
	}
	out := aiConversationResponse{AIConversation: *c}
	if err := json.Unmarshal(raw, &out.Messages); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, out)
}

// renameAIConversationRequest is the body of PUT /api/ai/conversations/{id}.
type renameAIConversationRequest struct {
	Title string `json:"title" api:"required"`
}

func (s *Server) handleRenameAIConversation(w http.ResponseWriter, r *http.Request) {
	var req renameAIConversationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	title := aiTitle(req.Title)
	if title == "" {
		http.Error(w, "title is required", http.StatusBadRequest)
		return
	}
	ok, err := s.store.RenameAIConversation(r.Context(), auth.CurrentUser(r.Context()).ID, r.PathValue("id"), title)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such conversation", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteAIConversation(w http.ResponseWriter, r *http.Request) {
	ok, err := s.store.DeleteAIConversation(r.Context(), auth.CurrentUser(r.Context()).ID, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such conversation", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
