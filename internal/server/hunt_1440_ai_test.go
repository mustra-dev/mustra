package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A provider that ends a turn without an answer, or withholds it, says so
// only in a finish reason. The person asking is told, streamed or not.
func TestAISaysWhyThereIsNoAnswer(t *testing.T) {
	anthropic := func(text, reason string) [2]string {
		return [2]string{`{"content":[{"type":"text","text":"` + text + `"}],"stop_reason":"` + reason + `"}`,
			events(`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"`+text+`"}}`,
				`{"type":"message_delta","delta":{"stop_reason":"`+reason+`"}}`, `{"type":"message_stop"}`)}
	}
	openai := func(message, reason string) [2]string {
		return [2]string{`{"choices":[{"message":` + message + `,"finish_reason":"` + reason + `"}]}`,
			events(`{"choices":[{"delta":`+message+`}]}`, `{"choices":[{"delta":{},"finish_reason":"`+reason+`"}]}`, `[DONE]`)}
	}
	gemini := func(parts, reason string) [2]string {
		a := `{"candidates":[{"content":{"parts":[` + parts + `]},"finishReason":"` + reason + `"}]}`
		return [2]string{a, events(a)}
	}
	const withheld, empty = "withheld", "empty answer"
	for name, c := range map[string]struct {
		provider string
		answer   [2]string
		reply    string // contained in the reply
		stopped  string // contained in stopped; "" for none
	}{
		"anthropic refusal":          {aiAnthropic, anthropic("", "refusal"), withheld, withheld},
		"anthropic refusal half way": {aiAnthropic, anthropic("Half", "refusal"), "Half", withheld},
		"anthropic empty":            {aiAnthropic, anthropic("", "end_turn"), empty, empty},
		"openai filtered":            {aiOpenAI, openai(`{"content":null}`, "content_filter"), withheld, withheld},
		"openai refusal":             {aiOpenAI, openai(`{"content":null,"refusal":"I cannot help with that."}`, "stop"), "I cannot help with that.", ""},
		"openai blank":               {aiOpenAI, openai(`{"content":" \n"}`, "stop"), empty, empty},
		"openai filtered call": {aiOpenAI, openai(`{"tool_calls":[{"index":0,"id":"c","function":{"name":"list_endpoints","arguments":"{}"}}]}`, "content_filter"),
			withheld, withheld},
		"gemini safety":     {aiGemini, gemini("", "SAFETY"), withheld, withheld},
		"gemini recitation": {aiGemini, gemini(`{"text":"Half"}`, "RECITATION"), "Half", withheld},
		"gemini empty":      {aiGemini, gemini("", "STOP"), empty, empty},
		"plain answer":      {aiOpenAI, openai(`{"content":"Three."}`, "stop"), "Three.", ""},
	} {
		for i, mode := range []string{"whole", "streamed"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					if i == 1 {
						sse(w, c.answer[1], 50)
						return
					}
					_, _ = io.WriteString(w, c.answer[0])
				}))
				defer srv.Close()
				cl := streamClient(c.provider, srv.URL, new(strings.Builder))
				if i == 0 {
					cl.onText = nil
				}
				out, err := aiConverse(context.Background(), cl, "s", []aiMessage{{Role: "user", Text: "go"}}, aiTestTools,
					func(context.Context, aiToolCall) (string, bool) {
						t.Error("a tool of a withheld turn ran")
						return "", false
					})
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out.Reply, c.reply) || (c.stopped == "") != (out.Stopped == "") || !strings.Contains(out.Stopped, c.stopped) {
					t.Errorf("reply %q, stopped %q", out.Reply, out.Stopped)
				}
			})
		}
	}
}

func TestBedrockSaysWhyThereIsNoAnswer(t *testing.T) {
	for _, reason := range []string{"guardrail_intervened", "content_filtered"} {
		for _, stream := range []bool{false, true} {
			si := &cloudStandIn{t: t, answer: func(int, *http.Request, string) (int, string, []byte) {
				if stream {
					return 200, "application/vnd.amazon.eventstream", bedrockEvents("messageStart", `{"role":"assistant"}`,
						"messageStop", `{"stopReason":"`+reason+`"}`, "metadata", `{"usage":{"inputTokens":1}}`)
				}
				return 200, "application/json", []byte(`{"output":{"message":{"content":[]}},"stopReason":"` + reason + `"}`)
			}}
			var onText func(string)
			if stream {
				onText = func(string) {}
			}
			out, err := aiConverse(context.Background(), bedrockClient(si, onText), "s", []aiMessage{{Role: "user", Text: "go"}}, nil, nil)
			if err != nil || !strings.Contains(out.Reply, "withheld") || !strings.Contains(out.Stopped, "withheld") {
				t.Errorf("%s, stream %v: %+v %v", reason, stream, out, err)
			}
		}
	}
}

// Conversations kept before an unanswered question got a text hold blank
// answers. Providers refuse a blank turn, and with it every later question.
func TestAIBlankAnswerInAConversationIsNotSentBlank(t *testing.T) {
	var sent string
	f := newAIChatFixture(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = string(b)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"Three."},"finish_reason":"stop"}]}`)
	})
	rec := f.do(f.owner, "POST", "/api/ai/chat", `{"messages":[{"role":"user","content":"one"},{"role":"assistant","content":" "},{"role":"user","content":"two"}]}`)
	if rec.Code != 200 || !strings.Contains(sent, `"(no answer)"`) || strings.Contains(sent, `"content":" "`) {
		t.Errorf("%d %s, sent %s", rec.Code, rec.Body, clip(sent, 1500))
	}
}
