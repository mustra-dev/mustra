package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// sse writes body to w in pieces of n bytes, each flushed on its own, so
// events, lines and characters are cut wherever n falls.
func sse(w http.ResponseWriter, body string, n int) {
	w.Header().Set("Content-Type", "text/event-stream")
	for len(body) > 0 {
		k := min(n, len(body))
		_, _ = io.WriteString(w, body[:k])
		w.(http.Flusher).Flush()
		body = body[k:]
	}
}

func events(data ...string) string {
	return "data: " + strings.Join(data, "\n\ndata: ") + "\n\n"
}

// aiStreams is, per provider, a tool call and then an answer, as each
// streams them.
var aiStreams = map[string][2]string{
	aiAnthropic: {
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"cache_creation_input_tokens\":20,\"cache_read_input_tokens\":30,\"output_tokens\":1}}}\n\n" +
			"event: ping\ndata: {\"type\":\"ping\"}\n\n" + events(
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Looking."}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"list_endpoints","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":""}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"os\":\"li"}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"nux\"}"}}`,
			`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":4}}`,
			`{"type":"message_stop"}`),
		events(`{"type":"message_start","message":{"usage":{"input_tokens":40,"output_tokens":1}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"web-01 läuft"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" ✓ Linux."}}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":6}}`,
			`{"type":"message_stop"}`),
	},
	aiOpenAI: {
		": comment\r\n\r\n" + strings.ReplaceAll(events(
			`{"choices":[{"delta":{"role":"assistant","content":null}}],"usage":null}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"list_endpoints","arguments":""}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"os\":\"li"}}]}}]}`,
			`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"nux\"}"}}]}}]}`,
			`{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}`,
			`{"choices":[],"usage":{"prompt_tokens":60,"completion_tokens":4}}`,
			`[DONE]`), "\n", "\r\n"),
		events(`{"choices":[{"delta":{"content":"web-01 läuft"},"finish_reason":null}]}`,
			`{"choices":[{"delta":{"content":" ✓ Linux."}}]}`,
			`{"choices":[{"delta":{},"finish_reason":"stop"}]}`,
			`{"choices":[],"usage":{"prompt_tokens":40,"completion_tokens":6}}`) + "data: [DONE]",
	},
	aiGemini: {
		events(`{"candidates":[{"content":{"role":"model","parts":[{"thought":true,"text":"Hmm."},{"thoughtSignature":"c2ln","functionCall":{"name":"list_endpoints","args":{"os":"linux"}}}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":60,"candidatesTokenCount":1,"thoughtsTokenCount":3}}`),
		events(`{"candidates":[{"content":{"role":"model","parts":[{"text":"web-01 läuft"}]}}],"usageMetadata":{"promptTokenCount":40,"candidatesTokenCount":2}}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":" ✓ Linux."}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":40,"candidatesTokenCount":6}}`),
	},
}

const aiStreamedAnswer = "web-01 läuft ✓ Linux."

func streamClient(provider, base string, got *strings.Builder) *aiClient {
	return &aiClient{provider: provider, baseURL: base, model: "m", apiKey: aiTestKey, http: http.DefaultClient,
		onText: func(s string) { got.WriteString(s) }}
}

// A streamed answer, cut anywhere, is the same turn as a whole one: its
// tool call with the arguments joined, its text, and its token counts.
func TestAIStreamToolRoundTrip(t *testing.T) {
	for provider, turns := range aiStreams {
		for _, n := range []int{1, 7, 1 << 20} {
			t.Run(fmt.Sprintf("%s/%d", provider, n), func(t *testing.T) {
				var requests int
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					raw, _ := io.ReadAll(r.Body)
					var body map[string]any
					_ = json.Unmarshal(raw, &body)
					switch provider {
					case aiGemini:
						if r.URL.RequestURI() != "/v1beta/models/m:streamGenerateContent?alt=sse" {
							t.Errorf("asked %s", r.URL.RequestURI())
						}
						if requests == 1 && !strings.Contains(string(raw), `"thoughtSignature":"c2ln"`) {
							t.Error("the call went back without its signature")
						}
					case aiOpenAI:
						if o, _ := body["stream_options"].(map[string]any); o["include_usage"] != true {
							t.Error("the token counts were not asked for")
						}
						fallthrough
					default:
						if body["stream"] != true {
							t.Error("no stream asked for")
						}
					}
					requests++
					sse(w, turns[requests-1], n)
				}))
				defer srv.Close()
				var got strings.Builder
				out, err := aiConverse(context.Background(), streamClient(provider, srv.URL, &got), "s",
					[]aiMessage{{Role: "user", Text: "go"}}, aiTestTools, func(_ context.Context, call aiToolCall) (string, bool) {
						if call.Name != "list_endpoints" || string(call.Args) != `{"os":"linux"}` || call.ID == "" {
							t.Errorf("tool call: %+v %s", call, call.Args)
						}
						return "{}", true
					})
				if err != nil {
					t.Fatal(err)
				}
				if out.Reply != aiStreamedAnswer || len(out.ToolCalls) != 1 || requests != 2 {
					t.Errorf("%d requests, answer %+v", requests, out)
				}
				if want := map[bool]string{true: "Looking.", false: ""}[provider == aiAnthropic] + aiStreamedAnswer; got.String() != want {
					t.Errorf("streamed %q, want %q", got.String(), want)
				}
				wantUsage(t, out)
			})
		}
	}
}

// A provider or proxy that does not stream still answers, whole, and is
// not asked to stream again for the same question.
func TestAIStreamFallsBackToWholeTurns(t *testing.T) {
	whole := map[string]string{
		aiAnthropic: `{"content":[{"type":"text","text":"Fine."}]}`,
		aiOpenAI:    `{"choices":[{"message":{"content":"Fine."}}]}`,
		aiGemini:    `{"candidates":[{"content":{"parts":[{"text":"Fine."}]}}]}`,
	}
	streaming := func(r *http.Request, raw []byte) bool {
		return strings.Contains(r.URL.Path, ":stream") || strings.Contains(string(raw), `"stream":true`)
	}
	for provider, answer := range whole {
		for name, c := range map[string]struct {
			refuse   func(w http.ResponseWriter)
			requests int32 // for two turns
		}{
			"400":   {func(w http.ResponseWriter) { http.Error(w, `{"error":{"message":"stream is not supported"}}`, 400) }, 3},
			"404":   {func(w http.ResponseWriter) { http.NotFound(w, nil) }, 3},
			"501":   {func(w http.ResponseWriter) { w.WriteHeader(501) }, 3},
			"empty": {func(w http.ResponseWriter) { w.WriteHeader(200) }, 3},
			"html":  {func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<html>\n<p>hello</p>\n</html>\n") }, 3},
			"whole": {func(w http.ResponseWriter) { _, _ = io.WriteString(w, "\n "+answer) }, 2},
		} {
			t.Run(provider+"/"+name, func(t *testing.T) {
				var requests atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					raw, _ := io.ReadAll(r.Body)
					if streaming(r, raw) {
						c.refuse(w)
						return
					}
					_, _ = io.WriteString(w, answer)
				}))
				defer srv.Close()
				var got strings.Builder
				cl := streamClient(provider, srv.URL, &got)
				for range 2 {
					r, err := cl.complete(context.Background(), "s", []aiMessage{{Role: "user", Text: "go"}}, nil)
					if err != nil || r.Text != "Fine." {
						t.Fatalf("%+v %v", r, err)
					}
				}
				if requests.Load() != c.requests {
					t.Errorf("%d requests, want %d", requests.Load(), c.requests)
				}
			})
		}
	}
}

// What can go wrong ends in an error that says so, without the key, and
// without asking again where that cannot help.
func TestAIStreamErrors(t *testing.T) {
	delta := events(`{"choices":[{"delta":{"content":"Half"}}]}`)
	for name, c := range map[string]struct {
		answer func(w http.ResponseWriter, r *http.Request)
		want   string
		text   string
	}{
		"bad key":     {func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no "+aiTestKey, 401) }, "refused the credentials", ""},
		"rate limit":  {func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "slow", 429) }, "rate limiting", ""},
		"unavailable": {func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", 503) }, "HTTP 503", ""},
		"mid-stream": {func(w http.ResponseWriter, _ *http.Request) {
			sse(w, delta+events(`{"error":{"message":"overloaded, key `+aiTestKey+`"}}`), 5)
		}, "stopped with an error: overloaded, key [key]", "Half"},
		"cut between events":   {func(w http.ResponseWriter, _ *http.Request) { sse(w, delta, 9) }, "cut off", "Half"},
		"cut inside one":       {func(w http.ResponseWriter, _ *http.Request) { sse(w, delta+`data: {"choices":[{"del`, 9) }, "cut off", "Half"},
		"cut inside the first": {func(w http.ResponseWriter, _ *http.Request) { sse(w, `data: {"choices":[{"del`, 9) }, "cut off", ""},
		"dropped": {func(w http.ResponseWriter, _ *http.Request) {
			sse(w, delta, 9)
			panic(http.ErrAbortHandler)
		}, "reading the provider's answer", "Half"},
		"not JSON": {func(w http.ResponseWriter, _ *http.Request) { sse(w, events("oops "+aiTestKey), 9) }, "not the JSON expected: oops [key]", ""},
		"stalled": {func(w http.ResponseWriter, r *http.Request) {
			sse(w, delta, 9)
			<-r.Context().Done()
		}, "reading the provider's answer", "Half"},
		"endless line": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "data: "+strings.Repeat("x", aiMaxResponseBytes+1))
		}, "longer than", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				c.answer(w, r)
			}))
			defer srv.Close()
			var got strings.Builder
			cl := streamClient(aiOpenAI, srv.URL, &got)
			cl.http = &http.Client{Timeout: 5 * time.Second}
			if name == "stalled" {
				cl.http.Timeout = 300 * time.Millisecond
			}
			_, err := cl.complete(context.Background(), "s", []aiMessage{{Role: "user", Text: "go"}}, nil)
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), aiTestKey) {
				t.Errorf("error %v, want %q", err, c.want)
			}
			if got.String() != c.text || requests.Load() != 1 {
				t.Errorf("text %q after %d requests", got.String(), requests.Load())
			}
		})
	}
}

// An answer longer than the assistant accepts is refused even though each
// event of it is small.
func TestAIStreamAnswerIsBounded(t *testing.T) {
	piece := events(`{"choices":[{"delta":{"content":"` + strings.Repeat("x", 64<<10) + `"}}]}`)
	c := streamClient(aiOpenAI, "", new(strings.Builder))
	n := 0
	c.onText = func(s string) { n += len(s) }
	err := c.readStream(strings.NewReader(strings.Repeat(piece, 200)), &aiPartial{onText: c.onText}, foldOpenAI)
	if err == nil || !strings.Contains(err.Error(), "longer than") || n > aiMaxResponseBytes+64<<10 {
		t.Errorf("read %d bytes: %v", n, err)
	}
}

// Compatible servers that number every call 0 still make several calls,
// and arguments cut short are not run as if they were whole.
func TestAIStreamCompatibleToolCalls(t *testing.T) {
	p := &aiPartial{onText: func(string) {}}
	for _, ev := range []string{
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"one","arguments":"{\"x\":1}"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"b","function":{"name":"two","arguments":"{\"y\":"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"b","function":{"name":"two","arguments":"2}"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":3,"id":"c","function":{"name":"three","arguments":"{\"z\":"}}]},"finish_reason":"length"}]}`,
	} {
		if err := foldOpenAI(p, []byte(ev)); err != nil {
			t.Fatal(err)
		}
	}
	got := ""
	for _, c := range p.reply().ToolCalls {
		got += c.ID + " " + c.Name + " " + string(c.Args) + "; "
	}
	if want := `a one {"x":1}; b two {"y":2}; c three {}; `; got != want {
		t.Errorf("calls %q, want %q", got, want)
	}
}

// A key where an error message is cut short does not leave half of itself.
func TestAIErrorTextScrubsBeforeCutting(t *testing.T) {
	c := &aiClient{apiKey: aiTestKey}
	msg := c.errorText([]byte(strings.Repeat("x", 290) + aiTestKey))
	if strings.Contains(msg, aiTestKey[:6]) {
		t.Errorf("part of the key is left: %s", msg)
	}
}

// The pings alone open a stream that waits, and a reader who is gone ends
// the work.
func TestAIEventWriterPingsAndNoticesTheReaderLeaving(t *testing.T) {
	ended := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		_, stop := newAIEventWriter(w, cancel, 5*time.Millisecond)
		defer stop()
		<-ctx.Done()
		close(ended)
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err := io.ReadFull(resp.Body, b); err != nil || string(b) != ": wa" {
		t.Fatalf("%q %v", b, err)
	}
	resp.Body.Close()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the reader left and nothing noticed")
	}
}
