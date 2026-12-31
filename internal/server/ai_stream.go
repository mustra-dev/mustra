package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Streaming a model's turn. Anthropic, OpenAI-compatible servers and Gemini
// all stream over server-sent events, each with its own idea of a piece;
// the fold functions in ai_providers.go turn those into one aiPartial.
// Bedrock does the same in a framing of its own (ai_bedrock.go).
//
// Not every server or proxy can stream. One that refuses the request, or
// answers it with nothing, is asked again for the whole turn; one that
// ignores the wish and answers with the whole turn is read as that.

const (
	// aiMaxStreamBytes bounds a stream as sent. Each few characters of an
	// answer come wrapped in a few hundred bytes, so it is larger than
	// aiMaxResponseBytes, which still bounds the answer itself.
	aiMaxStreamBytes = 8 * aiMaxResponseBytes
	// aiStreamPing keeps proxies from closing a stream that is waiting for
	// the model or a tool.
	aiStreamPing = 15 * time.Second
	// aiStreamWriteTimeout is how long a reader may take nothing before the
	// answer is given up: the server has no write timeout of its own.
	aiStreamWriteTimeout = 30 * time.Second
)

// aiPartial is a model's turn as far as it has arrived.
type aiPartial struct {
	text  strings.Builder
	calls []*aiPartialCall
	usage aiUsage
	size  int
	// finished is set once the provider said the turn is complete. A
	// stream that ends without it was cut off.
	finished bool
	// cut is aiReply.Cut.
	cut bool
	// withheld is aiReply.Withheld.
	withheld bool
	// ended is set when nothing more is coming, not even usage.
	ended  bool
	onText func(string)
}

type aiPartialCall struct {
	block int // the provider's own index for it
	id    string
	name  string
	args  []byte
	// signature is aiToolCall.Signature.
	signature string
}

func (p *aiPartial) addText(s string) {
	if s == "" {
		return
	}
	p.size += len(s)
	p.text.WriteString(s)
	p.onText(s)
}

func (p *aiPartial) addArgs(c *aiPartialCall, s string) {
	p.size += len(s)
	c.args = append(c.args, s...)
}

func (p *aiPartial) reply() aiReply {
	r := aiReply{Text: p.text.String(), Usage: p.usage, Cut: p.cut, Withheld: p.withheld}
	for i, c := range p.calls {
		args := json.RawMessage(c.args)
		if !json.Valid(args) {
			// Cut short by the answer length, or never sent.
			args = nil
		}
		r.ToolCalls = append(r.ToolCalls, aiToolCall{ID: firstNonEmpty(c.id, "call_"+strconv.Itoa(i)), Name: c.name, Args: argsObject(args), Signature: c.signature})
	}
	return r
}

// aiStreamRequest is how a provider is asked to stream: where, with which
// extra fields in the body, and how to read each event.
type aiStreamRequest struct {
	target string
	extra  map[string]any
	fold   func(p *aiPartial, data []byte) error
	// aws is set when the events come in AWS's binary framing.
	aws bool
}

// send asks for the model's next turn. With onText set it asks for a
// stream and answers the turn read from it. Otherwise, and whenever the
// provider does not stream, the whole answer is decoded into out and send
// returns nil.
func (c *aiClient) send(ctx context.Context, target string, headers map[string]string, body map[string]any, out any, sr aiStreamRequest) (*aiReply, error) {
	if c.onText == nil || c.wholeTurns {
		return nil, c.post(ctx, target, headers, body, out)
	}
	asked := map[string]any{}
	for k, v := range body {
		asked[k] = v
	}
	for k, v := range sr.extra {
		asked[k] = v
	}
	resp, err := c.do(ctx, sr.target, headers, asked, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		if !aiMayNotStream(resp.StatusCode) {
			return nil, c.refusal(resp)
		}
		c.wholeTurns = true
		return nil, c.post(ctx, target, headers, body, out)
	}
	br := bufio.NewReader(io.LimitReader(resp.Body, aiMaxStreamBytes))
	if first, err := firstByte(br); err == nil && first == '{' {
		// No event starts with a brace: this is the whole turn.
		c.wholeTurns = true
		return nil, c.decode(br, out)
	}
	p := &aiPartial{onText: c.onText}
	read := c.readStream
	if sr.aws {
		read = c.readAWSStream
	}
	if err := read(br, p, sr.fold); errors.Is(err, errAINoEvents) {
		c.wholeTurns = true
		return nil, c.post(ctx, target, headers, body, out)
	} else if err != nil {
		return nil, err
	}
	r := p.reply()
	return &r, nil
}

// errAINoEvents is a stream that ended without a single event: an empty
// answer, or something else than a stream.
var errAINoEvents = errors.New("no events")

// aiMayNotStream reports whether a refusal could be of the streaming
// rather than of the request. A bad key, a rate limit and a failing
// provider would answer the same again.
func aiMayNotStream(status int) bool {
	return status == http.StatusNotImplemented ||
		status >= 400 && status < 500 && status != http.StatusUnauthorized && status != http.StatusTooManyRequests
}

// firstByte is the first byte that is not white space, left unread.
func firstByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return b, br.UnreadByte()
		}
	}
}

// readStream reads server-sent events into p until the turn is complete.
func (c *aiClient) readStream(r io.Reader, p *aiPartial, fold func(*aiPartial, []byte) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 16<<10), aiMaxResponseBytes)
	var data []byte
	seen := false
	event := func() error {
		raw := bytes.TrimSpace(data)
		data = data[:0]
		if len(raw) == 0 {
			return nil
		}
		seen = true
		if string(raw) == "[DONE]" {
			p.finished, p.ended = true, true
			return nil
		}
		var failed struct {
			Error json.RawMessage `json:"error"`
		}
		if json.Unmarshal(raw, &failed) != nil {
			return fmt.Errorf("the provider's answer is not the JSON expected: %s", clip(c.scrub(string(raw)), 200))
		}
		if len(failed.Error) > 0 && string(failed.Error) != "null" {
			return errors.New("the provider stopped with an error: " + c.errorText(raw))
		}
		if err := fold(p, raw); err != nil {
			return err
		}
		if p.size > aiMaxResponseBytes {
			return errors.New("the provider's answer is longer than the assistant accepts")
		}
		return nil
	}
	for !p.ended && sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			if err := event(); err != nil {
				return err
			}
			continue
		}
		if v, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			if len(data)+len(v) > aiMaxResponseBytes {
				return errors.New("the provider's answer is longer than the assistant accepts")
			}
			data = append(append(data, bytes.TrimPrefix(v, []byte(" "))...), '\n')
		}
	}
	if p.ended {
		return nil
	}
	err := sc.Err()
	if err == nil {
		// Some servers leave out the blank line after the last event. Half
		// an event means the stream was cut, which is what to say.
		if json.Valid(data) || string(bytes.TrimSpace(data)) == "[DONE]" {
			if err := event(); err != nil {
				return err
			}
		}
	}
	switch {
	case p.finished:
		// Complete; at most the token counts are missing.
		return nil
	case errors.Is(err, bufio.ErrTooLong):
		return errors.New("the provider's answer is longer than the assistant accepts")
	case err != nil:
		return c.readError(err)
	case !seen && len(data) == 0:
		return errAINoEvents
	}
	return errors.New("the provider's answer was cut off before it was complete")
}

// aiChatEvent is one event of POST /api/ai/chat with stream set, sent as
// a server-sent event's data.
type aiChatEvent struct {
	// Type is text (more of the answer), tool (a tool call starts),
	// tool_result (it ended), done or error. Text before a tool call is
	// the model thinking aloud and not part of the answer.
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
	// Call is the tool call that started or ended.
	Call *aiToolCallView `json:"call,omitempty"`
	// Answer is what the request answers without stream.
	Answer *aiChatResponse `json:"answer,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// aiEventWriter sends chat events. Nothing is sent, not even the status,
// before the first one, so a question that fails at once still gets an
// ordinary error status (http.Error replaces the content type).
type aiEventWriter struct {
	mu      sync.Mutex
	w       http.ResponseWriter
	rc      *http.ResponseController
	started bool
	cancel  context.CancelFunc
}

// newAIEventWriter starts the pings; stop ends them. cancel is called when
// the reader is gone.
func newAIEventWriter(w http.ResponseWriter, cancel context.CancelFunc, every time.Duration) (e *aiEventWriter, stop func()) {
	e = &aiEventWriter{w: w, rc: http.NewResponseController(w), cancel: cancel}
	quit, gone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(gone)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				e.write([]byte(": waiting\n\n"))
			}
		}
	}()
	return e, sync.OnceFunc(func() {
		close(quit)
		<-gone
	})
}

func (e *aiEventWriter) send(ev aiChatEvent) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return
	}
	e.write(append(append([]byte("data: "), raw...), '\n', '\n'))
}

func (e *aiEventWriter) write(b []byte) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.started = true
	_ = e.rc.SetWriteDeadline(time.Now().Add(aiStreamWriteTimeout))
	// The connection may serve another request after this one.
	defer func() { _ = e.rc.SetWriteDeadline(time.Time{}) }()
	if _, err := e.w.Write(b); err != nil {
		e.cancel()
		return
	}
	if err := e.rc.Flush(); err != nil {
		e.cancel()
	}
}

// begun reports whether anything was sent, after which the status can no
// longer change.
func (e *aiEventWriter) begun() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.started
}
