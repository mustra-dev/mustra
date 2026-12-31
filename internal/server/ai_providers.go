package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The assistant's model providers, called over their own HTTP APIs with
// net/http: Anthropic's Messages API, OpenAI's Chat Completions (also
// Azure OpenAI and any OpenAI-compatible server such as Ollama, LM Studio,
// vLLM or OpenRouter), Google's Gemini generateContent, Amazon Bedrock's
// Converse (ai_bedrock.go), and Vertex AI, which speaks Gemini's,
// Anthropic's or OpenAI's format (ai_vertex.go). Each turns the same conversation and
// tool list into its own wire format and back.
//
// The API key goes only into the request header its provider expects. It
// is never logged, and an error a provider sends back is scrubbed of it
// before anyone sees it, since some providers echo what they were sent.

const (
	aiAnthropic        = "anthropic"
	aiOpenAI           = "openai"
	aiAzureOpenAI      = "azure_openai"
	aiGemini           = "gemini"
	aiBedrock          = "bedrock"
	aiVertex           = "vertex"
	aiOpenAICompatible = "openai_compatible"

	aiDefaultMaxTokens = 4096
	aiAzureAPIVersion  = "2024-10-21"
	aiMaxResponseBytes = 4 << 20
)

// aiProviders names each provider type for the console.
var aiProviders = map[string]string{
	aiAnthropic:        "Anthropic",
	aiOpenAI:           "OpenAI",
	aiAzureOpenAI:      "Azure OpenAI",
	aiGemini:           "Google Gemini",
	aiBedrock:          "Amazon Bedrock",
	aiVertex:           "Google Vertex AI",
	aiOpenAICompatible: "OpenAI-compatible (Ollama, LM Studio, vLLM, OpenRouter…)",
}

// aiMessage is one turn of a conversation, in no provider's format.
type aiMessage struct {
	Role string // user | assistant | tool
	Text string
	// ToolCalls are what an assistant turn asked to run.
	ToolCalls []aiToolCall
	// Results answer the previous assistant turn's ToolCalls, in a tool
	// turn.
	Results []aiToolResult
}

type aiToolCall struct {
	ID   string
	Name string
	Args json.RawMessage
	// Signature is Gemini's thoughtSignature, sent back with the call as it
	// came: its newer models refuse a conversation that lacks it.
	Signature string
}

type aiToolResult struct {
	CallID  string
	Name    string
	Content string
	IsError bool
}

// aiToolSpec is a tool as a model is told about it.
type aiToolSpec struct {
	Name        string
	Description string
	Schema      map[string]any
}

type aiReply struct {
	Text      string
	ToolCalls []aiToolCall
	Usage     aiUsage
	// Cut is set when the turn ended at the token limit. Its last tool call
	// may then lack arguments.
	Cut bool
	// Withheld is set when the provider's filter, or the model's own
	// refusal, ended the turn. What came before it may be half an answer.
	Withheld bool
}

// aiUsage is the tokens a provider says it counted. Zero when it says
// nothing, as some self-hosted servers do.
type aiUsage struct {
	Input  int `json:"input_tokens"`
	Output int `json:"output_tokens"`
}

// aiProviderError is a provider's refusal, with whether trying again
// later could help.
type aiProviderError struct {
	Status     int
	Message    string
	RetryAfter string
}

func (e *aiProviderError) Error() string {
	switch {
	case e.Status == http.StatusTooManyRequests:
		msg := "the provider is rate limiting this key (HTTP 429)"
		if e.RetryAfter != "" {
			msg += "; retry after " + e.RetryAfter + "s"
		}
		if e.Message != "" {
			msg += ": " + e.Message
		}
		return msg
	case e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden:
		return fmt.Sprintf("the provider refused the credentials (HTTP %d): %s", e.Status, e.Message)
	}
	return fmt.Sprintf("the provider answered HTTP %d: %s", e.Status, e.Message)
}

// aiClient is one connection, ready to call.
type aiClient struct {
	provider  string
	baseURL   string
	model     string
	apiKey    string
	maxTokens int
	http      *http.Client
	// Bedrock and Vertex AI: where the model runs, and what signs. They
	// have no apiKey; secrets are what scrub removes besides it.
	region     string
	project    string
	aws        *awsCredentials
	google     *googleServiceAccount
	tokenCache *googleTokens
	identity   *cloudIdentity // in place of google: the server's own
	secrets    []string
	// onText receives the model's text as it arrives. Without it every
	// turn is asked for whole.
	onText func(string)
	// wholeTurns is set when the provider turned out not to stream.
	wholeTurns bool
}

func (c *aiClient) scrub(s string) string {
	if c.apiKey != "" {
		s = strings.ReplaceAll(s, c.apiKey, "[key]")
	}
	for _, secret := range c.secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[key]")
		}
	}
	return s
}

// post sends body as JSON to target and decodes the answer into out.
func (c *aiClient) post(ctx context.Context, target string, headers map[string]string, body, out any) error {
	resp, err := c.do(ctx, target, headers, body, false)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return c.refusal(resp)
	}
	return c.decode(resp.Body, out)
}

func (c *aiClient) do(ctx context.Context, target string, headers map[string]string, body any, stream bool) (*http.Response, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("the connection's URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if stream {
		req.Header.Set("Accept", "text/event-stream, application/json")
		// A compressed stream arrives in blocks, not as it is written.
		req.Header.Set("Accept-Encoding", "identity")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if c.provider == aiBedrock {
		if err := c.signBedrock(req, raw); err != nil {
			return nil, err
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, errors.New(c.scrub("could not reach the provider: " + err.Error()))
	}
	return resp, nil
}

// refusal reads an error status's answer.
func (c *aiClient) refusal(resp *http.Response) error {
	data, err := io.ReadAll(io.LimitReader(resp.Body, aiMaxResponseBytes))
	if err != nil {
		return c.readError(err)
	}
	if resp.StatusCode == http.StatusUnauthorized && (c.google != nil || c.identity != nil) && c.tokenCache != nil {
		// Withdrawn before its time; the next question signs in again.
		c.tokenCache.put(c.googleTokenKey(), "", time.Now(), time.Time{})
	}
	return &aiProviderError{Status: resp.StatusCode, Message: c.errorText(data), RetryAfter: resp.Header.Get("Retry-After")}
}

func (c *aiClient) readError(err error) error {
	return errors.New(c.scrub("reading the provider's answer: " + err.Error()))
}

// errorText is a provider's error message without the key. The key goes
// before the message is cut short: a cut through it would leave part.
func (c *aiClient) errorText(data []byte) string {
	return providerErrorText([]byte(c.scrub(string(data))))
}

func (c *aiClient) decode(r io.Reader, out any) error {
	data, err := io.ReadAll(io.LimitReader(r, aiMaxResponseBytes))
	if err != nil {
		return c.readError(err)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("the provider's answer is not the JSON expected: %s", clip(c.scrub(string(data)), 200))
	}
	return nil
}

// providerErrorText pulls the message out of the error bodies providers
// send ({"error":{"message":…}} in some form), or a short excerpt.
func providerErrorText(data []byte) string {
	var e struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(data, &e) == nil {
		var inner struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(e.Error, &inner) == nil && inner.Message != "" {
			return clip(inner.Message, 300)
		}
		var s string
		if json.Unmarshal(e.Error, &s) == nil && s != "" {
			return clip(s, 300)
		}
		if e.Message != "" {
			return clip(e.Message, 300)
		}
	}
	return clip(strings.TrimSpace(string(data)), 300)
}

func (c *aiClient) tokens() int {
	if c.maxTokens > 0 {
		return c.maxTokens
	}
	return aiDefaultMaxTokens
}

// complete sends the conversation and answers the model's next turn.
func (c *aiClient) complete(ctx context.Context, system string, msgs []aiMessage, tools []aiToolSpec) (aiReply, error) {
	switch c.provider {
	case aiAnthropic:
		return c.anthropic(ctx, system, msgs, tools)
	case aiOpenAI, aiAzureOpenAI, aiOpenAICompatible:
		return c.openai(ctx, system, msgs, tools)
	case aiGemini:
		return c.gemini(ctx, system, msgs, tools)
	case aiBedrock:
		return c.bedrock(ctx, system, msgs, tools)
	case aiVertex:
		if c.vertexClaude() {
			return c.anthropic(ctx, system, msgs, tools)
		}
		if c.vertexOpenAI() {
			return c.openai(ctx, system, msgs, tools)
		}
		return c.gemini(ctx, system, msgs, tools)
	}
	return aiReply{}, fmt.Errorf("unknown provider %q", c.provider)
}

func argsObject(raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 || string(raw) == "null" {
		return json.RawMessage("{}")
	}
	return raw
}

// --- Anthropic Messages API ----------------------------------------------

func (c *aiClient) anthropic(ctx context.Context, system string, msgs []aiMessage, tools []aiToolSpec) (aiReply, error) {
	type block map[string]any
	var wire []map[string]any
	for _, m := range msgs {
		switch m.Role {
		case "user":
			wire = append(wire, map[string]any{"role": "user", "content": m.Text})
		case "assistant":
			var content []block
			if m.Text != "" {
				content = append(content, block{"type": "text", "text": m.Text})
			}
			for _, tc := range m.ToolCalls {
				content = append(content, block{"type": "tool_use", "id": tc.ID, "name": tc.Name, "input": argsObject(tc.Args)})
			}
			wire = append(wire, map[string]any{"role": "assistant", "content": content})
		case "tool":
			var content []block
			for _, r := range m.Results {
				content = append(content, block{"type": "tool_result", "tool_use_id": r.CallID, "content": r.Content, "is_error": r.IsError})
			}
			wire = append(wire, map[string]any{"role": "user", "content": content})
		}
	}
	body := map[string]any{"model": c.model, "max_tokens": c.tokens(), "system": system, "messages": wire}
	if len(tools) > 0 {
		var ts []map[string]any
		for _, t := range tools {
			ts = append(ts, map[string]any{"name": t.Name, "description": t.Description, "input_schema": t.Schema})
		}
		body["tools"] = ts
	}
	target := strings.TrimRight(firstNonEmpty(c.baseURL, "https://api.anthropic.com"), "/") + "/v1/messages"
	streamTarget := target
	headers := map[string]string{"x-api-key": c.apiKey, "anthropic-version": "2023-06-01"}
	if c.provider == aiVertex {
		model, h, err := c.vertexTarget(ctx)
		if err != nil {
			return aiReply{}, err
		}
		target, streamTarget, headers = model+":rawPredict", model+":streamRawPredict", h
		delete(body, "model") // the address names it
		body["anthropic_version"] = vertexAnthropicVersion
	}
	var out struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			Input      int `json:"input_tokens"`
			CacheWrite int `json:"cache_creation_input_tokens"`
			CacheRead  int `json:"cache_read_input_tokens"`
			Output     int `json:"output_tokens"`
		} `json:"usage"`
	}
	streamed, err := c.send(ctx, target, headers, body, &out,
		aiStreamRequest{target: streamTarget, extra: map[string]any{"stream": true}, fold: foldAnthropic})
	if err != nil {
		return aiReply{}, err
	}
	if streamed != nil {
		return *streamed, nil
	}
	r := aiReply{Cut: anthropicCut(out.StopReason), Withheld: anthropicWithheld(out.StopReason)}
	var text []string
	for _, b := range out.Content {
		switch b.Type {
		case "text":
			text = append(text, b.Text)
		case "tool_use":
			r.ToolCalls = append(r.ToolCalls, aiToolCall{ID: b.ID, Name: b.Name, Args: argsObject(b.Input)})
		}
	}
	r.Text = strings.Join(text, "\n")
	// Input counted apart from the cache; all of it was sent.
	r.Usage = aiUsage{out.Usage.Input + out.Usage.CacheWrite + out.Usage.CacheRead, out.Usage.Output}
	return r, nil
}

func anthropicCut(stopReason string) bool {
	return stopReason == "max_tokens" || stopReason == "model_context_window_exceeded"
}

// anthropicWithheld covers Bedrock's own stop reasons too.
func anthropicWithheld(stopReason string) bool {
	return stopReason == "refusal" || stopReason == "guardrail_intervened" || stopReason == "content_filtered"
}

// foldAnthropic reads one event of a streamed message: blocks that start,
// grow and stop, with the token counts at either end.
func foldAnthropic(p *aiPartial, data []byte) error {
	type usage struct {
		Input      int `json:"input_tokens"`
		CacheWrite int `json:"cache_creation_input_tokens"`
		CacheRead  int `json:"cache_read_input_tokens"`
		Output     int `json:"output_tokens"`
	}
	var ev struct {
		Type    string `json:"type"`
		Index   int    `json:"index"`
		Message struct {
			Usage usage `json:"usage"`
		} `json:"message"`
		Block struct {
			Type string `json:"type"`
			Text string `json:"text"`
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"content_block"`
		Delta struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			PartialJSON string `json:"partial_json"`
			StopReason  string `json:"stop_reason"`
		} `json:"delta"`
		Usage usage `json:"usage"`
	}
	if err := json.Unmarshal(data, &ev); err != nil {
		return errors.New("the provider sent an event the assistant cannot read")
	}
	// The counts are running totals, and the closing event may leave out
	// the input's.
	count := func(u usage) {
		if in := u.Input + u.CacheWrite + u.CacheRead; in > 0 {
			p.usage.Input = max(p.usage.Input, in)
		}
		p.usage.Output = max(p.usage.Output, u.Output)
	}
	switch ev.Type {
	case "message_start":
		count(ev.Message.Usage)
	case "content_block_start":
		switch ev.Block.Type {
		case "text":
			if p.text.Len() > 0 {
				p.addText("\n")
			}
			p.addText(ev.Block.Text)
		case "tool_use":
			p.calls = append(p.calls, &aiPartialCall{block: ev.Index, id: ev.Block.ID, name: ev.Block.Name})
		}
	case "content_block_delta":
		switch ev.Delta.Type {
		case "text_delta":
			p.addText(ev.Delta.Text)
		case "input_json_delta":
			for _, call := range p.calls {
				if call.block == ev.Index {
					p.addArgs(call, ev.Delta.PartialJSON)
				}
			}
		}
	case "message_delta":
		count(ev.Usage)
		p.cut = p.cut || anthropicCut(ev.Delta.StopReason)
		p.withheld = p.withheld || anthropicWithheld(ev.Delta.StopReason)
	case "message_stop":
		p.finished, p.ended = true, true
	}
	return nil
}

// --- OpenAI Chat Completions (and Azure, and compatible servers) ----------

func (c *aiClient) openaiTarget() (string, map[string]string, error) {
	switch c.provider {
	case aiAzureOpenAI:
		if c.baseURL == "" {
			return "", nil, errors.New("Azure OpenAI needs the resource's endpoint as the base URL")
		}
		u := strings.TrimRight(c.baseURL, "/") + "/openai/deployments/" + url.PathEscape(c.model) +
			"/chat/completions?api-version=" + aiAzureAPIVersion
		return u, map[string]string{"api-key": c.apiKey}, nil
	case aiOpenAICompatible:
		if c.baseURL == "" {
			return "", nil, errors.New("an OpenAI-compatible connection needs a base URL, such as http://ollama.internal:11434/v1")
		}
	}
	h := map[string]string{}
	if c.apiKey != "" {
		h["Authorization"] = "Bearer " + c.apiKey
	}
	return strings.TrimRight(firstNonEmpty(c.baseURL, "https://api.openai.com/v1"), "/") + "/chat/completions", h, nil
}

func (c *aiClient) openai(ctx context.Context, system string, msgs []aiMessage, tools []aiToolSpec) (aiReply, error) {
	var target, streamTarget string
	var headers map[string]string
	var err error
	model := c.model
	if c.provider == aiVertex {
		target, headers, err = c.vertexTarget(ctx)
		streamTarget = target
		if name, ok := strings.CutPrefix(model, vertexMistral+"/"); ok {
			model, target, streamTarget = name, target+":rawPredict", target+":streamRawPredict"
		}
	} else {
		target, headers, err = c.openaiTarget()
		streamTarget = target
	}
	if err != nil {
		return aiReply{}, err
	}
	wire := []map[string]any{{"role": "system", "content": system}}
	for _, m := range msgs {
		switch m.Role {
		case "user":
			wire = append(wire, map[string]any{"role": "user", "content": m.Text})
		case "assistant":
			msg := map[string]any{"role": "assistant", "content": m.Text}
			if len(m.ToolCalls) > 0 {
				var calls []map[string]any
				for _, tc := range m.ToolCalls {
					calls = append(calls, map[string]any{"id": tc.ID, "type": "function",
						"function": map[string]any{"name": tc.Name, "arguments": string(argsObject(tc.Args))}})
				}
				msg["tool_calls"] = calls
			}
			wire = append(wire, msg)
		case "tool":
			for _, r := range m.Results {
				wire = append(wire, map[string]any{"role": "tool", "tool_call_id": r.CallID, "content": r.Content})
			}
		}
	}
	body := map[string]any{"model": model, "messages": wire}
	// OpenAI's current models take max_completion_tokens; compatible
	// servers and Vertex AI mostly still read max_tokens.
	if c.provider == aiOpenAICompatible || c.provider == aiVertex {
		body["max_tokens"] = c.tokens()
	} else {
		body["max_completion_tokens"] = c.tokens()
	}
	if len(tools) > 0 {
		var ts []map[string]any
		for _, t := range tools {
			ts = append(ts, map[string]any{"type": "function", "function": map[string]any{
				"name": t.Name, "description": t.Description, "parameters": t.Schema}})
		}
		body["tools"] = ts
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content *string `json:"content"`
				// Refusal is the model declining, in place of content.
				Refusal   string `json:"refusal"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Input  int `json:"prompt_tokens"`
			Output int `json:"completion_tokens"`
		} `json:"usage"`
	}
	// The token counts of a stream come only when asked for.
	streamed, err := c.send(ctx, target, headers, body, &out, aiStreamRequest{target: streamTarget,
		extra: map[string]any{"stream": true, "stream_options": map[string]any{"include_usage": true}}, fold: foldOpenAI})
	if err != nil {
		return aiReply{}, err
	}
	if streamed != nil {
		return *streamed, nil
	}
	if len(out.Choices) == 0 {
		return aiReply{}, errors.New("the provider answered with no choices")
	}
	m := out.Choices[0].Message
	r := aiReply{Usage: aiUsage{out.Usage.Input, out.Usage.Output}, Cut: out.Choices[0].FinishReason == "length",
		Withheld: out.Choices[0].FinishReason == openaiWithheld}
	if m.Content != nil {
		r.Text = *m.Content
	}
	r.Text += m.Refusal
	for i, tc := range m.ToolCalls {
		args := json.RawMessage(tc.Function.Arguments)
		if !json.Valid(args) {
			args = json.RawMessage("{}")
		}
		id := tc.ID
		if id == "" {
			id = "call_" + strconv.Itoa(i)
		}
		r.ToolCalls = append(r.ToolCalls, aiToolCall{ID: id, Name: tc.Function.Name, Args: argsObject(args)})
	}
	return r, nil
}

// openaiWithheld is the finish reason of a turn a content filter ended.
const openaiWithheld = "content_filter"

// foldOpenAI reads one chunk of a streamed completion. The token counts
// come after the finish reason, in a chunk of their own.
func foldOpenAI(p *aiPartial, data []byte) error {
	var ev struct {
		Choices []struct {
			Delta struct {
				Content   string `json:"content"`
				Refusal   string `json:"refusal"`
				ToolCalls []struct {
					Index    int    `json:"index"`
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			Input  int `json:"prompt_tokens"`
			Output int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(data, &ev); err != nil {
		return errors.New("the provider sent an event the assistant cannot read")
	}
	if ev.Usage.Input > 0 || ev.Usage.Output > 0 {
		p.usage = aiUsage{ev.Usage.Input, ev.Usage.Output}
	}
	if len(ev.Choices) == 0 {
		return nil
	}
	ch := ev.Choices[0]
	p.addText(ch.Delta.Content)
	p.addText(ch.Delta.Refusal)
	for _, tc := range ch.Delta.ToolCalls {
		var call *aiPartialCall
		for _, have := range p.calls {
			// Some compatible servers number every call 0 and tell them
			// apart by ID only.
			if have.block == tc.Index && (tc.ID == "" || have.id == "" || have.id == tc.ID) {
				call = have
			}
		}
		if call == nil {
			call = &aiPartialCall{block: tc.Index}
			p.calls = append(p.calls, call)
		}
		call.id, call.name = firstNonEmpty(call.id, tc.ID), firstNonEmpty(call.name, tc.Function.Name)
		p.addArgs(call, tc.Function.Arguments)
	}
	if ch.FinishReason != "" {
		p.cut = ch.FinishReason == "length"
		p.withheld = ch.FinishReason == openaiWithheld
		p.finished = true
	}
	return nil
}

// --- Google Gemini generateContent ------------------------------------------

// geminiSchema is a tool schema as Gemini accepts it: its OpenAPI subset
// has no additionalProperties.
func geminiSchema(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			if k == "additionalProperties" {
				continue
			}
			out[k] = geminiSchema(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = geminiSchema(val)
		}
		return out
	}
	return v
}

// geminiAnswer is a whole answer, and also each piece of a streamed one.
type geminiAnswer struct {
	Candidates []struct {
		Content struct {
			Parts []struct {
				Text string `json:"text"`
				// Thought marks a summary of the model's reasoning, which is
				// not part of the answer.
				Thought      bool   `json:"thought"`
				Signature    string `json:"thoughtSignature"`
				FunctionCall *struct {
					ID   string          `json:"id"`
					Name string          `json:"name"`
					Args json.RawMessage `json:"args"`
				} `json:"functionCall"`
			} `json:"parts"`
		} `json:"content"`
		FinishReason string `json:"finishReason"`
	} `json:"candidates"`
	PromptFeedback struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	Usage struct {
		Input    int `json:"promptTokenCount"`
		Output   int `json:"candidatesTokenCount"`
		Thoughts int `json:"thoughtsTokenCount"`
	} `json:"usageMetadata"`
}

// geminiCut is the finish reason of a turn that reached the token limit.
const geminiCut = "MAX_TOKENS"

// geminiWithheld reports a finish reason that is one of Gemini's filters.
func geminiWithheld(reason string) bool {
	switch reason {
	case "SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII":
		return true
	}
	return false
}

var errGeminiNoCandidates = errors.New("the provider answered with no candidates (the prompt may have been blocked)")

func foldGemini(p *aiPartial, data []byte) error {
	var ev geminiAnswer
	if err := json.Unmarshal(data, &ev); err != nil {
		return errors.New("the provider sent an event the assistant cannot read")
	}
	// Running totals, of which a piece may carry only some.
	p.usage.Input = max(p.usage.Input, ev.Usage.Input)
	p.usage.Output = max(p.usage.Output, ev.Usage.Output+ev.Usage.Thoughts)
	if len(ev.Candidates) == 0 {
		if ev.PromptFeedback.BlockReason != "" {
			return errGeminiNoCandidates
		}
		return nil
	}
	for _, part := range ev.Candidates[0].Content.Parts {
		if fc := part.FunctionCall; fc != nil {
			call := &aiPartialCall{id: fc.ID, name: fc.Name, signature: part.Signature}
			p.addArgs(call, string(fc.Args))
			p.calls = append(p.calls, call)
		} else if !part.Thought {
			p.addText(part.Text)
		}
	}
	if reason := ev.Candidates[0].FinishReason; reason != "" {
		p.cut, p.withheld = reason == geminiCut, geminiWithheld(reason)
		p.finished = true
	}
	return nil
}

func (c *aiClient) gemini(ctx context.Context, system string, msgs []aiMessage, tools []aiToolSpec) (aiReply, error) {
	type part map[string]any
	var contents []map[string]any
	for _, m := range msgs {
		switch m.Role {
		case "user":
			contents = append(contents, map[string]any{"role": "user", "parts": []part{{"text": m.Text}}})
		case "assistant":
			var parts []part
			if m.Text != "" {
				parts = append(parts, part{"text": m.Text})
			}
			for _, tc := range m.ToolCalls {
				p := part{"functionCall": map[string]any{"name": tc.Name, "args": argsObject(tc.Args)}}
				if tc.Signature != "" {
					p["thoughtSignature"] = tc.Signature
				}
				parts = append(parts, p)
			}
			contents = append(contents, map[string]any{"role": "model", "parts": parts})
		case "tool":
			var parts []part
			for _, r := range m.Results {
				// The response must be an object.
				resp := map[string]any{"result": json.RawMessage(mustJSONString(r.Content))}
				var obj map[string]any
				if json.Unmarshal([]byte(r.Content), &obj) == nil {
					resp = map[string]any{"result": obj}
				}
				if r.IsError {
					resp = map[string]any{"error": r.Content}
				}
				parts = append(parts, part{"functionResponse": map[string]any{"name": r.Name, "response": resp}})
			}
			contents = append(contents, map[string]any{"role": "user", "parts": parts})
		}
	}
	body := map[string]any{
		"systemInstruction": map[string]any{"parts": []part{{"text": system}}},
		"contents":          contents,
		"generationConfig":  map[string]any{"maxOutputTokens": c.tokens()},
	}
	if len(tools) > 0 {
		var decls []map[string]any
		for _, t := range tools {
			decls = append(decls, map[string]any{"name": t.Name, "description": t.Description, "parameters": geminiSchema(t.Schema)})
		}
		body["tools"] = []map[string]any{{"functionDeclarations": decls}}
	}
	target := strings.TrimRight(firstNonEmpty(c.baseURL, "https://generativelanguage.googleapis.com"), "/") +
		"/v1beta/models/" + url.PathEscape(c.model)
	headers := map[string]string{"x-goog-api-key": c.apiKey}
	if c.provider == aiVertex {
		var err error
		if target, headers, err = c.vertexTarget(ctx); err != nil {
			return aiReply{}, err
		}
	}
	var out geminiAnswer
	streamed, err := c.send(ctx, target+":generateContent", headers, body, &out,
		aiStreamRequest{target: target + ":streamGenerateContent?alt=sse", fold: foldGemini})
	if err != nil {
		return aiReply{}, err
	}
	if streamed != nil {
		return *streamed, nil
	}
	if len(out.Candidates) == 0 {
		return aiReply{}, errGeminiNoCandidates
	}
	r := aiReply{Usage: aiUsage{out.Usage.Input, out.Usage.Output + out.Usage.Thoughts},
		Cut: out.Candidates[0].FinishReason == geminiCut, Withheld: geminiWithheld(out.Candidates[0].FinishReason)}
	var text []string
	for i, p := range out.Candidates[0].Content.Parts {
		if p.FunctionCall != nil {
			id := firstNonEmpty(p.FunctionCall.ID, "call_"+strconv.Itoa(i))
			r.ToolCalls = append(r.ToolCalls, aiToolCall{ID: id, Name: p.FunctionCall.Name, Args: argsObject(p.FunctionCall.Args), Signature: p.Signature})
		} else if p.Text != "" && !p.Thought {
			text = append(text, p.Text)
		}
	}
	r.Text = strings.Join(text, "")
	return r, nil
}

func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// aiTimeout bounds one provider call.
const aiTimeout = 90 * time.Second
