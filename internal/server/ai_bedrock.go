package server

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Amazon Bedrock, through its Converse API: one request format for every
// model it offers. Requests are signed with an access key (AWS Signature
// Version 4) rather than carrying it, and a streamed answer comes in AWS's
// own binary framing. Both are small and fixed, and checked against the test
// vectors AWS publishes, so there is no AWS SDK here.

// awsCredentials is what a Bedrock connection's sealed key holds.
type awsCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

var (
	awsAccessKeyID = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	awsSecret      = regexp.MustCompile(`^[A-Za-z0-9/+=]{16,256}$`)
	awsToken       = regexp.MustCompile(`^[A-Za-z0-9/+=_-]*$`)
	awsRegion      = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]{1,2}$`)
	bedrockModel   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
)

func (c awsCredentials) check() error {
	switch {
	case !awsAccessKeyID.MatchString(c.AccessKeyID):
		return errors.New("that is not an AWS access key ID")
	case !awsSecret.MatchString(c.SecretAccessKey):
		return errors.New("that is not an AWS secret access key")
	case len(c.SessionToken) > 8192 || !awsToken.MatchString(c.SessionToken):
		return errors.New("that is not an AWS session token")
	}
	return nil
}

// --- Signature Version 4 ---------------------------------------------------

// awsEscape percent-encodes everything but RFC 3986's unreserved characters,
// which is stricter than net/url and what the signature is computed over.
func awsEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// signAWS signs req, whose body is body, for one AWS service and region.
// Every header set by then is covered.
func signAWS(req *http.Request, body []byte, cred awsCredentials, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", stamp)
	if cred.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", cred.SessionToken)
	}
	canonical, signed := awsCanonicalRequest(req, body)
	scope := stamp[:8] + "/" + region + "/" + service + "/aws4_request"
	hashed := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])
	mac := func(key []byte, data string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	key := []byte("AWS4" + cred.SecretAccessKey)
	for _, part := range []string{stamp[:8], region, service, "aws4_request"} {
		key = mac(key, part)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+cred.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+hex.EncodeToString(mac(key, toSign)))
}

// awsCanonicalRequest is the text a signature covers, and the names of the
// headers in it. The path is escaped once more than it is sent, as every
// service but S3 has it.
func awsCanonicalRequest(req *http.Request, body []byte) (canonical, signed string) {
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	segments := strings.Split(path, "/")
	for i := range segments {
		segments[i] = awsEscape(segments[i])
	}
	// Sorted by name and then by value, not as whole pairs: "=" would come
	// after the "-" of a longer name.
	var pairs [][2]string
	for k, vs := range req.URL.Query() {
		for _, v := range vs {
			pairs = append(pairs, [2]string{awsEscape(k), awsEscape(v)})
		}
	}
	slices.SortFunc(pairs, func(a, b [2]string) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) })
	query := make([]string, len(pairs))
	for i, p := range pairs {
		query[i] = p[0] + "=" + p[1]
	}

	headers := map[string]string{"host": firstNonEmpty(req.Host, req.URL.Host)}
	for k, vs := range req.Header {
		values := make([]string, len(vs))
		for i, v := range vs {
			values[i] = strings.Join(strings.Fields(v), " ")
		}
		headers[strings.ToLower(k)] = strings.Join(values, ",")
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	slices.Sort(names)
	signed = strings.Join(names, ";")
	hashed := sha256.Sum256(body)
	var b strings.Builder
	b.WriteString(req.Method + "\n" + strings.Join(segments, "/") + "\n" + strings.Join(query, "&") + "\n")
	for _, k := range names {
		b.WriteString(k + ":" + headers[k] + "\n")
	}
	b.WriteString("\n" + signed + "\n" + hex.EncodeToString(hashed[:]))
	return b.String(), signed
}

// --- the event stream ------------------------------------------------------

// awsMaxFrame bounds one message of a stream. AWS allows 16 MB; a piece of
// an answer is a few hundred bytes.
const awsMaxFrame = 1 << 20

var errAWSFrame = errors.New("the provider's stream is damaged")

// awsStreamMessage is one message of an application/vnd.amazon.eventstream
// body. Only string headers are kept: the rest are not used here.
type awsStreamMessage struct {
	Headers map[string]string
	Payload []byte
}

// readAWSMessage reads the next message, or io.EOF at the end of a stream
// that ends between two. Layout: total length, header length, checksum of
// those two, headers, payload, checksum of everything before it.
func readAWSMessage(r io.Reader) (awsStreamMessage, error) {
	var m awsStreamMessage
	prelude := make([]byte, 12)
	if _, err := io.ReadFull(r, prelude); err != nil {
		return m, err // io.EOF only when nothing at all was left
	}
	total, headerLen := binary.BigEndian.Uint32(prelude), binary.BigEndian.Uint32(prelude[4:])
	if crc32.ChecksumIEEE(prelude[:8]) != binary.BigEndian.Uint32(prelude[8:]) || total < 16 || total > awsMaxFrame || headerLen > total-16 {
		return m, errAWSFrame
	}
	rest := make([]byte, total-12)
	if _, err := io.ReadFull(r, rest); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return m, err
	}
	end := len(rest) - 4
	if crc32.Update(crc32.ChecksumIEEE(prelude), crc32.IEEETable, rest[:end]) != binary.BigEndian.Uint32(rest[end:]) {
		return m, errAWSFrame
	}
	headers, ok := awsStreamHeaders(rest[:headerLen])
	if !ok {
		return m, errAWSFrame
	}
	return awsStreamMessage{Headers: headers, Payload: rest[headerLen:end]}, nil
}

func awsStreamHeaders(b []byte) (map[string]string, bool) {
	out := map[string]string{}
	take := func(n int) ([]byte, bool) {
		if n > len(b) {
			return nil, false
		}
		v := b[:n]
		b = b[n:]
		return v, true
	}
	for len(b) > 0 {
		n, _ := take(1)
		name, ok := take(int(n[0]))
		if !ok || len(name) == 0 {
			return nil, false
		}
		kind, ok := take(1)
		if !ok {
			return nil, false
		}
		size := 0
		switch kind[0] {
		case 0, 1: // true, false: no value
		case 2:
			size = 1
		case 3:
			size = 2
		case 4:
			size = 4
		case 5, 8:
			size = 8
		case 9:
			size = 16
		case 6, 7: // bytes, string: a length first
			l, ok := take(2)
			if !ok {
				return nil, false
			}
			size = int(binary.BigEndian.Uint16(l))
		default:
			return nil, false
		}
		v, ok := take(size)
		if !ok {
			return nil, false
		}
		if kind[0] == 7 {
			out[string(name)] = string(v)
		}
	}
	return out, true
}

// readAWSStream is readStream for AWS's framing: fold gets each event as
// {"<event type>": payload}.
func (c *aiClient) readAWSStream(r io.Reader, p *aiPartial, fold func(*aiPartial, []byte) error) error {
	seen := false
	for !p.ended {
		m, err := readAWSMessage(r)
		switch {
		case p.finished && err != nil:
			// Complete; at most the token counts are missing.
			return nil
		case errors.Is(err, io.EOF) && !seen:
			return errAINoEvents
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return errors.New("the provider's answer was cut off before it was complete")
		case errors.Is(err, errAWSFrame):
			return err
		case err != nil:
			return c.readError(err)
		}
		seen = true
		switch m.Headers[":message-type"] {
		case "event":
		case "exception":
			return errors.New("the provider stopped with an error: " + c.scrub(m.Headers[":exception-type"]) + ": " + c.errorText(m.Payload))
		default:
			return errors.New("the provider stopped with an error: " + clip(c.scrub(m.Headers[":error-code"]+": "+m.Headers[":error-message"]), 300))
		}
		if !json.Valid(m.Payload) {
			return errors.New("the provider sent an event the assistant cannot read")
		}
		raw, err := json.Marshal(map[string]json.RawMessage{m.Headers[":event-type"]: m.Payload})
		if err != nil {
			return err
		}
		if err := fold(p, raw); err != nil {
			return err
		}
		if p.size > aiMaxResponseBytes {
			return errors.New("the provider's answer is longer than the assistant accepts")
		}
	}
	return nil
}

// --- Converse --------------------------------------------------------------

type bedrockUsage struct {
	Input      int `json:"inputTokens"`
	Output     int `json:"outputTokens"`
	CacheRead  int `json:"cacheReadInputTokens"`
	CacheWrite int `json:"cacheWriteInputTokens"`
}

func (u bedrockUsage) total() aiUsage {
	return aiUsage{u.Input + u.CacheRead + u.CacheWrite, u.Output}
}

// bedrockMessages is the conversation as Converse takes it. A conversation
// that used tools is refused unless tools are offered again, which the
// assistant does not do on its last turn; what was called and answered is
// then told as text.
func bedrockMessages(msgs []aiMessage, offered bool) []map[string]any {
	type block map[string]any
	var wire []map[string]any
	add := func(role string, content []block) {
		if len(content) == 0 {
			// An empty turn is refused too.
			content = []block{{"text": "(empty)"}}
		}
		wire = append(wire, map[string]any{"role": role, "content": content})
	}
	for _, m := range msgs {
		var content []block
		if strings.TrimSpace(m.Text) != "" {
			content = append(content, block{"text": m.Text})
		}
		switch m.Role {
		case "assistant":
			for _, tc := range m.ToolCalls {
				if offered {
					content = append(content, block{"toolUse": map[string]any{"toolUseId": tc.ID, "name": tc.Name, "input": argsObject(tc.Args)}})
				} else {
					content = append(content, block{"text": "(called " + tc.Name + " with " + string(argsObject(tc.Args)) + ")"})
				}
			}
			add("assistant", content)
		case "tool":
			for _, r := range m.Results {
				// Only some models take a result's status, so an error
				// says it is one.
				text := firstNonEmpty(r.Content, "(empty)")
				if r.IsError {
					text = "Error: " + text
				}
				if offered {
					content = append(content, block{"toolResult": map[string]any{"toolUseId": r.CallID, "content": []block{{"text": text}}}})
				} else {
					content = append(content, block{"text": "(" + r.Name + " answered) " + text})
				}
			}
			add("user", content)
		default:
			add("user", content)
		}
	}
	return wire
}

func (c *aiClient) bedrock(ctx context.Context, system string, msgs []aiMessage, tools []aiToolSpec) (aiReply, error) {
	body := map[string]any{
		"system":          []map[string]any{{"text": system}},
		"messages":        bedrockMessages(msgs, len(tools) > 0),
		"inferenceConfig": map[string]any{"maxTokens": c.tokens()},
	}
	if len(tools) > 0 {
		var ts []map[string]any
		for _, t := range tools {
			ts = append(ts, map[string]any{"toolSpec": map[string]any{"name": t.Name, "description": t.Description,
				"inputSchema": map[string]any{"json": t.Schema}}})
		}
		body["toolConfig"] = map[string]any{"tools": ts}
	}
	var out struct {
		Output struct {
			Message struct {
				Content []struct {
					Text    string `json:"text"`
					ToolUse *struct {
						ID    string          `json:"toolUseId"`
						Name  string          `json:"name"`
						Input json.RawMessage `json:"input"`
					} `json:"toolUse"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
		StopReason string       `json:"stopReason"`
		Usage      bedrockUsage `json:"usage"`
	}
	// The model may be an ARN, whose slashes belong to the one segment.
	target := bedrockHost(c.region) + "/model/" + awsEscape(c.model)
	streamed, err := c.send(ctx, target+"/converse", nil, body, &out,
		aiStreamRequest{target: target + "/converse-stream", fold: foldBedrock(), aws: true})
	if err != nil {
		return aiReply{}, err
	}
	if streamed != nil {
		return *streamed, nil
	}
	r := aiReply{Usage: out.Usage.total(), Cut: anthropicCut(out.StopReason), Withheld: anthropicWithheld(out.StopReason)}
	var text []string
	for _, b := range out.Output.Message.Content {
		if b.ToolUse != nil {
			r.ToolCalls = append(r.ToolCalls, aiToolCall{ID: b.ToolUse.ID, Name: b.ToolUse.Name, Args: argsObject(b.ToolUse.Input)})
		} else if b.Text != "" {
			text = append(text, b.Text)
		}
	}
	r.Text = strings.Join(text, "\n")
	return r, nil
}

// bedrockHost is AWS's own endpoint for a region, which was checked when the
// connection was saved and is again before a request is signed.
func bedrockHost(region string) string {
	return "https://bedrock-runtime." + region + ".amazonaws.com"
}

// foldBedrock reads the events of a streamed Converse answer.
func foldBedrock() func(p *aiPartial, data []byte) error {
	lastText := -1
	return func(p *aiPartial, data []byte) error {
		var ev struct {
			Start *struct {
				Index int `json:"contentBlockIndex"`
				Start struct {
					ToolUse *struct {
						ID   string `json:"toolUseId"`
						Name string `json:"name"`
					} `json:"toolUse"`
				} `json:"start"`
			} `json:"contentBlockStart"`
			Delta *struct {
				Index int `json:"contentBlockIndex"`
				Delta struct {
					Text    string `json:"text"`
					ToolUse *struct {
						Input string `json:"input"`
					} `json:"toolUse"`
				} `json:"delta"`
			} `json:"contentBlockDelta"`
			Stop *struct {
				Reason string `json:"stopReason"`
			} `json:"messageStop"`
			Metadata *struct {
				Usage bedrockUsage `json:"usage"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(data, &ev); err != nil {
			return errors.New("the provider sent an event the assistant cannot read")
		}
		switch {
		case ev.Start != nil && ev.Start.Start.ToolUse != nil:
			p.calls = append(p.calls, &aiPartialCall{block: ev.Start.Index, id: ev.Start.Start.ToolUse.ID, name: ev.Start.Start.ToolUse.Name})
		case ev.Delta != nil && ev.Delta.Delta.ToolUse != nil:
			for _, call := range p.calls {
				if call.block == ev.Delta.Index {
					p.addArgs(call, ev.Delta.Delta.ToolUse.Input)
				}
			}
		case ev.Delta != nil && ev.Delta.Delta.Text != "":
			if p.text.Len() > 0 && ev.Delta.Index != lastText {
				p.addText("\n")
			}
			lastText = ev.Delta.Index
			p.addText(ev.Delta.Delta.Text)
		case ev.Stop != nil:
			p.finished, p.cut, p.withheld = true, anthropicCut(ev.Stop.Reason), anthropicWithheld(ev.Stop.Reason)
		case ev.Metadata != nil:
			// The last event, after the message's end.
			p.usage = ev.Metadata.Usage.total()
			p.ended = p.finished
		}
		return nil
	}
}

// signBedrock signs a request about to be sent.
func (c *aiClient) signBedrock(req *http.Request, body []byte) error {
	if c.aws == nil || !awsRegion.MatchString(c.region) || !strings.EqualFold(req.URL.Scheme+"://"+req.URL.Host, bedrockHost(c.region)) {
		return errors.New("the connection's AWS region or access key is not valid")
	}
	signAWS(req, body, *c.aws, c.region, "bedrock", time.Now())
	return nil
}

// parseAWSCredentials reads a stored key.
func parseAWSCredentials(raw string) (*awsCredentials, error) {
	var c awsCredentials
	if err := json.Unmarshal([]byte(raw), &c); err != nil || c.check() != nil {
		return nil, errors.New("the stored access key cannot be read; enter it again")
	}
	return &c, nil
}
