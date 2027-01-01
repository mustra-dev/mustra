package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
)

// AWS's own signing vectors. Left out are those whose path is not escaped in
// the request or has to be normalized first: no Bedrock path is like that.
func TestAWSSignatureVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/aws_sigv4.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases map[string]struct {
			Request       string
			Canonical     string
			Signature     string
			Token         string
			TokenUnsigned bool `json:"token_unsigned"`
		}
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 20 {
		t.Fatalf("only %d vectors", len(file.Cases))
	}
	for name, v := range file.Cases {
		t.Run(name, func(t *testing.T) {
			head, body, _ := strings.Cut(v.Request, "\n\n")
			lines := strings.Split(head, "\n")
			parts := strings.SplitN(lines[0], " ", 3)
			req, err := http.NewRequest(parts[0], "https://placeholder"+parts[1], nil)
			if err != nil {
				t.Fatal(err)
			}
			var last string
			for _, l := range lines[1:] {
				if l == "" {
					continue
				}
				if l[0] == ' ' { // a folded value
					h := req.Header[last]
					h[len(h)-1] += l
					continue
				}
				k, val, _ := strings.Cut(l, ":")
				last = http.CanonicalHeaderKey(k)
				if last == "Host" {
					req.Host = val
				} else {
					req.Header.Add(k, val)
				}
			}
			cred := awsCredentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", SessionToken: v.Token}
			if v.TokenUnsigned {
				cred.SessionToken = ""
			}
			if strings.Contains(v.Canonical, "x-amz-content-sha256") {
				sum := sha256.Sum256([]byte(body))
				req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
			}
			signAWS(req, []byte(body), cred, "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
			got := req.Header.Get("Authorization")
			req.Header.Del("Authorization")
			if got, _ := awsCanonicalRequest(req, []byte(body)); got != v.Canonical {
				t.Errorf("canonical request:\n%s\nwant:\n%s", got, v.Canonical)
			}
			if !strings.HasSuffix(got, "Signature="+v.Signature) {
				t.Errorf("signature %s, want %s", got, v.Signature)
			}
		})
	}
}

// One of AWS's event stream vectors, whole and damaged.
func TestAWSEventStreamVector(t *testing.T) {
	const vector = "AAAAzAAAAK8PrmTKCmV2ZW50LXR5cGUEAACgDAxjb250ZW50LXR5cGUHABBhcHBsaWNhdGlvbi9qc29uCmJvb2wgZmFsc2UBCWJvb2wgdHJ1ZQAEYnl0ZQLPCGJ5dGUgYnVmBgAUSSdtIGEgbGl0dGxlIHRlYXBvdCEJdGltZXN0YW1wCAAAAAAAhF/tBWludDE2AwAqBWludDY0BQAAAAACh1eyBHV1aWQJAQIDBAUGBwgJCgsMDQ4PEHsnZm9vJzonYmFyJ32rpfEM"
	raw, err := base64.StdEncoding.DecodeString(vector)
	if err != nil {
		t.Fatal(err)
	}
	m, err := readAWSMessage(bytes.NewReader(raw))
	if err != nil || string(m.Payload) != "{'foo':'bar'}" || m.Headers["content-type"] != "application/json" {
		t.Fatalf("%+v, %v", m, err)
	}
	for i := range raw {
		bad := bytes.Clone(raw)
		bad[i] ^= 0x40
		if _, err := readAWSMessage(bytes.NewReader(bad)); err == nil {
			t.Fatalf("a flipped bit in byte %d went unnoticed", i)
		}
	}
	for n := 1; n < len(raw); n++ {
		if _, err := readAWSMessage(bytes.NewReader(raw[:n])); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("cut after %d bytes: %v", n, err)
		}
	}
}

func awsFrame(headers map[string]string, payload string) []byte {
	var h bytes.Buffer
	for k, v := range headers {
		h.WriteByte(byte(len(k)))
		h.WriteString(k)
		h.WriteByte(7)
		_ = binary.Write(&h, binary.BigEndian, uint16(len(v)))
		h.WriteString(v)
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint32(16+h.Len()+len(payload)))
	_ = binary.Write(&b, binary.BigEndian, uint32(h.Len()))
	_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(b.Bytes()))
	b.Write(h.Bytes())
	b.WriteString(payload)
	_ = binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(b.Bytes()))
	return b.Bytes()
}

func bedrockEvents(pairs ...string) []byte {
	var out []byte
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, awsFrame(map[string]string{":message-type": "event", ":event-type": pairs[i], ":content-type": "application/json"}, pairs[i+1])...)
	}
	return out
}

// cloudStandIn plays a cloud provider inside the HTTP client itself, so the
// code under test keeps building its real addresses and none is contacted.
type cloudStandIn struct {
	t      *testing.T
	mu     sync.Mutex
	reqs   []*http.Request
	bodies []string
	answer func(n int, r *http.Request, body string) (status int, contentType string, answer []byte)
}

func (c *cloudStandIn) RoundTrip(r *http.Request) (*http.Response, error) {
	raw, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.reqs, c.bodies = append(c.reqs, r), append(c.bodies, string(raw))
	n := len(c.reqs)
	c.mu.Unlock()
	status, ct, answer := c.answer(n, r, string(raw))
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {ct}, "Location": {"https://elsewhere.example/"}},
		Body: io.NopCloser(bufio.NewReaderSize(bytes.NewReader(answer), 16)), Request: r}, nil
}

func (c *cloudStandIn) client() *http.Client {
	return &http.Client{Transport: c, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

var testAWS = awsCredentials{AccessKeyID: "AKIDEXAMPLEEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", SessionToken: "c2Vzc2lvbi10b2tlbg=="}

func bedrockClient(si *cloudStandIn, onText func(string)) *aiClient {
	cred := testAWS
	return &aiClient{provider: aiBedrock, region: "eu-central-1", model: "anthropic.claude-sonnet-4-5-20250929-v1:0", aws: &cred, http: si.client(), onText: onText,
		secrets: []string{cred.SecretAccessKey, cred.SessionToken, cred.AccessKeyID}}
}

const (
	cloudAnswer   = "web-01 runs Linux."
	bedrockCall   = `{"output":{"message":{"role":"assistant","content":[{"text":"Looking."},{"toolUse":{"toolUseId":"tooluse_1","name":"list_endpoints","input":{"os":"linux"}}}]}},"stopReason":"tool_use","usage":{"inputTokens":10,"outputTokens":4,"cacheReadInputTokens":30,"cacheWriteInputTokens":20}}`
	bedrockAnswer = `{"output":{"message":{"role":"assistant","content":[{"text":"web-01 runs Linux."}]}},"stopReason":"end_turn","usage":{"inputTokens":40,"outputTokens":6}}`
)

// The same conversation whole and streamed: a tool call, its result, and an
// answer, in requests AWS's documentation describes.
func TestBedrockToolRoundTrip(t *testing.T) {
	streams := [][]byte{
		bedrockEvents("messageStart", `{"role":"assistant","p":"abc"}`,
			"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"Looking."}}`,
			"contentBlockStop", `{"contentBlockIndex":0}`,
			"contentBlockStart", `{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"tooluse_1","name":"list_endpoints"}}}`,
			"contentBlockDelta", `{"contentBlockIndex":1,"delta":{"toolUse":{"input":"{\"os\":\"li"}}}`,
			"contentBlockDelta", `{"contentBlockIndex":1,"delta":{"toolUse":{"input":"nux\"}"}}}`,
			"contentBlockStop", `{"contentBlockIndex":1}`,
			"messageStop", `{"stopReason":"tool_use"}`,
			"metadata", `{"usage":{"inputTokens":10,"outputTokens":4,"cacheReadInputTokens":30,"cacheWriteInputTokens":20},"metrics":{"latencyMs":5}}`),
		bedrockEvents("messageStart", `{"role":"assistant"}`,
			"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"web-01 runs"}}`,
			"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":" Linux."}}`,
			"messageStop", `{"stopReason":"end_turn"}`,
			"metadata", `{"usage":{"inputTokens":40,"outputTokens":6}}`),
	}
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%v", stream), func(t *testing.T) {
			si := &cloudStandIn{t: t, answer: func(n int, _ *http.Request, _ string) (int, string, []byte) {
				if stream {
					return 200, "application/vnd.amazon.eventstream", streams[n-1]
				}
				return 200, "application/json", []byte([]string{bedrockCall, bedrockAnswer}[n-1])
			}}
			var got strings.Builder
			var onText func(string)
			if stream {
				onText = func(s string) { got.WriteString(s) }
			}
			out, calls := roundTrip(t, bedrockClient(si, onText))
			if out.Reply != cloudAnswer || len(calls) != 1 || calls[0].ID != "tooluse_1" || string(calls[0].Args) != `{"os":"linux"}` {
				t.Errorf("answer %q, calls %+v", out.Reply, calls)
			}
			if stream && got.String() != "Looking."+cloudAnswer {
				t.Errorf("streamed %q", got.String())
			}
			if out.Usage == nil || *out.Usage != (aiUsage{100, 10}) {
				t.Errorf("usage %+v", out.Usage)
			}
			want := "https://bedrock-runtime.eu-central-1.amazonaws.com/model/anthropic.claude-sonnet-4-5-20250929-v1%3A0/converse"
			if stream {
				want += "-stream"
			}
			for i, r := range si.reqs {
				if r.URL.String() != want {
					t.Errorf("sent to %s, want %s", r.URL, want)
				}
				a := r.Header.Get("Authorization")
				if !strings.HasPrefix(a, "AWS4-HMAC-SHA256 Credential="+testAWS.AccessKeyID+"/") || !strings.Contains(a, "/eu-central-1/bedrock/aws4_request, SignedHeaders=") ||
					!strings.Contains(a, "host;x-amz-date;x-amz-security-token") {
					t.Errorf("Authorization %q", a)
				}
				all := fmt.Sprint(r.Header, si.bodies[i], r.URL)
				if strings.Contains(all, testAWS.SecretAccessKey) {
					t.Error("the secret access key was sent")
				}
			}
			var second struct {
				System     []struct{ Text string }
				Messages   []map[string]any
				ToolConfig map[string]any
			}
			if err := json.Unmarshal([]byte(si.bodies[1]), &second); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(second.Messages)
			for _, want := range []string{`{"toolUse":{"input":{"os":"linux"},"name":"list_endpoints","toolUseId":"tooluse_1"}}`, `"toolResult":{"content":[{"text":`, `"toolUseId":"tooluse_1"}`} {
				if !strings.Contains(string(raw), want) {
					t.Errorf("second request lacks %s: %s", want, raw)
				}
			}
			if second.ToolConfig == nil || second.System[0].Text != "system prompt" {
				t.Errorf("second request: %s", si.bodies[1])
			}
		})
	}
}

// Converse refuses tool blocks in a request without tools, which is what the
// assistant's last turn is.
func TestBedrockLastTurnHasNoToolBlocks(t *testing.T) {
	si := &cloudStandIn{t: t, answer: func(int, *http.Request, string) (int, string, []byte) {
		return 200, "application/json", []byte(bedrockAnswer)
	}}
	_, err := bedrockClient(si, nil).complete(context.Background(), "s", []aiMessage{
		{Role: "user", Text: "hi"},
		{Role: "assistant", ToolCalls: []aiToolCall{{ID: "a", Name: "list_endpoints", Args: json.RawMessage(`{"os":"linux"}`)}}},
		{Role: "tool", Results: []aiToolResult{{CallID: "a", Name: "list_endpoints", Content: "web-01"}, {CallID: "b", Name: "x", Content: "no", IsError: true}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := si.bodies[0]
	if strings.Contains(b, "toolUse") || strings.Contains(b, "toolResult") || strings.Contains(b, "toolConfig") ||
		!strings.Contains(b, "web-01") || !strings.Contains(b, "Error: no") {
		t.Errorf("request: %s", b)
	}
}

func TestBedrockFailures(t *testing.T) {
	echo := `{"message":"denied for ` + testAWS.AccessKeyID + " " + testAWS.SecretAccessKey + " " + testAWS.SessionToken + `"}`
	delta := bedrockEvents("contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"Half"}}`)
	for name, tc := range map[string]struct {
		status int
		body   []byte
		want   string
	}{
		"refused":   {401, []byte(echo), "denied for [key] [key] [key]"},
		"redirect":  {302, nil, "HTTP 302"},
		"throttled": {429, []byte(`{"message":"slow down"}`), "rate limiting"},
		"exception": {200, append(bytes.Clone(delta), awsFrame(map[string]string{":message-type": "exception", ":exception-type": "modelStreamErrorException"}, echo)...), "modelStreamErrorException: denied for [key]"},
		"error":     {200, awsFrame(map[string]string{":message-type": "error", ":error-code": "InternalFailure", ":error-message": "broke"}, ""), "InternalFailure: broke"},
		"cut":       {200, delta, "cut off"},
		"cut frame": {200, append(bytes.Clone(delta), delta[:30]...), "cut off"},
		"damaged":   {200, append(bytes.Clone(delta[:len(delta)-1]), 1), "damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			si := &cloudStandIn{t: t, answer: func(int, *http.Request, string) (int, string, []byte) { return tc.status, "x", tc.body }}
			_, err := bedrockClient(si, func(string) {}).complete(context.Background(), "s", []aiMessage{{Role: "user", Text: "hi"}}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			for _, s := range []string{testAWS.SecretAccessKey, testAWS.SessionToken, testAWS.AccessKeyID} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("the error gives away a credential: %v", err)
				}
			}
			if len(si.reqs) != 1 {
				t.Errorf("%d requests", len(si.reqs))
			}
		})
	}
	// A region that would lead elsewhere is never signed for.
	si := &cloudStandIn{t: t}
	c := bedrockClient(si, nil)
	c.region = "x.evil.example/"
	if _, err := c.complete(context.Background(), "s", []aiMessage{{Role: "user", Text: "hi"}}, nil); err == nil || len(si.reqs) != 0 {
		t.Errorf("a bad region: %v, %d requests", err, len(si.reqs))
	}
}

// --- Vertex AI -------------------------------------------------------------

var testGoogleRSA = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// testGoogleKey is a made-up service-account key file with changes applied.
func testGoogleKey(change map[string]any) string {
	der, _ := x509.MarshalPKCS8PrivateKey(testGoogleRSA())
	f := map[string]any{"type": "service_account", "project_id": "example-project", "private_key_id": "0123abcd",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "mustra@example-project.iam.gserviceaccount.com", "client_id": "1",
		"auth_uri": "https://accounts.google.com/o/oauth2/auth", "token_uri": googleTokenURL, "universe_domain": "googleapis.com"}
	for k, v := range change {
		f[k] = v
	}
	raw, _ := json.MarshalIndent(f, "", "  ")
	return string(raw)
}

func TestGoogleKeyFileChecks(t *testing.T) {
	a, err := parseGoogleKeyFile(testGoogleKey(nil))
	if err != nil {
		t.Fatal(err)
	}
	if stored, _ := json.Marshal(a); strings.Contains(string(stored), `_uri"`) { // the key is random and may spell uri
		t.Errorf("stored more than is used: %s", stored)
	}
	if _, err := parseGoogleKeyFile(testGoogleKey(map[string]any{"token_uri": "https://accounts.google.com/o/oauth2/token"})); err != nil {
		t.Errorf("an old key file: %v", err)
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	smallDER, _ := x509.MarshalPKCS8PrivateKey(small)
	for name, change := range map[string]map[string]any{
		"foreign token endpoint": {"token_uri": "https://oauth2.googleapis.com.evil.example/token"},
		"plain http":             {"token_uri": "http://oauth2.googleapis.com/token"},
		"no token endpoint":      {"token_uri": ""},
		"another universe":       {"universe_domain": "evil.example"},
		"a person's credentials": {"type": "authorized_user"},
		"external account":       {"type": "external_account"},
		"foreign account":        {"client_email": "a@gserviceaccount.com.evil.example"},
		"project with a path":    {"project_id": "a/../../b"},
		"no key":                 {"private_key": "secret-not-pem"},
		"short key":              {"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: smallDER}))},
	} {
		if _, err := parseGoogleKeyFile(testGoogleKey(change)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "evil") || strings.Contains(err.Error(), "secret-not") {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
	}
}

func vertexClient(t *testing.T, si *cloudStandIn, model string, onText func(string)) *aiClient {
	a, err := parseGoogleKeyFile(testGoogleKey(nil))
	if err != nil {
		t.Fatal(err)
	}
	return &aiClient{provider: aiVertex, region: "europe-west4", project: "example-project", model: model, google: a, http: si.client(),
		tokenCache: &googleTokens{}, onText: onText, secrets: []string{a.PrivateKey}}
}

const testGoogleToken = "ya29.made-up-token"

func googleSignIn(t *testing.T, r *http.Request, body string) []byte {
	t.Helper()
	form, _ := url.ParseQuery(body)
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Errorf("token request: %v %v", r.Header, form)
	}
	parts := strings.Split(form.Get("assertion"), ".")
	if len(parts) != 3 {
		t.Fatalf("assertion %q", form.Get("assertion"))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if err := rsa.VerifyPKCS1v15(&testGoogleRSA().PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("assertion signature: %v", err)
	}
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iss, Scope, Aud string
		Iat, Exp        int64
	}
	_ = json.Unmarshal(claims, &c)
	if string(header) != `{"alg":"RS256","kid":"0123abcd","typ":"JWT"}` || c.Iss != "mustra@example-project.iam.gserviceaccount.com" ||
		c.Aud != googleTokenURL || c.Scope != googleScope || c.Exp-c.Iat != 3600 {
		t.Errorf("assertion: %s %s", header, claims)
	}
	return []byte(`{"access_token":"` + testGoogleToken + `","expires_in":3599,"token_type":"Bearer"}`)
}

// Gemini and Claude models on Vertex AI, whole and streamed: each in its own
// format, at its publisher's address, with one sign-in for all the calls.
func TestVertexToolRoundTrip(t *testing.T) {
	whole := map[string][2]string{
		aiGemini: {`{"candidates":[{"content":{"parts":[{"thoughtSignature":"c2ln","functionCall":{"name":"list_endpoints","args":{"os":"linux"}}}]}}]}`,
			`{"candidates":[{"content":{"parts":[{"text":"web-01 runs Linux."}]}}]}`},
		aiAnthropic: {`{"content":[{"type":"tool_use","id":"toolu_1","name":"list_endpoints","input":{"os":"linux"}}]}`,
			`{"content":[{"type":"text","text":"web-01 runs Linux."}]}`},
		aiOpenAI: {`{"choices":[{"message":{"content":null,"tool_calls":[{"id":"call_1","function":{"name":"list_endpoints","arguments":"{\"os\":\"linux\"}"}}]}}]}`,
			`{"choices":[{"message":{"content":"web-01 runs Linux."}}]}`},
	}
	const llama, mistral = "meta/llama-4-maverick-17b-128e-instruct-maas", "mistralai/mistral-medium-3"
	for model, format := range map[string]string{"gemini-2.5-pro": aiGemini, "claude-sonnet-4-5@20250929": aiAnthropic, llama: aiOpenAI, mistral: aiOpenAI} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%v", model, stream), func(t *testing.T) {
				calls := 0
				si := &cloudStandIn{t: t}
				si.answer = func(_ int, r *http.Request, body string) (int, string, []byte) {
					if r.URL.String() == googleTokenURL {
						return 200, "application/json", googleSignIn(t, r, body)
					}
					calls++
					if stream {
						return 200, "text/event-stream", []byte(strings.NewReplacer("läuft", "runs", " ✓", "").Replace(aiStreams[format][calls-1]))
					}
					return 200, "application/json", []byte(whole[format][calls-1])
				}
				var onText func(string)
				if stream {
					onText = func(string) {}
				}
				out, tools := roundTrip(t, vertexClient(t, si, model, onText))
				if out.Reply != cloudAnswer || len(tools) != 1 || string(tools[0].Args) != `{"os":"linux"}` {
					t.Errorf("answer %q, calls %+v", out.Reply, tools)
				}
				if len(si.reqs) != 3 {
					t.Fatalf("%d requests, want one sign-in and two calls", len(si.reqs))
				}
				method := map[string]string{"gemini-2.5-pro/false": "google/models/gemini-2.5-pro:generateContent", "gemini-2.5-pro/true": "google/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
					"claude-sonnet-4-5@20250929/false": "anthropic/models/claude-sonnet-4-5@20250929:rawPredict", "claude-sonnet-4-5@20250929/true": "anthropic/models/claude-sonnet-4-5@20250929:streamRawPredict",
					mistral + "/false": "mistralai/models/mistral-medium-3:rawPredict", mistral + "/true": "mistralai/models/mistral-medium-3:streamRawPredict"}[fmt.Sprintf("%s/%v", model, stream)]
				address := "https://europe-west4-aiplatform.googleapis.com/v1/projects/example-project/locations/europe-west4/publishers/" + method
				if model == llama {
					address = "https://europe-west4-aiplatform.googleapis.com/v1/projects/example-project/locations/europe-west4/endpoints/openapi/chat/completions"
				}
				for i, r := range si.reqs[1:] {
					if want := address; r.URL.String() != want {
						t.Errorf("sent to %s, want %s", r.URL, want)
					}
					if r.Header.Get("Authorization") != "Bearer "+testGoogleToken || r.Header.Get("X-Api-Key") != "" || r.Header.Get("X-Goog-Api-Key") != "" {
						t.Errorf("headers %v", r.Header)
					}
					var body map[string]any
					_ = json.Unmarshal([]byte(si.bodies[i+1]), &body)
					if format == aiAnthropic && (body["anthropic_version"] != vertexAnthropicVersion || body["model"] != nil) {
						t.Errorf("body %s", si.bodies[i+1])
					}
					if format == aiOpenAI && (body["model"] != strings.TrimPrefix(model, "mistralai/") || body["max_tokens"] == nil || body["stream"] != nil != stream) {
						t.Errorf("body %s", si.bodies[i+1])
					}
				}
			})
		}
	}
}

func TestVertexFailures(t *testing.T) {
	ask := func(c *aiClient) error {
		_, err := c.complete(context.Background(), "s", []aiMessage{{Role: "user", Text: "hi"}}, nil)
		return err
	}
	// Google refusing the key, quoting what it was sent.
	si := &cloudStandIn{t: t, answer: func(_ int, _ *http.Request, body string) (int, string, []byte) {
		form, _ := url.ParseQuery(body)
		return 400, "application/json", []byte(`{"error":"invalid_grant","error_description":"Invalid JWT ` + form.Get("assertion") + `"}`)
	}}
	if err := ask(vertexClient(t, si, "gemini-2.5-pro", nil)); err == nil || !strings.Contains(err.Error(), "invalid_grant Invalid JWT [key]") {
		t.Errorf("refused sign-in: %v", err)
	}
	// A withdrawn token is not used again.
	signIns := 0
	si = &cloudStandIn{t: t}
	si.answer = func(_ int, r *http.Request, body string) (int, string, []byte) {
		if r.URL.String() == googleTokenURL {
			signIns++
			return 200, "application/json", googleSignIn(t, r, body)
		}
		return 401, "application/json", []byte(`{"error":{"message":"bad token ` + testGoogleToken + `"}}`)
	}
	c := vertexClient(t, si, "gemini-2.5-pro", nil)
	for range 2 {
		if err := ask(c); err == nil || !strings.Contains(err.Error(), "bad token [key]") {
			t.Errorf("refused call: %v", err)
		}
	}
	if signIns != 2 {
		t.Errorf("%d sign-ins, want a new one after the refusal", signIns)
	}
	// Nothing is sent where Google's hosts are not.
	for _, bad := range []func(*aiClient){
		func(c *aiClient) { c.region = "evil.example/" },
		func(c *aiClient) { c.project = "a/b" },
		func(c *aiClient) { c.model = "../x" },
	} {
		si := &cloudStandIn{t: t}
		c := vertexClient(t, si, "gemini-2.5-pro", nil)
		bad(c)
		if err := ask(c); err == nil || len(si.reqs) != 0 {
			t.Errorf("%v, %d requests", err, len(si.reqs))
		}
	}
	for loc, host := range map[string]string{"global": "aiplatform.googleapis.com", "eu": "aiplatform.eu.rep.googleapis.com", "us-central1": "us-central1-aiplatform.googleapis.com"} {
		if got := vertexHost(loc); got != "https://"+host || !vertexLocation.MatchString(loc) {
			t.Errorf("%s: %s", loc, got)
		}
	}
}

// Saving the two through the API: what is refused, that what is stored is
// sealed and not returned, and that a kept key still reaches its provider.
func TestCloudAIConnectionsThroughTheAPI(t *testing.T) {
	f := newMCPFixture(t)
	key, _ := vault.GenerateKey()
	v, err := vault.New(f.st, key)
	if err != nil {
		t.Fatal(err)
	}
	f.s.vault = v
	admin := auth.WithUser(f.ctx, f.user(auth.PermSettingsManage))
	save := func(method, id string, body map[string]any) (aiConnectionView, int, string) {
		t.Helper()
		raw, _ := json.Marshal(body)
		path := "/api/ai/connections"
		if id != "" {
			path += "/" + id
		}
		rec := httptest.NewRecorder()
		f.s.routeLog.ServeMux.ServeHTTP(rec, httptest.NewRequestWithContext(admin, method, path, bytes.NewReader(raw)))
		for _, s := range []string{testAWS.SecretAccessKey, testAWS.SessionToken, testAWS.AccessKeyID, "PRIVATE KEY", "gserviceaccount"} {
			if strings.Contains(rec.Body.String(), s) {
				t.Errorf("the answer gives away a credential: %s", rec.Body)
			}
		}
		var out aiConnectionView
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out.ID != "" {
			t.Cleanup(func() { _, _ = f.st.DeleteAIConnection(context.Background(), out.ID) })
		}
		return out, rec.Code, rec.Body.String()
	}
	with := func(base map[string]any, change map[string]any) map[string]any {
		out := maps.Clone(base)
		maps.Copy(out, change)
		return out
	}
	aws := map[string]any{"name": "Bedrock", "provider": "bedrock", "region": "us-east-1", "model": "anthropic.claude-sonnet-4-5-20250929-v1:0",
		"access_key_id": testAWS.AccessKeyID, "api_key": testAWS.SecretAccessKey, "session_token": testAWS.SessionToken}
	google := map[string]any{"name": "Vertex", "provider": "vertex", "region": "global", "model": "gemini-2.5-pro", "api_key": testGoogleKey(nil)}
	for name, body := range map[string]map[string]any{
		"no region":                  with(aws, map[string]any{"region": ""}),
		"a host as region":           with(aws, map[string]any{"region": "us-east-1.evil.example"}),
		"a base URL":                 with(aws, map[string]any{"base_url": "https://evil.example"}),
		"no access key ID":           with(aws, map[string]any{"access_key_id": ""}),
		"no secret":                  with(aws, map[string]any{"api_key": ""}),
		"no key at all":              with(aws, map[string]any{"api_key": "", "access_key_id": "", "session_token": ""}),
		"a model with a query":       with(aws, map[string]any{"model": "x?y"}),
		"a location as path":         with(google, map[string]any{"region": "global/x"}),
		"a Google base URL":          with(google, map[string]any{"base_url": "https://evil.example"}),
		"a foreign token address":    with(google, map[string]any{"api_key": testGoogleKey(map[string]any{"token_uri": "https://evil.example/token"})}),
		"an API key":                 with(google, map[string]any{"api_key": "AIza-something"}),
		"its own identity and a key": with(aws, map[string]any{"server_identity": true}),
		"an identity elsewhere":      {"name": "x", "provider": "anthropic", "model": "m", "server_identity": true},
		"an identity, no project":    {"name": "x", "provider": "vertex", "region": "global", "model": "gemini-2.5-pro", "server_identity": true},
		"a model as path":            with(google, map[string]any{"model": "meta/../google/x"}),
		"a project as path":          with(google, map[string]any{"project": "a/b/c"}),
	} {
		if _, status, answer := save("POST", "", body); status != 400 {
			t.Errorf("%s: %d %s", name, status, answer)
		}
	}
	a, status, answer := save("POST", "", aws)
	if status != 200 || a.Region != "us-east-1" || !a.KeySet || a.SelfHosted {
		t.Fatalf("Bedrock: %d %s", status, answer)
	}
	g, status, answer := save("POST", "", google)
	if status != 200 || g.Project != "example-project" || g.Region != "global" {
		t.Fatalf("Vertex AI: %d %s", status, answer)
	}
	// Changing the rest keeps the key; changing the provider does not.
	if a2, status, answer := save("PUT", a.ID, map[string]any{"name": "Bedrock", "provider": "bedrock", "region": "eu-west-1", "model": "amazon.nova-pro-v1:0"}); status != 200 || a2.Region != "eu-west-1" {
		t.Errorf("another region: %d %s", status, answer)
	}
	if _, status, _ := save("PUT", a.ID, map[string]any{"name": "x", "provider": "openai_compatible", "base_url": "https://evil.example/v1", "model": "m"}); status != 400 {
		t.Errorf("another provider with the stored key: %d", status)
	}
	stored, err := f.st.GetAIConnection(f.ctx, a.ID)
	if err != nil || !strings.HasPrefix(stored.APIKey, "vault:") {
		t.Fatalf("stored %+v, %v", stored, err)
	}
	c, err := f.s.aiClientFor(f.ctx, *stored)
	if err != nil || c.aws == nil || *c.aws != testAWS || c.apiKey != "" || c.region != "eu-west-1" {
		t.Errorf("client %+v, %v", c, err)
	}
	stored, _ = f.st.GetAIConnection(f.ctx, g.ID)
	c, err = f.s.aiClientFor(f.ctx, *stored)
	if err != nil || c.google == nil || c.google.key == nil || c.apiKey != "" || c.project != "example-project" {
		t.Errorf("client %+v, %v", c, err)
	}

	// With the server's own identity no key stays behind.
	f.s.cloudIdentity.getenv = func(k string) string {
		return map[string]string{"AWS_ACCESS_KEY_ID": testAWS.AccessKeyID, "AWS_SECRET_ACCESS_KEY": testAWS.SecretAccessKey, "AWS_SESSION_TOKEN": testAWS.SessionToken}[k]
	}
	own, status, answer := save("PUT", a.ID, map[string]any{"name": "Bedrock", "provider": "bedrock", "region": "eu-west-1", "model": "amazon.nova-pro-v1:0", "server_identity": true})
	if status != 200 || own.KeySet || !own.ServerIdentity {
		t.Fatalf("its own identity: %d %s", status, answer)
	}
	stored, _ = f.st.GetAIConnection(f.ctx, a.ID)
	if c, err = f.s.aiClientFor(f.ctx, *stored); err != nil || stored.APIKey != "" || *c.aws != testAWS || len(c.secrets) != 3 {
		t.Errorf("stored %+v, client %+v, %v", stored, c, err)
	}
	if _, status, _ := save("PUT", a.ID, map[string]any{"name": "Bedrock", "provider": "bedrock", "region": "eu-west-1", "model": "amazon.nova-pro-v1:0", "server_identity": false}); status != 400 {
		t.Errorf("back to a key without one: %d", status)
	}
}
