package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestIntegrationDeliveryFormats(t *testing.T) {
	type got struct {
		path, auth, sig string
		body            map[string]any
	}
	var last got
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		last = got{path: r.URL.Path, auth: r.Header.Get("Authorization"), sig: r.Header.Get("X-Mustra-Signature")}
		_ = json.Unmarshal(raw, &last.body)
		if last.sig != "" {
			mac := hmac.New(sha256.New, []byte("s3cret"))
			mac.Write(raw)
			if last.sig != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
				t.Error("webhook signature does not match the body")
			}
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	s := &Server{logger: slog.Default()}
	ev := integrationEvent{Type: "alert", Time: time.Unix(1760000000, 0).UTC(), Severity: "warning", Title: "Certificate renewal failed: pi.hole", Body: "reload failed"}
	send := func(kind, secret string, cfg map[string]string) {
		t.Helper()
		if cfg == nil {
			cfg = map[string]string{}
		}
		cfg["url"] = srv.URL
		in := store.Integration{ID: "int-1", Kind: kind, Config: cfg}
		if secret != "" {
			in.Secret = "plain:" + secret
		}
		if err := s.deliverEvent(context.Background(), in, ev); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}

	send("webhook", "s3cret", nil)
	if last.sig == "" || last.body["title"] != ev.Title || last.body["type"] != "alert" {
		t.Errorf("webhook: %+v", last)
	}
	send("splunk_hec", "hec-token", map[string]string{"index": "mustra"})
	if last.path != "/services/collector/event" || last.auth != "Splunk hec-token" || last.body["sourcetype"] != "mustra:alert" || last.body["index"] != "mustra" {
		t.Errorf("splunk: %+v", last)
	}
	send("loki", "user:pass", nil)
	if last.path != "/loki/api/v1/push" || last.auth != "Basic "+base64.StdEncoding.EncodeToString([]byte("user:pass")) {
		t.Errorf("loki: %+v", last)
	}
	streams, _ := last.body["streams"].([]any)
	if len(streams) != 1 || !strings.Contains(asJSON(streams[0]), `"severity":"warning"`) {
		t.Errorf("loki stream: %v", last.body)
	}
	send("servicenow", "svc:pw", map[string]string{"assignment_group": "IT"})
	if last.path != "/api/now/table/incident" || !strings.HasPrefix(last.auth, "Basic ") || last.body["urgency"] != "2" ||
		!strings.Contains(last.body["short_description"].(string), "pi.hole") || last.body["assignment_group"] != "IT" {
		t.Errorf("servicenow: %+v", last)
	}
	send("teams", "", nil)
	if !strings.Contains(asJSON(last.body), "AdaptiveCard") {
		t.Errorf("teams: %v", last.body)
	}
	send("discord", "", nil)
	if !strings.Contains(last.body["content"].(string), "[WARNING]") {
		t.Errorf("discord: %v", last.body)
	}
}

func asJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// A POST that is redirected with 301 or 302 arrives as a GET without its body: whoever
// answers that with a page has not received the alert.
func TestARedirectedWebhookIsNotDelivered(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path+" "+string(raw))
		mu.Unlock()
		switch r.URL.Path {
		case "/301", "/302", "/303":
			w.Header().Set("Location", "/page?token=secret")
			w.WriteHeader(map[string]int{"/301": 301, "/302": 302, "/303": 303}[r.URL.Path])
		case "/308":
			w.Header().Set("Location", "/hook")
			w.WriteHeader(http.StatusPermanentRedirect)
		}
	}))
	defer srv.Close()
	for _, p := range []string{"/301", "/302"} {
		err := integrationPost(context.Background(), srv.URL+p, []byte("alert"), nil)
		if err == nil || !strings.Contains(err.Error(), "redirect") || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", p, err)
		}
	}
	if err := integrationPost(context.Background(), srv.URL+"/308", []byte("alert"), nil); err != nil {
		t.Errorf("a redirect that keeps the request: %v", err)
	}
	if err := integrationPost(context.Background(), srv.URL+"/303", []byte("alert"), nil); err != nil {
		t.Errorf("taken, with the answer elsewhere: %v", err)
	}
	if want := []string{"POST /301 alert", "POST /302 alert", "POST /308 alert", "POST /hook alert", "POST /303 alert", "GET /page "}; !slices.Equal(got, want) {
		t.Errorf("requests: %q", got)
	}
}
