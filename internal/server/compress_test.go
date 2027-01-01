package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestCompressJSON(t *testing.T) {
	big, _ := json.Marshal(map[string]string{"rows": strings.Repeat("endpoint ", 20_000)})
	serve := func(status int, encoding string, v any) http.Handler {
		return compressJSON(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if encoding != "" {
				w.Header().Set("Content-Encoding", encoding)
			}
			if status != 0 {
				w.WriteHeader(status)
			}
			writeJSONResponse(w, v)
		}))
	}
	rows := json.RawMessage(big)
	for name, c := range map[string]struct {
		h      http.Handler
		accept string
		status int
		gz     bool
	}{
		"browser":              {serve(0, "", rows), "gzip, deflate, br, zstd", 200, true},
		"weighted":             {serve(0, "", rows), "GZIP;q=0.5", 200, true},
		"client takes no gzip": {serve(0, "", rows), "", 200, false},
		"client refuses gzip":  {serve(0, "", rows), "br, gzip;q=0", 200, false},
		"nonsense weight":      {serve(0, "", rows), "gzip;q=x", 200, false},
		"small":                {serve(0, "", struct{}{}), "gzip", 200, false},
		"headers already sent": {serve(502, "", rows), "gzip", 502, false},
		"already encoded":      {serve(0, "br", rows), "gzip", 200, false},
		"an error": {compressJSON(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, string(big), 500)
		})), "gzip", 500, false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(c.h)
			defer srv.Close()
			req, _ := http.NewRequest("GET", srv.URL, nil)
			req.Header.Set("Accept-Encoding", c.accept) // set by hand, so the client does not unpack
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != c.status || (resp.Header.Get("Content-Encoding") == "gzip") != c.gz || resp.Header.Get("Vary") != "Accept-Encoding" {
				t.Fatalf("status %d, headers %v", resp.StatusCode, resp.Header)
			}
			if !c.gz {
				return
			}
			if len(raw) > len(big)/5 {
				t.Errorf("%d bytes sent for %d", len(raw), len(big))
			}
			z, err := gzip.NewReader(strings.NewReader(string(raw)))
			if err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(z); err != nil || strings.TrimSpace(string(got)) != string(big) {
				t.Errorf("unpacked to %d bytes, %v", len(got), err)
			}
		})
	}
}

// Every named route exists, and none is a stream or a download.
func TestCompressedRoutesAreRegisteredLists(t *testing.T) {
	s := &Server{}
	s.routes()
	known := map[string]bool{}
	for _, e := range s.routeLog.entries {
		known[e.Pattern] = true
	}
	for p := range compressedRoutes {
		if !known[p] || strings.Contains(p, "stream") || strings.Contains(p, "download") || strings.Contains(p, "{") {
			t.Errorf("%s should not be here", p)
		}
	}
}

// The endpoint list is encoded once for the page and the live feed, and not
// by writeJSONResponse.
func TestTheEndpointListIsCompressed(t *testing.T) {
	src, err := os.ReadFile("httpapi.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(src), "func (s *Server) handleListAgents(")
	body, _, _ = strings.Cut(body, "\n}\n")
	if !strings.Contains(body, "compressed(w, payload)") {
		t.Error("handleListAgents writes its list as it is")
	}
}
