package server

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCompressJSON(t *testing.T) {
	big, _ := json.Marshal(map[string]string{"rows": strings.Repeat("endpoint ", 20_000)})
	serve := func(status int, contentType, encoding string, body []byte) http.Handler {
		return compressJSON(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			if encoding != "" {
				w.Header().Set("Content-Encoding", encoding)
			}
			if status != 0 {
				w.WriteHeader(status)
			}
			_, _ = w.Write(body)
		}))
	}
	const js = "application/json"
	for name, c := range map[string]struct {
		h      http.Handler
		accept string
		status int
		gz     bool
	}{
		"browser":               {serve(0, js, "", big), "gzip, deflate, br, zstd", 200, true},
		"explicit 200":          {serve(200, js, "", big), "GZIP;q=0.5", 200, true},
		"client takes no gzip":  {serve(0, js, "", big), "", 200, false},
		"client refuses gzip":   {serve(0, js, "", big), "br, gzip;q=0", 200, false},
		"nonsense weight":       {serve(0, js, "", big), "gzip;q=x", 200, false},
		"small":                 {serve(0, js, "", []byte(`{}`)), "gzip", 200, false},
		"an error":              {serve(502, js, "", big), "gzip", 502, false},
		"a CSV download":        {serve(0, "text/csv; charset=utf-8", "", big), "gzip", 200, false},
		"already encoded":       {serve(0, js, "br", big), "gzip", 200, false},
		"no body, other status": {compressJSON(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })), "gzip", 204, false},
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
			if got, err := io.ReadAll(z); err != nil || string(got) != string(big) {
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
