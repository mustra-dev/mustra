package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebManifestIsValidJSONWithIcons(t *testing.T) {
	rec := httptest.NewRecorder()
	handleWebManifest(rec, httptest.NewRequest(http.MethodGet, "/manifest.webmanifest", nil))
	if ct := rec.Header().Get("Content-Type"); ct != "application/manifest+json" {
		t.Fatalf("content type %q", ct)
	}
	var m struct {
		StartURL string `json:"start_url"`
		Display  string `json:"display"`
		Icons    []struct {
			Src string `json:"src"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.StartURL != "/" || m.Display != "standalone" || len(m.Icons) == 0 {
		t.Fatalf("manifest %+v", m)
	}
	// Every icon it names is one the server actually embeds.
	for _, ic := range m.Icons {
		if _, err := staticFS.ReadFile(strings.TrimPrefix(ic.Src, "/")); err != nil {
			t.Errorf("icon %s: %v", ic.Src, err)
		}
	}
}

// The worker must never cache pages or API answers: only navigations
// (network, offline page on failure) and versioned /static/ assets are
// handled, and its cache name follows the asset version.
func TestServiceWorkerCachesOnlyVersionedAssets(t *testing.T) {
	rec := httptest.NewRecorder()
	handleServiceWorker(rec, httptest.NewRequest(http.MethodGet, "/sw.js", nil))
	js := rec.Body.String()
	if strings.Contains(js, "__VERSION__") || !strings.Contains(js, "mustra-static-"+assetVersion) {
		t.Fatal("worker is not stamped with the asset version")
	}
	if strings.Contains(js, "/api") && !strings.Contains(js, "/api above all, is left to the browser") {
		t.Fatal("worker mentions /api outside the comment that excludes it")
	}
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatal("worker must be revalidated so a deploy reaches it")
	}
}

func TestConsolePagesLinkTheManifestOnce(t *testing.T) {
	rec := httptest.NewRecorder()
	writeConsolePage(rec, []byte("<html><head><title>x</title></head><body></body></html>"))
	body := rec.Body.String()
	if strings.Count(body, `rel="manifest"`) != 1 || !strings.Contains(body, "</head>") {
		t.Fatalf("page: %s", body)
	}
	if got := addPWATags([]byte(body)); string(got) != body {
		t.Fatal("tags added twice")
	}
}

func TestOfflinePageIsServedWithTheConsoleCSP(t *testing.T) {
	rec := httptest.NewRecorder()
	offlinePageHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/offline", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("status %d, CSP %q", rec.Code, rec.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(rec.Body.String(), `<style nonce="`) {
		t.Fatal("offline page style is not nonced")
	}
}
