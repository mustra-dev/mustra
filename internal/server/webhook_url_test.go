package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// The path of a webhook is its password.
func TestWebhookErrorsKeepTheURLOut(t *testing.T) {
	const secret = "T000-very-secret"
	refused := httptest.NewServer(http.NotFoundHandler())
	host := strings.TrimPrefix(refused.URL, "http://")
	defer refused.Close()

	err := integrationPost(context.Background(), refused.URL+"/services/"+secret, []byte("{}"), nil)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("a refused integration: %v", err)
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	err = integrationPost(context.Background(), goneURL+"/services/"+secret, []byte("{}"), nil)
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), strings.TrimPrefix(goneURL, "http://")) {
		t.Errorf("an integration that is down: %v", err)
	}

	err = hostOnlyError(&url.Error{Op: "Post", URL: "https://" + host + "/x?token=" + secret, Err: context.DeadlineExceeded})
	if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), host) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("hostOnlyError = %v", err)
	}
}

func TestExportErrorsKeepTheURLOut(t *testing.T) {
	s, st := saveRouteServer(t)
	const secret = "T000-very-secret"
	refused := httptest.NewServer(http.NotFoundHandler())
	defer refused.Close()
	if err := st.SetSetting(context.Background(), settingWebhookAllowedHosts, "127.0.0.1", "t"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.SetSetting(context.Background(), settingWebhookAllowedHosts, "", "t") })
	err := s.deliverWebhook(context.Background(), store.ExportConfig{Target: refused.URL + "/api/webhooks/" + secret}, []byte("{}"), "application/json")
	if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "404") {
		t.Errorf("a refused export: %v", err)
	}
}
