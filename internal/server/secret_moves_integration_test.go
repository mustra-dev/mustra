package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/scim"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestSameServer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"https://a.example", "https://A.example.:443/other?x=1", true}, {"", "", true}, {"https://a.example/x", " https://a.example/y ", true},
		{"https://a.example", "http://a.example", false}, {"https://a.example", "https://a.example:8443", false}, {"https://a.example", "https://b.example", false},
		{"https://a.example", "https://a.example@b.example", false}, {"", "https://a.example", false}, {"https://a.example", "", false}, {"https://a.example", "https://%zz", false},
	} {
		if got := sameServer(c.a, c.b); got != c.want {
			t.Errorf("%q and %q: %v", c.a, c.b, got)
		}
	}
}

// noStreams stands in for the broker, which the settings answer asks.
type noStreams struct{ jetstream.JetStream }

func (noStreams) Stream(context.Context, string) (jetstream.Stream, error) {
	return nil, errors.New("no broker")
}

// A stored credential does not follow an address somebody changed.
func TestAStoredSecretDoesNotFollowANewAddress(t *testing.T) {
	f := newLeftOutFixture(t)
	f.s.js, f.s.scim = noStreams{}, &scim.Server{}
	save := func(what, method, path, body string, want int) {
		t.Helper()
		rec := f.call(f.root, method, path, body)
		if rec.Code != want || (want == 400 && !strings.Contains(rec.Body.String(), "again")) {
			t.Errorf("%s: %d %s, want %d", what, rec.Code, rec.Body, want)
		}
	}
	keepSettings := func(keys ...string) {
		before, err := f.st.GetAllSettings(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			for _, k := range keys {
				_ = f.st.SetSetting(context.Background(), k, before[k], "test")
			}
		})
	}
	keepSettings(settingTelemetry, settingTelemetryRemoteWriteSecret, settingFleetURL, settingFleetToken)

	tel := func(fields string) string { return `{"remote_write":{` + fields + `}}` }
	save("remote_write", "PUT", "/api/telemetry", tel(`"url":"https://prom.example/w","username":"u","secret":"s3cret"`), 200)
	save("remote_write, another path", "PUT", "/api/telemetry", tel(`"url":"https://prom.example/w2"`), 200)
	save("remote_write, moved", "PUT", "/api/telemetry", tel(`"url":"https://evil.example/w"`), 400)
	save("remote_write, without TLS", "PUT", "/api/telemetry", tel(`"url":"http://prom.example/w"`), 400)
	save("remote_write, address removed", "PUT", "/api/telemetry", tel(`"url":""`), 200)
	save("remote_write, moved in two steps", "PUT", "/api/telemetry", tel(`"url":"https://evil.example/w"`), 400)
	save("remote_write, with the password", "PUT", "/api/telemetry", tel(`"url":"https://new.example/w","secret":"s3cret"`), 200)
	save("remote_write, password removed", "PUT", "/api/telemetry", tel(`"url":"https://other.example/w","clear_secret":true`), 200)

	fleet := func(body string, want int) {
		t.Helper()
		save("Fleet "+body, "POST", "/api/admin/settings", body, want)
	}
	fleet(`{"fleet_url":"https://fleet.example","fleet_token":"tok"}`, 200)
	fleet(`{"fleet_url":"https://fleet.example/"}`, 200)
	fleet(`{"fleet_url":"https://evil.example"}`, 400)
	fleet(`{"fleet_macos_major":true}`, 200)
	fleet(`{"fleet_url":"https://new.example","fleet_token":"tok"}`, 200)
	fleet(`{"fleet_url":"","fleet_token":"","fleet_macos_major":false}`, 200)

	integration := func(kind, host, secret string) string {
		return `{"name":"i ` + f.tag + `","kind":"` + kind + `","enabled":false,"config":{"url":"https://` + host + `"}` + secret + `}`
	}
	for _, c := range []struct {
		kind string
		want int
	}{{"splunk_hec", 400}, {"loki", 400}, {"servicenow", 400}, {"webhook", 200}} {
		in := store.Integration{ID: idgen.New("int-"), Name: "i " + f.tag, Kind: c.kind, Config: map[string]string{"url": "https://a.example"}, Events: []string{"alert"}, MinSeverity: "warning"}
		sealed := "vault:x"
		if err := f.st.SaveIntegration(f.ctx, in, &sealed); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteIntegration(context.Background(), in.ID) })
		path := "/api/admin/integrations/" + in.ID
		save(c.kind+", same host", "PUT", path, integration(c.kind, "a.example/x", ""), 200)
		save(c.kind+", moved", "PUT", path, integration(c.kind, "evil.example", ""), c.want)
		save(c.kind+", with the secret", "PUT", path, integration(c.kind, "b.example", `,"secret":"u:p"`), 200)
		save(c.kind+", as another kind", "PUT", path, integration("loki", "evil.example", ""), 400)
	}

	exp := func(target, headers string) string {
		return `{"name":"e ` + f.tag + `","source":"deployments","format":"json","destination":"webhook","target":"https://` + target + `","enabled":false` + headers + `}`
	}
	id := f.create("/api/connect/exports", exp("a.example/x", `,"headers":{"Authorization":"Bearer t"}`))
	t.Cleanup(func() { _ = f.st.DeleteExportConfig(context.Background(), id) })
	save("export, same host", "PUT", "/api/connect/exports/"+id, exp("a.example/y", ""), 200)
	save("export, moved", "PUT", "/api/connect/exports/"+id, exp("evil.example", ""), 400)
	save("export, headers removed", "PUT", "/api/connect/exports/"+id, exp("b.example", `,"headers":{}`), 200)
	save("export without headers, moved", "PUT", "/api/connect/exports/"+id, exp("c.example", ""), 200)

	c := store.AppCredConnection{ID: idgen.New("acc-"), Kind: "okta", Name: "c " + f.tag, Config: map[string]string{"url": "https://a.example"}, Secret: "vault:x"}
	if err := f.st.SaveAppCredConnection(f.ctx, c); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteAppCredConnection(context.Background(), c.ID) })
	save("identity provider connection, moved", "PUT", "/api/certificates/apps/connections/"+c.ID, `{"config":{"url":"https://evil.example"}}`, 400)
	if now, err := f.st.GetAppCredConnection(f.ctx, c.ID); err != nil || now.Config["url"] != "https://a.example" {
		t.Errorf("connection: %+v %v", now, err)
	}
}

// The audit log is read by every role and forwarded to syslog; a webhook's
// address, and one with a password in it, is a credential.
func TestTheAuditLogHoldsNoDeliveryAddress(t *testing.T) {
	f := newLeftOutFixture(t)
	before, _ := f.st.GetSetting(f.ctx, settingTelemetry)
	t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), settingTelemetry, before, "test") })
	const secret = "hunt1490token"
	rec := f.call(f.root, "PUT", "/api/telemetry", `{"remote_write":{"url":"https://u:`+secret+`@prom.example/w/`+secret+`","clear_secret":true}}`)
	if rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	rec = f.call(f.root, "POST", "/api/reports", `{"name":"r `+f.tag+`","sections":[{"title":"x","source":"patches"}],"schedule_kind":"none","destination":"webhook","target":"https://hooks.example/services/`+secret+`","enabled":false}`)
	if rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	var out saveReportResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Report == nil {
		t.Fatal(rec.Body, err)
	}
	t.Cleanup(func() { _ = f.st.DeleteReport(context.Background(), out.Report.ID) })
	f.call(f.root, "POST", "/api/reports/"+out.Report.ID+"/run?deliver=true", "")
	events, err := f.st.ListAuditEvents(f.ctx, "", "root", "", 200)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), secret) {
			t.Errorf("%s: %s", e.Action, raw)
		}
		if strings.Contains(string(raw), f.tag) || e.Action == "telemetry.settings" {
			seen[e.Action] = true
		}
	}
	for _, a := range []string{"telemetry.settings", "report.create"} {
		if !seen[a] {
			t.Errorf("no %s entry: %v", a, seen)
		}
	}
}

func TestAClientSecretStaysWithItsIssuer(t *testing.T) {
	f := newLeftOutFixture(t)
	idp := "idp-" + f.tag
	if _, err := f.st.UpsertOIDCProvider(f.ctx, store.OIDCProviderRow{ID: idp, Label: "Test", Kind: "generic", IssuerURL: "https://a.invalid/one",
		ClientID: "c", ClientSecret: "stored", RedirectURL: "https://m.invalid/cb"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteOIDCProvider(context.Background(), idp) })
	for _, c := range []struct {
		body string
		want int
	}{
		{`{"issuer_url":"https://b.invalid/one"}`, http.StatusBadRequest},
		{`{"issuer_url":"https://a.invalid/two"}`, http.StatusBadRequest},
		{`{"label":"Renamed"}`, http.StatusOK},
		{`{"issuer_url":"https://a.invalid/one/"}`, http.StatusOK},
		{`{"issuer_url":"https://b.invalid/one","client_secret":"other"}`, http.StatusOK},
	} {
		if rec := f.call(f.root, "PUT", "/api/admin/oidc-providers/"+idp, c.body); rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", c.body, rec.Code, rec.Body, c.want)
		}
	}
}
