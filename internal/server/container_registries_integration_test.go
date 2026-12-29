package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestRegistryHost(t *testing.T) {
	for in, want := range map[string]string{
		"ghcr.io": "ghcr.io", " https://Registry.Example.com:5000/ ": "registry.example.com:5000", "index.docker.io": "docker.io",
		"docker.io": "docker.io", "localhost:5000": "localhost:5000",
		"myregistry": "", "": "", "http://ghcr.io": "", "ghcr.io/team": "", "user@ghcr.io": "", "ghcr.io:x": "", "ghcr.io?a": "",
	} {
		if got, ok := registryHost(in); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v, want %q", in, got, ok, want)
		}
	}
}

func TestRegistrySignInHost(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"", "r.example.com"}: "", {"r.example.com", "r.example.com"}: "", {"r.example.com:443", "r.example.com"}: "",
		{" https://GitLab.example.com/", "r.example.com"}: "gitlab.example.com", {"gitlab:8443", "r.example.com"}: "gitlab:8443",
		{"auth.docker.io", "docker.io"}: "", {"evil.example.com", "docker.io"}: "error",
		{"http://gitlab.example.com", "r.example.com"}: "error", {"gitlab.example.com/jwt", "r.example.com"}: "error", {"a@b", "r.example.com"}: "error",
	} {
		got, err := registrySignInHost(in[0], in[1])
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

// A private registry, from saving its login to what the console shows.
func TestContainerRegistryLogins(t *testing.T) {
	f := newMCPFixture(t)
	var logs strings.Builder
	f.s.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	v, err := vault.New(f.st, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	f.s.vault = v
	const secret = "s3cret-token"
	latest, running := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "reader" || p != secret {
			w.Header().Set("WWW-Authenticate", `Basic realm="r"`)
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Docker-Content-Digest", latest)
		w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
	}))
	defer reg.Close()
	f.s.registries.client = func(map[string]bool) *http.Client { return reg.Client() }
	host := strings.TrimPrefix(reg.URL, "https://")

	do := func(u *store.User, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.SetPathValue("host", strings.TrimPrefix(path, "/api/containers/registries/"))
		pattern := method + " /api/containers/registries"
		if method == "DELETE" {
			pattern += "/{host}"
		}
		for _, e := range f.s.routeLog.entries {
			if e.Pattern == pattern {
				w := httptest.NewRecorder()
				e.Handler.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), u)))
				return w
			}
		}
		t.Fatal("no route " + pattern)
		return nil
	}
	admin := f.user(auth.PermFleetRead, auth.PermSettingsManage, auth.PermIntegrationsManage)
	const path = "/api/containers/registries"
	body := `{"host":"` + host + `","username":"reader","secret":"` + secret + `"}`
	if w := do(f.requester, "POST", path, body); w.Code != 403 {
		t.Errorf("without settings.manage: %d", w.Code)
	}
	if w := do(f.user(auth.PermSettingsManage), "POST", path, body); w.Code != 403 {
		t.Errorf("without integrations.manage: %d", w.Code)
	}
	for _, bad := range []string{`{"host":"x","username":"a","secret":"b"}`, `{"host":"ghcr.io","username":"","secret":"b"}`, `{"host":"ghcr.io","username":"a","secret":""}`, `{"host":"ghcr.io","username":"a:b","secret":"c"}`} {
		if w := do(admin, "POST", path, bad); w.Code != 400 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}

	snapshot := func(update string) {
		t.Helper()
		data, _ := json.Marshal([]proto.ContainerInfo{
			{ID: "1", Name: "app", Image: host + "/team/app:latest", ImageDigest: running, Update: update, UpdateDetail: "needs a login"},
			{ID: "2", Name: "same", Image: host + "/team/app:latest", ImageDigest: running, ImageDigests: []string{running, latest}, Update: update},
			{ID: "3", Name: "local", Image: host + "/team/built:1", Update: proto.ContainerNotChecked},
		})
		if err := f.s.recordSnapshot(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorContainers, Timestamp: time.Now(),
			Data: f.s.concludeContainers(data)}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	updates := func() map[string]string {
		t.Helper()
		resp, err := f.s.listContainers(f.ctx, containerFilter{AgentID: f.agent})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, c := range resp.Containers {
			out[c.Name] = c.Update
		}
		return out
	}
	snapshot(proto.ContainerCheckFailed)
	w := do(admin, "POST", path, body)
	if w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	seen := w.Body.String()
	if err := f.s.checkContainerRegistries(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := updates(); got["app"] != proto.ContainerUpdateAvailable || got["same"] != proto.ContainerUpToDate || got["local"] != proto.ContainerNotChecked {
		t.Errorf("with a login: %v", got)
	}
	// What groups match on is what is shown.
	snapshot(proto.ContainerCheckFailed)
	rec, err := f.st.GetSensorData(f.ctx, f.agent, string(proto.SensorContainers))
	if err != nil || !strings.Contains(string(rec.Data), proto.ContainerUpdateAvailable) {
		t.Errorf("stored without the server's answer: %v", err)
	}
	w = do(admin, "GET", path, "")
	seen += w.Body.String()
	var list containerRegistriesResponse
	if json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Registries) != 1 || list.Registries[0].Images != 1 || list.Registries[0].CheckedAt == nil || list.Registries[0].Error != "" {
		t.Errorf("list: %s", w.Body)
	}

	// Sealed for its host: under another host's name it does not open.
	rows, _ := f.st.ListContainerRegistries(f.ctx)
	if strings.Contains(string(rows[0].SecretCipher), secret) {
		t.Error("stored in the clear")
	}
	if _, _, err := v.Open(rows[0].SecretCipher, vault.ContainerRegistryAAD("evil.example.com", "")); err == nil {
		t.Error("the secret opens for another host")
	}

	// A second host is part of what it is sealed for, and changing it takes
	// the secret again.
	if w := do(admin, "POST", path, `{"host":"`+host+`","sign_in_host":"gitlab.example.com","username":"reader"}`); w.Code != 400 {
		t.Errorf("changed the sign-in host without the secret: %d", w.Code)
	}
	if rows, _ := f.st.ListContainerRegistries(f.ctx); rows[0].SignInHost != "" {
		t.Error("the refused change was stored")
	}
	seen += do(admin, "POST", path, `{"host":"`+host+`","sign_in_host":" https://GitLab.example.com/ ","username":"reader","secret":"`+secret+`"}`).Body.String()
	rows, _ = f.st.ListContainerRegistries(f.ctx)
	if rows[0].SignInHost != "gitlab.example.com" {
		t.Errorf("sign-in host %q", rows[0].SignInHost)
	}
	if _, err := f.s.registryChecker(rows[0], nil); err != nil {
		t.Error(err)
	}
	for _, tampered := range []string{"", "evil.example.com"} {
		l := rows[0]
		l.SignInHost = tampered
		if _, err := f.s.registryChecker(l, nil); err == nil {
			t.Errorf("the secret opens with sign-in host %q", tampered)
		}
	}

	// A wrong login is said to be that, and does not undo an agent's answer.
	seen += do(admin, "POST", path, `{"host":"`+host+`","username":"reader","secret":"wr0ng-token"}`).Body.String()
	snapshotFailed := func() string {
		if err := f.s.checkContainerRegistries(f.ctx); err != nil {
			t.Fatal(err)
		}
		w := do(admin, "GET", path, "")
		seen += w.Body.String()
		return w.Body.String()
	}
	if got := snapshotFailed(); !strings.Contains(got, `"error"`) {
		t.Errorf("a refused login is not shown: %s", got)
	}
	data, _ := json.Marshal([]proto.ContainerInfo{{Name: "app", Image: host + "/team/app:latest", ImageDigest: running, Update: proto.ContainerUpToDate}})
	if out := string(f.s.concludeContainers(data)); !strings.Contains(out, proto.ContainerUpToDate) {
		t.Errorf("a failed check replaced an answer: %s", out)
	}

	if w := do(admin, "DELETE", path+"/"+host, ""); w.Code != 204 {
		t.Errorf("delete: %d %s", w.Code, w.Body)
	}
	if w := do(admin, "DELETE", path+"/"+host, ""); w.Code != 404 {
		t.Errorf("delete twice: %d", w.Code)
	}
	if f.s.registries.checker(host) != nil {
		t.Error("a deleted login is still in use")
	}
	events, err := f.st.ListAuditEvents(f.ctx, "", "", "", 200)
	if err != nil {
		t.Fatal(err)
	}
	audits, _ := json.Marshal(events)
	for name, text := range map[string]string{"an API answer": seen, "the log": logs.String(), "the audit log": string(audits)} {
		if strings.Contains(text, secret) || strings.Contains(text, "wr0ng-token") {
			t.Errorf("the secret is in %s", name)
		}
	}
}

// Without the allowlist the server does not connect to an internal registry,
// and says what to do.
func TestContainerRegistryInternalAddress(t *testing.T) {
	f := newMCPFixture(t)
	v, _ := vault.New(f.st, []byte(strings.Repeat("k", 32)))
	f.s.vault = v
	sealed, _ := v.Seal("x", vault.ContainerRegistryAAD("127.0.0.1:1", ""))
	l, err := f.st.SaveContainerRegistry(f.ctx, store.ContainerRegistry{Host: "127.0.0.1:1", Username: "u", SecretCipher: sealed})
	if err != nil {
		t.Fatal(err)
	}
	defer f.st.DeleteContainerRegistry(f.ctx, l.Host)
	data, _ := json.Marshal([]proto.ContainerInfo{{Name: "app", Image: "127.0.0.1:1/a/b:latest", ImageDigest: "sha256:" + strings.Repeat("b", 64)}})
	if err := f.s.recordSnapshot(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorContainers, Timestamp: time.Now(), Data: data}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.checkContainerRegistries(f.ctx); err != nil {
		t.Fatal(err)
	}
	rows, _ := f.st.ListContainerRegistries(f.ctx)
	if len(rows) != 1 || !strings.Contains(rows[0].Error, "Network Allowlists") {
		t.Errorf("%+v", rows)
	}
}
