package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

var hunt1320Admin = &store.User{ID: "usr-root", Username: "root", Active: true, IsAdmin: true}

func answerOf(t *testing.T, h http.HandlerFunc, r *http.Request) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	h(w, r)
	var out map[string]any
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%s: %d %s", r.URL, w.Code, w.Body)
	}
	return out
}

// A list that stops at a limit answers with how many there are, so the page
// can say that it does not show them all.
func TestCappedListsCountPastTheirCap(t *testing.T) {
	f := newMCPFixture(t)
	db := f.sql(t)
	mark := idgen.New("cap-")
	t.Cleanup(func() {
		for _, table := range []string{"question_history", "provisioning_installs", "playbook_runs", "report_runs"} {
			_, _ = db.Exec(context.Background(), `DELETE FROM `+table+` WHERE id LIKE $1`, mark+"%")
		}
	})
	for _, c := range []struct {
		name, list, total string
		h                 http.HandlerFunc
		insert            string
	}{
		{"query history", "history", "total", f.s.handleQuestionHistory,
			`INSERT INTO question_history (id, text, asked_by) SELECT $1 || g, 'get os', 'me' FROM generate_series(1, 230) g`},
		{"installs", "installs", "total", f.s.handleListProvisioningInstalls,
			`INSERT INTO provisioning_installs (id, machine_id, mac, hostname, image_id, image_name, family, answer_token_hash, status_token_hash, answer_expires_at, status_expires_at)
			 SELECT $1 || g, 'm', 'm', 'h', 'i', 'i', 'ubuntu', $1 || 'a' || g, $1 || 's' || g, now(), now() FROM generate_series(1, 230) g`},
		{"playbook runs", "runs", "runs_total", f.s.handleListPlaybooks,
			`INSERT INTO playbook_runs (id, name) SELECT $1 || g, 'n' FROM generate_series(1, 230) g`},
		{"report renderings", "runs", "runs_total", f.s.handleListReports,
			`INSERT INTO report_runs (id, name, generated_at) SELECT $1 || g, 'n', now() FROM generate_series(1, 230) g`},
	} {
		before, _ := answerOf(t, c.h, httptest.NewRequest("GET", "/", nil))[c.total].(float64)
		if _, err := db.Exec(f.ctx, c.insert, mark); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := answerOf(t, c.h, httptest.NewRequest("GET", "/", nil))
		if listed := len(got[c.list].([]any)); listed >= 230 || got[c.total] != before+230 {
			t.Errorf("%s: %d listed, %s %v, want %v", c.name, listed, c.total, got[c.total], before+230)
		}
	}
}

// Every report keeps 30 renderings of its own. One that runs often must not
// push another's off the page.
func TestRenderingsOfAllReportsAreListed(t *testing.T) {
	f := newMCPFixture(t)
	db := f.sql(t)
	mark := idgen.New("rpt-")
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `DELETE FROM report_runs WHERE id LIKE $1`, mark+"%")
	})
	if _, err := db.Exec(f.ctx, `INSERT INTO report_runs (id, name, generated_at)
		SELECT $1 || '-' || g, CASE g WHEN 0 THEN 'monthly' ELSE 'daily' END, now() + interval '1 hour' + g * interval '1 second' FROM generate_series(0, 30) g`, mark); err != nil {
		t.Fatal(err)
	}
	for _, r := range answerOf(t, f.s.handleListReports, httptest.NewRequest("GET", "/", nil))["runs"].([]any) {
		if r.(map[string]any)["id"] == mark+"-0" {
			return
		}
	}
	t.Error("30 renderings of the daily report hide the monthly one")
}

// "Run & send" is a run of the report like a scheduled one: when it last ran
// and how that went follow from it, also when the page was closed meanwhile.
// A preview sends nothing and changes neither.
func TestSendingAReportRecordsTheRun(t *testing.T) {
	f := newMCPFixture(t)
	status, leave := http.StatusOK, func() {}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		leave()
		w.WriteHeader(status)
		_, _ = w.Write([]byte("Bo\xeete pleine"))
	}))
	defer hook.Close()
	old, _ := f.st.GetSetting(f.ctx, settingWebhookAllowedHosts)
	if err := f.st.SetSetting(f.ctx, settingWebhookAllowedHosts, "127.0.0.1", "test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), settingWebhookAllowedHosts, old, "test") })
	rep := store.Report{ID: idgen.New("rep-"), Name: "sent by hand", Sections: []byte(`[{"id":"s","title":"t","source":"playbooks"}]`),
		Enabled: true, Destination: "webhook", Target: hook.URL}
	if err := f.st.UpsertReport(f.ctx, rep, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteReport(context.Background(), rep.ID) })
	run := func(query string) *store.Report {
		t.Helper()
		r, cancel := closing("POST", "", rep.ID, hunt1320Admin)
		defer cancel()
		r.URL.RawQuery = query
		leave = func() { cancel(); time.Sleep(50 * time.Millisecond) }
		w := httptest.NewRecorder()
		f.s.handleRunReport(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("run %q: %d %s", query, w.Code, w.Body)
		}
		got, err := f.st.GetReport(f.ctx, rep.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := run(""); got.LastRunAt != nil {
		t.Error("a preview counts as a run")
	}
	status = http.StatusInternalServerError
	if got := run("deliver=1"); got.LastRunAt == nil || !strings.Contains(got.LastError, "delivery failed") {
		t.Errorf("after a refused delivery: last run %v, error %q", got.LastRunAt, got.LastError)
	}
	status = http.StatusOK
	if got := run("deliver=1"); got.LastRunAt == nil || got.LastError != "" {
		t.Errorf("after a delivery: last run %v, error %q", got.LastRunAt, got.LastError)
	}
	runs, err := f.st.ListReportRuns(f.ctx, rep.ID, 10)
	if err != nil || len(runs) != 3 || !runs[0].Delivered {
		t.Errorf("renderings: %+v, %v", runs, err)
	}
}

// Boot files are large, so two of them upload side by side, and the image is
// edited while they do. Each change stays.
func TestUploadedBootFilesDoNotUndoOtherChanges(t *testing.T) {
	s, st := provisioningTestServer(t)
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", t.TempDir())
	ctx := context.Background()
	im, err := st.SaveProvisioningImage(ctx, store.ProvisioningImage{ID: idgen.New("pim-"), Name: "before", Family: "ubuntu", InstallSource: "http://mirror.example/a.iso"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.DeleteProvisioningImage(context.Background(), im.ID) })

	// upload sends a file whose last bytes wait for during.
	upload := func(role string, during func()) *httptest.ResponseRecorder {
		t.Helper()
		pr, pw := io.Pipe()
		mw := multipart.NewWriter(pw)
		go func() {
			_ = mw.WriteField("role", role)
			part, _ := mw.CreateFormFile("file", role)
			_, _ = part.Write(bytes.Repeat([]byte("x"), 64<<10))
			during()
			_ = mw.Close()
			_ = pw.Close()
		}()
		r := httptest.NewRequest("POST", "/", pr)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		r.SetPathValue("id", im.ID)
		w := httptest.NewRecorder()
		s.handleUploadProvisioningFile(w, r.WithContext(auth.WithUser(ctx, hunt1320Admin)))
		return w
	}
	w := upload("kernel", func() {
		if w := upload("initrd", func() {}); w.Code != http.StatusOK {
			t.Errorf("initrd: %d %s", w.Code, w.Body)
		}
		now, err := st.GetProvisioningImage(ctx, im.ID)
		if err != nil {
			t.Error(err)
			return
		}
		now.Name = "after"
		if _, err := st.SaveProvisioningImage(ctx, *now); err != nil {
			t.Error(err)
		}
	})
	if w.Code != http.StatusOK {
		t.Fatalf("kernel: %d %s", w.Code, w.Body)
	}
	got, err := st.GetProvisioningImage(ctx, im.ID)
	if err != nil || got.Assets["kernel"].FileID == "" || got.Assets["initrd"].FileID == "" || got.Name != "after" {
		t.Errorf("image after both uploads: %+v, %v", got, err)
	}

	// Deleted meanwhile, it stays deleted.
	w = upload("kernel", func() {
		if _, err := st.DeleteProvisioningImage(ctx, im.ID); err != nil {
			t.Error(err)
		}
	})
	if got, err := st.GetProvisioningImage(ctx, im.ID); err != nil || got != nil || w.Code != http.StatusNotFound {
		t.Errorf("upload to a deleted image: %d %s; the image is %+v (%v)", w.Code, w.Body, got, err)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Cloudflare lists a zone's origin certificates in pages.
func TestRevokingFindsAnOriginCertificateOnALaterPage(t *testing.T) {
	f := newMCPFixture(t)
	v, err := vault.New(f.st, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	f.s.vault = v
	sealed, err := f.s.sealSetting(settingCFToken, "token")
	if err != nil {
		t.Fatal(err)
	}
	old, _ := f.st.GetSetting(f.ctx, settingCFToken)
	if err := f.st.SetSetting(f.ctx, settingCFToken, sealed, "test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), settingCFToken, old, "test") })

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type origin struct {
		ID          string `json:"id"`
		Certificate string `json:"certificate"`
	}
	var all []origin
	for i := range 120 {
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(int64(1000 + i))}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, origin{ID: big.NewInt(int64(i)).String(), Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})
	}
	revoked := ""
	real := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = real })
	http.DefaultTransport = roundTripper(func(r *http.Request) (*http.Response, error) {
		var result any
		q := r.URL.Query()
		switch {
		case strings.HasSuffix(r.URL.Path, "/zones"):
			result = []map[string]string{{"id": "zone"}}
		case r.Method == "DELETE":
			revoked = r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		default:
			page, per := atoiOr(q.Get("page"), 1), min(atoiOr(q.Get("per_page"), 20), 50)
			from := min((page-1)*per, len(all))
			result = all[from:min(from+per, len(all))]
		}
		b, _ := json.Marshal(map[string]any{"success": true, "result": result})
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
	})
	issued := func(serial int64) store.CertIssuance {
		return store.CertIssuance{Names: []string{"www.example.com"}, Serial: big.NewInt(serial).Text(16)}
	}
	if _, err := f.s.revokeCloudflareOrigin(f.ctx, issued(1110)); err != nil || revoked != "110" {
		t.Errorf("revoked %q, %v", revoked, err)
	}
	if _, err := f.s.revokeCloudflareOrigin(f.ctx, issued(5)); err == nil || !strings.Contains(err.Error(), "no origin certificate") {
		t.Errorf("a serial Cloudflare does not have: %v", err)
	}
}

// Whoever stops the renewal of a certificate is on record, and stopping one
// that is not there is not a success.
func TestStoppingACertificateIsAudited(t *testing.T) {
	f := newMCPFixture(t)
	mc := store.ManagedCert{ID: idgen.New("mc-"), AgentID: f.agent, Name: idgen.New("web-"), Names: []string{"web.example.com"}, CertPath: "/etc/ssl/web.pem", CA: "private", RenewDays: 30, Approval: "auto"}
	if err := f.st.SaveManagedCert(f.ctx, mc); err != nil {
		t.Fatal(err)
	}
	stop := func() int {
		r, cancel := closing("DELETE", "", mc.ID, hunt1320Admin)
		defer cancel()
		w := httptest.NewRecorder()
		f.s.handleDeleteManagedCert(w, r)
		return w.Code
	}
	if code := stop(); code != http.StatusNoContent {
		t.Fatalf("stop: %d", code)
	}
	if code := stop(); code != http.StatusNotFound {
		t.Errorf("stop again: %d", code)
	}
	var n int
	if err := f.sql(t).QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE action = 'certs.unmanage' AND target = $1 AND actor = 'root' AND agent_id = $2`, mc.Name, f.agent).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d audit entries, %v", n, err)
	}
}
