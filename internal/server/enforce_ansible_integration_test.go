package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/mustra-dev/mustra/internal/ansiblebundle"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

func uploadAnsible(t *testing.T, s *Server, files map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var archive, body bytes.Buffer
	zw := zip.NewWriter(&archive)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	zw.Close()
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "site.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(archive.Bytes())
	form.Close()
	r := httptest.NewRequest("POST", "/api/enforce/ansible/files", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	w := httptest.NewRecorder()
	s.handleUploadAnsibleFiles(w, r.WithContext(auth.WithUser(r.Context(), &store.User{ID: "u-tester", Username: "tester", Active: true})))
	return w
}

// A policy's files and vault password reach the endpoints that can use them
// and nobody else; what the tasks did comes back per endpoint.
func TestAnsiblePolicyWithFilesAndVaultPassword(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	v, err := vault.New(st, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s.vault, s.dlTokens = v, newDownloadTokens()
	if err := st.SetSetting(ctx, settingAgentPublicURL, "https://agents.example", "t"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	sent := map[string]string{}
	s.agentRequest = func(_ context.Context, subject string, payload []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		sent[subject] = string(payload)
		var cmd proto.AgentCommand
		if err := json.Unmarshal(payload, &cmd); err != nil {
			return nil, err
		}
		return json.Marshal(proto.AgentCommandResult{OK: true, Enforced: []proto.EnforceResult{{SettingID: cmd.Enforce.Settings[0].ID, State: "drifted", Detail: "1 task would change",
			Tasks: []proto.EnforceTask{{Name: "motd\x00", Action: "copy", State: "would_change"}, {Name: "x", State: "made up"}}}}})
	}

	if w := uploadAnsible(t, s, map[string]string{"../evil": "x"}); w.Code != http.StatusBadRequest {
		t.Fatalf("an archive that leaves its folder: %d %s", w.Code, w.Body)
	}
	w := uploadAnsible(t, s, map[string]string{"site/roles/web/tasks/main.yml": "- debug:\n"})
	var set store.AnsibleFileSet
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &set) != nil || len(set.Files) != 1 || set.Files[0] != "roles/web/tasks/main.yml" {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}

	credential := func(kind string) string {
		c, err := v.Create(ctx, idgen.New("ans-cred-"), "", kind, "open sesame", "", "t")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = v.Delete(context.Background(), c.ID) })
		return c.ID
	}
	body := func(sha, cred string) string {
		raw, _ := json.Marshal(map[string]any{"name": idgen.New("ans-"), "kind": "ansible", "mode": "report", "config": map[string]any{
			"playbook": "- hosts: localhost\n  roles: [web]\n", "files": map[string]string{"sha256": sha, "name": "site.zip"}, "vault_credential_id": cred}})
		return string(raw)
	}
	good := credential(credentialAnsibleVault)
	for name, b := range map[string]string{
		"files nobody uploaded":    body(strings.Repeat("0", 64), good),
		"another kind of secret":   body(set.SHA256, credential("password")),
		"a credential that is not": body(set.SHA256, "cred-none"),
	} {
		if w := callSave(s.handleSaveEnforcePolicy, "POST", "/api/enforce/policies", "", b); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	w = callSave(s.handleSaveEnforcePolicy, "POST", "/api/enforce/policies", "", body(set.SHA256, good))
	var saved saveEnforcePolicyResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &saved) != nil {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	t.Cleanup(func() { _ = st.DeleteEnforcePolicy(context.Background(), saved.Policy.ID) })
	if strings.Contains(w.Body.String(), "sesame") {
		t.Error("the policy holds the password")
	}

	agent := func(version string) store.AgentRecord {
		id := idgen.New("ans-agent-")
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: id, OS: "linux", Hostname: id}); err != nil {
			t.Fatal(err)
		}
		return store.AgentRecord{AgentID: id, Hostname: id, OS: "linux", AgentVersion: version}
	}
	current, old := agent("1.12.0"), agent("1.11.0")
	if _, err := s.runEnforceOn(ctx, *saved.Policy, []store.AgentRecord{current, old}, "scheduler"); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 {
		t.Fatalf("sent to %d endpoints, want only the one that can use them", len(sent))
	}
	var cmd proto.AgentCommand
	for _, p := range sent {
		if err := json.Unmarshal([]byte(p), &cmd); err != nil {
			t.Fatal(err)
		}
	}
	run := cmd.Enforce.Settings[0].Ansible
	if run.VaultPassword != "open sesame" || run.VaultCredentialID != "" || run.Bundle == nil || run.Bundle.Size != set.Size {
		t.Fatalf("command %+v %+v", run, run.Bundle)
	}

	// The address works with its token only, and gives what the agent checks.
	u, err := url.Parse(run.Bundle.URL)
	if err != nil || u.Host != "agents.example" {
		t.Fatalf("address %q, %v", run.Bundle.URL, err)
	}
	get := func(query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", u.Path+"?"+query, nil)
		r.SetPathValue("sha256", set.SHA256)
		w := httptest.NewRecorder()
		s.handleDownloadAnsibleFiles(w, r)
		return w
	}
	if w := get("t=wrong"); w.Code != http.StatusForbidden {
		t.Errorf("a wrong token: %d", w.Code)
	}
	w = get(u.RawQuery)
	sum := sha256.Sum256(w.Body.Bytes())
	if w.Code != http.StatusOK || hex.EncodeToString(sum[:]) != run.Bundle.SHA256 || int64(w.Body.Len()) != run.Bundle.Size {
		t.Errorf("download: %d, %d bytes", w.Code, w.Body.Len())
	}
	if err := ansiblebundle.Unpack(w.Body.Bytes(), t.TempDir()); err != nil {
		t.Error(err)
	}

	results, err := st.ListEnforceResults(ctx, saved.Policy.ID)
	if err != nil {
		t.Fatal(err)
	}
	byAgent := map[string]store.EnforceResult{}
	for _, r := range results {
		byAgent[r.AgentID] = r
	}
	if r := byAgent[current.AgentID]; len(r.Tasks) != 1 || r.Tasks[0].Name != "motd" || r.Tasks[0].State != "would_change" {
		t.Errorf("tasks %+v", r)
	}
	if r := byAgent[old.AgentID]; r.State != "unknown" || !strings.Contains(r.Detail, "1.12.0") {
		t.Errorf("the older agent: %+v", r)
	}

	// The password a policy uses is not deleted from under it.
	if w := callSave(s.handleDeleteCredential, "DELETE", "/api/deploy/credentials/"+good, good, ""); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), saved.Policy.Name) {
		t.Errorf("deleting a credential in use: %d %s", w.Code, w.Body)
	}
	unused := credential(credentialAnsibleVault)
	if w := callSave(s.handleDeleteCredential, "DELETE", "/api/deploy/credentials/"+unused, unused, ""); w.Code != http.StatusNoContent {
		t.Errorf("deleting one nothing uses: %d %s", w.Code, w.Body)
	}

	// Once the password is gone the playbook is not run without it.
	if err := v.Delete(ctx, good); err != nil {
		t.Fatal(err)
	}
	clear(sent)
	if _, err := s.runEnforceOn(ctx, *saved.Policy, []store.AgentRecord{current}, "scheduler"); err != nil {
		t.Fatal(err)
	}
	results, _ = st.ListEnforceResults(ctx, saved.Policy.ID)
	for _, r := range results {
		if r.AgentID == current.AgentID && (r.State != "unknown" || !strings.Contains(r.Detail, "deleted") || len(r.Tasks) != 0) {
			t.Errorf("after the password was deleted: %+v", r)
		}
	}
	if len(sent) != 0 {
		t.Error("the playbook was sent without its password")
	}
}
