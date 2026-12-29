package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mustra-dev/mustra/internal/ansiblebundle"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// What an Ansible policy sends besides its playbook. Its files (roles,
// templates) are uploaded once, stored by checksum, and downloaded by each
// endpoint once, with a token that travels in the policy's command. Its Ansible
// Vault password is a stored credential of a type of its own: only such a one
// ever goes to an endpoint, so a policy cannot be used to read another secret
// out of the vault.

const (
	credentialAnsibleVault = "ansible_vault"
	// ansibleFilesAgent is the first agent that takes files and a vault
	// password. An older one would run the playbook without them.
	ansibleFilesAgent = "1.12.0"
)

var ansibleFilesID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// POST /api/enforce/ansible/files
func (s *Server) handleUploadAnsibleFiles(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, ansiblebundle.MaxArchive+64<<10)
	src, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, fmt.Sprintf("expected an archive of at most %d MiB in the \"file\" field", ansiblebundle.MaxArchive>>20), http.StatusBadRequest)
		return
	}
	defer src.Close()
	raw, err := io.ReadAll(src)
	if err != nil {
		http.Error(w, "could not read the upload", http.StatusBadRequest)
		return
	}
	files, err := ansiblebundle.Read(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	packed, err := ansiblebundle.Pack(files)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256(packed)
	who := auth.CurrentUser(r.Context()).Username
	set := store.AnsibleFileSet{SHA256: hex.EncodeToString(sum[:]), Name: cleanLabel(filepath.Base(strings.ReplaceAll(header.Filename, "\\", "/")), 200), CreatedBy: who}
	for _, f := range files {
		set.Files = append(set.Files, f.Path)
	}
	if err := s.store.SaveAnsibleFileSet(r.Context(), set, packed); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	saved, err := s.store.GetAnsibleFileSet(r.Context(), set.SHA256)
	if err != nil || saved == nil {
		http.Error(w, "saved, but could not read it back", http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "enforce.ansible_files.upload", Actor: who, Target: set.Name, Severity: "notice",
		Detail: map[string]any{"sha256": set.SHA256, "files": len(files), "bytes": len(packed)}})
	writeJSONResponse(w, saved)
}

// GET /api/enforce/ansible/files/{sha256}
func (s *Server) handleGetAnsibleFiles(w http.ResponseWriter, r *http.Request) {
	set, err := s.store.GetAnsibleFileSet(r.Context(), r.PathValue("sha256"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if set == nil {
		http.Error(w, "no such files", http.StatusNotFound)
		return
	}
	writeJSONResponse(w, set)
}

// GET /enforce-files/{sha256}, by an agent with the token from its command.
func (s *Server) handleDownloadAnsibleFiles(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sha256")
	if !ansibleFilesID.MatchString(id) || !s.dlTokens.valid(r.URL.Query().Get("t"), "enforce-files:"+id) {
		http.Error(w, "invalid download token", http.StatusForbidden)
		return
	}
	data, err := s.store.AnsibleFileSetData(r.Context(), id)
	if err != nil {
		s.logger.Warn("reading an Ansible policy's files failed", "error", err)
		http.Error(w, "the files could not be read", http.StatusInternalServerError)
		return
	}
	if data == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="files.tar.gz"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

// checkAnsiblePolicy refuses a policy whose files or vault password are not
// there. The error is for the person saving it.
func (s *Server) checkAnsiblePolicy(ctx context.Context, settings []proto.EnforceSetting) error {
	for _, set := range settings {
		if set.Ansible == nil {
			continue
		}
		if b := set.Ansible.Bundle; b != nil {
			stored, err := s.store.GetAnsibleFileSet(ctx, b.SHA256)
			if err != nil {
				return err
			}
			if stored == nil {
				return httpError{http.StatusBadRequest, "the policy's files are not stored any more; upload them again"}
			}
		}
		if id := set.Ansible.VaultCredentialID; id != "" {
			if _, err := s.ansibleVaultPassword(ctx, id); err != nil {
				return httpError{http.StatusBadRequest, "the Ansible Vault password cannot be used: " + err.Error()}
			}
		}
	}
	return nil
}

func (s *Server) ansibleVaultPassword(ctx context.Context, credentialID string) (string, error) {
	if s.vault == nil {
		return "", errors.New("the credential vault is not configured (MUSTRA_CREDENTIAL_ENCRYPTION_KEY)")
	}
	cred, err := s.vault.Resolve(ctx, credentialID)
	switch {
	case err != nil:
		return "", errors.New("the stored credential could not be read")
	case cred == nil:
		return "", errors.New("the stored credential was deleted")
	case cred.AuthType != credentialAnsibleVault:
		return "", errors.New("the stored credential is not an Ansible Vault password")
	}
	return cred.Secret, nil
}

// ansibleExtras is what one run of a policy adds to its Ansible settings,
// looked up once for all of its endpoints.
type ansibleExtras struct {
	size     int64
	base     string // the address agents download from
	password string
	problem  string // why the playbook cannot be run at all
}

func (s *Server) ansibleExtrasFor(ctx context.Context, settings []proto.EnforceSetting) map[string]ansibleExtras {
	out := map[string]ansibleExtras{}
	for _, set := range settings {
		if set.Ansible == nil || set.Ansible.Bundle == nil && set.Ansible.VaultCredentialID == "" {
			continue
		}
		var x ansibleExtras
		if b := set.Ansible.Bundle; b != nil {
			stored, err := s.store.GetAnsibleFileSet(ctx, b.SHA256)
			switch {
			case err != nil:
				x.problem = "the policy's files could not be read on the server"
			case stored == nil:
				x.problem = "the policy's files are not on the server any more; upload them again"
			default:
				x.size = stored.Size
			}
			if x.base, err = s.agentPublicURLOrEmpty(ctx); err != nil || strings.TrimSpace(x.base) == "" {
				x.problem = firstNonEmpty(x.problem, "endpoints cannot download the policy's files: the agent console URL is not configured")
			}
		}
		if id := set.Ansible.VaultCredentialID; id != "" && x.problem == "" {
			password, err := s.ansibleVaultPassword(ctx, id)
			if err != nil {
				x.problem = "the Ansible Vault password cannot be used: " + err.Error()
			}
			x.password = password
		}
		out[set.ID] = x
	}
	return out
}

// addAnsibleExtras completes one endpoint's copy of a setting. A reason means
// it must not be sent: without its files or password the playbook would do
// something else than what was saved, or nothing.
func (s *Server) addAnsibleExtras(set *proto.EnforceSetting, x ansibleExtras, target store.AgentRecord) (reason string) {
	switch {
	case x.problem != "":
		return x.problem
	case versionIsNewer(ansibleFilesAgent, target.AgentVersion):
		return "files and a vault password for a playbook need agent " + ansibleFilesAgent + "; this endpoint runs " + target.AgentVersion
	}
	run := *set.Ansible // the policy's own copy is shared by every endpoint
	run.VaultCredentialID, run.VaultPassword = "", x.password
	if run.Bundle != nil {
		token := s.dlTokens.mint("enforce-files:" + run.Bundle.SHA256)
		if token == "" {
			return "no download token could be made for the policy's files"
		}
		run.Bundle = &proto.PackageFileRef{Name: run.Bundle.Name, SHA256: run.Bundle.SHA256, Size: x.size,
			URL: strings.TrimRight(x.base, "/") + "/enforce-files/" + run.Bundle.SHA256 + "?t=" + token}
	}
	set.Ansible = &run
	return ""
}

// cleanEnforceTasks bounds what an endpoint says its playbook's tasks did.
func cleanEnforceTasks(tasks []proto.EnforceTask) []proto.EnforceTask {
	out := make([]proto.EnforceTask, 0, min(len(tasks), 200))
	for _, t := range tasks {
		t.Name, t.Action = cleanLabel(t.Name, 300), cleanLabel(t.Action, 120)
		if len(out) == cap(out) || t.Name == "" || t.State != "would_change" && t.State != "changed" && t.State != "failed" {
			continue
		}
		out = append(out, t)
	}
	return out
}
