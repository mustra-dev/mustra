package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// maxUploadedBackup bounds an uploaded archive. A restore reads the whole
// thing, and an unbounded upload is a way to fill the output volume.
const maxUploadedBackup = 8 << 30 // 8 GiB

// errUploadTooLarge is an uploaded archive past maxUploadedBackup.
var errUploadTooLarge = fmt.Errorf("the archive is larger than the %d GiB an upload may be, so nothing was changed. "+
	"Copy it into the server's backup directory instead and restore it from the list", maxUploadedBackup>>30)

// listBackupsResponse is what GET /api/backups answers.
type listBackupsResponse struct {
	Backups  []BackupRecord `json:"backups"`
	Excluded []string       `json:"excluded"`
	Settings BackupSettings `json:"settings"`
	// Config says whether backups carry the deployment's configuration,
	// encrypted to the operator's age keys, and why not when they don't.
	Config backupConfigStatus `json:"config"`
	// Evidence is what collected evidence would add to a backup now.
	// Allowed is false for an account without threats.collect.
	Evidence backupEvidenceStatus `json:"evidence"`
}

// backupEvidenceStatus sizes the evidence option before it is chosen.
type backupEvidenceStatus struct {
	Bytes   int64 `json:"bytes"`
	Allowed bool  `json:"allowed"`
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	all, err := s.listBackups()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	cfg, err := s.backupSettings(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// What a backup does not carry matters as much as what it does, and the
	// console is the only place an operator will read it.
	conf := currentConfigStatus()
	excluded := []string{
		"MUSTRA_CREDENTIAL_ENCRYPTION_KEY, which lives in deploy/.env. " +
			"Stored credentials are encrypted with it: restore onto a deployment with a different key and those rows cannot be decrypted. " +
			"Set MUSTRA_BACKUP_CONFIG_RECIPIENT in deploy/.env to an age public key to include it, encrypted.",
		"The NATS certificates in deploy/nats/certs/, also on the host.",
	}
	if conf.Included {
		// Carried, but only as ciphertext only the holder of the age key opens.
		excluded = nil
	}
	stored, err := s.store.EvidenceStoredBytes(r.Context(), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, listBackupsResponse{Backups: all, Settings: cfg, Excluded: excluded, Config: conf,
		Evidence: backupEvidenceStatus{Bytes: stored, Allowed: s.callerMayChange(r.Context(), auth.PermThreatsCollect)}})
}

// createBackupRequest is the body of POST /api/backups.
type createBackupRequest struct {
	Note                string `json:"note"`
	IncludePackageFiles bool   `json:"include_package_files"`
	// IncludeEvidence adds collected forensic evidence. It needs
	// threats.collect too.
	IncludeEvidence bool `json:"include_evidence"`
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	var body createBackupRequest
	// No body is a plain backup. One that cannot be read may have asked for
	// evidence or package files, and a backup without them looks complete.
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	if body.IncludeEvidence && !s.requireAdminOr(w, r, auth.PermThreatsCollect, "put collected evidence in a backup") {
		return
	}
	u := auth.CurrentUser(r.Context())
	// Detached from the request: a large database takes longer to dump than
	// a proxy waits (Cloudflare gives up at about 100 seconds), and a backup
	// that stops because its page was closed is one nobody has.
	ctx := context.WithoutCancel(r.Context())
	rec, err := s.createBackup(ctx, u.Username, body.Note, backupContents{PackageFiles: body.IncludePackageFiles, Evidence: body.IncludeEvidence})
	if err != nil {
		s.logger.Error("backup failed", "error", err)
		s.emitCompleted("backup", "A backup failed", "failed", "warning", err.Error(), firstNonEmpty(body.Note, "manual"), "/backup", map[string]any{"by": u.Username})
		// Not 500, whose text stays in the log: whoever takes a backup has
		// to learn that there is none, and why.
		if diskFull(err) {
			http.Error(w, "no backup was written: the disk is full. Earlier backups are untouched. "+err.Error(), http.StatusInsufficientStorage)
			return
		}
		http.Error(w, "no backup was written: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	s.emitCompleted("backup", "A backup finished", "succeeded", "info", fmt.Sprintf("%d MB written, by %s.", rec.Bytes>>20, u.Username),
		firstNonEmpty(body.Note, "manual"), "/backup", map[string]any{"bytes": rec.Bytes, "id": rec.ID, "by": u.Username})
	s.audit(ctx, auditEvent{
		Action: "backup.create", Actor: u.Username, Target: rec.ID, Severity: "notice",
		Detail: map[string]any{"bytes": rec.Bytes, "package_files": rec.IncludesPackageFiles, "evidence_files": rec.EvidenceFiles},
	})
	if cfg, err := s.backupSettings(ctx); err != nil {
		s.logger.Warn("old backups were not pruned", "error", err)
	} else {
		s.pruneBackups(cfg.Keep)
	}
	writeJSONResponse(w, rec)
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	path, err := backupPath(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	rec, err := readBackupRecord(path)
	if err != nil {
		http.Error(w, "no such backup", http.StatusNotFound)
		return
	}
	if rec.EvidenceFiles > 0 && !s.requireAdminOr(w, r, auth.PermThreatsCollect, "download a backup that carries collected evidence") {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "no such backup", http.StatusNotFound)
		return
	}
	defer f.Close()
	if rec.EvidenceFiles > 0 {
		if err := s.recordEvidenceExport(r.Context(), path, id, auth.ClientIP(r)); err != nil {
			s.logger.Error("evidence custody of a backup download failed", "backup", id, "error", err)
			http.Error(w, "the chain of custody could not record this download, so it was refused", http.StatusServiceUnavailable)
			return
		}
	}
	u := auth.CurrentUser(r.Context())
	// Downloading a backup takes every credential-bearing row in the
	// database off this machine, so it is audited like any other export of
	// the whole estate.
	s.audit(r.Context(), auditEvent{
		Action: "backup.download", Actor: u.Username, Target: id, Severity: "notice",
		Detail: map[string]any{"evidence_files": rec.EvidenceFiles},
	})
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".tar.gz\"")
	http.ServeContent(w, r, id+".tar.gz", statModTime(f), f)
}

// deleteBackupResponse is what DELETE /api/backups/{id} answers.
type deleteBackupResponse struct {
	Deleted string `json:"deleted"`
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	path, err := backupPath(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if err := os.Remove(path); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{
		Action: "backup.delete", Actor: auth.CurrentUser(r.Context()).Username,
		Target: id, Severity: "warning",
	})
	writeJSONResponse(w, deleteBackupResponse{Deleted: id})
}

func (s *Server) handleUpdateBackupSettings(w http.ResponseWriter, r *http.Request) {
	var body BackupSettings
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if body.HourUTC < 0 || body.HourUTC > 23 {
		http.Error(w, "the hour must be between 0 and 23", http.StatusBadRequest)
		return
	}
	if body.Keep < 1 || body.Keep > 365 {
		http.Error(w, "keep between 1 and 365 backups", http.StatusBadRequest)
		return
	}
	stored, err := s.backupSettings(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if body.IncludeEvidence && !stored.IncludeEvidence &&
		!s.requireAdminOr(w, r, auth.PermThreatsCollect, "put collected evidence in backups") {
		return
	}
	u := auth.CurrentUser(r.Context())
	for key, value := range map[string]string{
		settingBackupScheduleEnabled: boolText(body.Enabled),
		settingBackupHourUTC:         fmt.Sprint(body.HourUTC),
		settingBackupKeep:            fmt.Sprint(body.Keep),
		settingBackupIncludePackages: boolText(body.IncludePackageFiles),
		settingBackupIncludeEvidence: boolText(body.IncludeEvidence),
	} {
		if err := s.store.SetSetting(r.Context(), key, value, u.Username); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	s.audit(r.Context(), auditEvent{
		Action: "backup.settings", Actor: u.Username, Target: "schedule", Severity: "notice",
		Detail: map[string]any{"enabled": body.Enabled, "hour_utc": body.HourUTC, "keep": body.Keep, "evidence": body.IncludeEvidence},
	})
	writeJSONResponse(w, body)
}

// handleRestoreBackup applies an archive and then stops the server. An
// archive refused before anything was applied (not a mustra backup,
// malformed, too large, unsigned or foreign without ?external=1, failing
// its checksums, or stopped by the dump screen) answers 422.
//
// The confirmation is not decoration. Restoring replaces every row in the
// database, and the shape of mistake worth preventing is the one where
// somebody meant to press Download.
func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r.Context())

	if r.URL.Query().Get("confirm") != "replace-everything" {
		http.Error(w, "a restore replaces the whole database; it needs confirm=replace-everything",
			http.StatusPreconditionRequired)
		return
	}
	// An archive this server did not sign is restored only by an
	// administrator, deliberately, and only after a strict screen.
	external := r.URL.Query().Get("external") == "1"
	if external && !s.requireAdminOr(w, r, auth.PermBackupsRestore, "restore a backup made elsewhere") {
		return
	}
	if err := s.auditStrict(r.Context(), auditEvent{Action: "backup.restore_requested", Actor: u.Username,
		Target: firstNonEmptyString(r.URL.Query().Get("id"), "uploaded archive"), Severity: "critical",
		Detail: map[string]any{"external": external}}); err != nil {
		http.Error(w, "the restore could not be recorded in the audit log, so it was not started", http.StatusServiceUnavailable)
		return
	}

	path, cleanup, err := s.backupToRestore(r)
	if cleanup != nil {
		defer cleanup()
	}
	if diskFull(err) {
		http.Error(w, "the upload could not be stored and nothing was changed: the disk is full. "+err.Error(), http.StatusInsufficientStorage)
		return
	}
	if errors.Is(err, errUploadTooLarge) {
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Detached from the request, as a backup is. One at a time, because
	// whoever's page gave up tries again, and a second restore would cut the
	// first one's database connection.
	if !s.restoring.TryLock() {
		http.Error(w, "a restore is already running; the server restarts when it is done", http.StatusConflict)
		return
	}
	defer s.restoring.Unlock()
	ctx := context.WithoutCancel(r.Context())
	requestedAt := time.Now().UTC()
	result, err := s.restoreBackup(ctx, path, u.Username, external)
	if err != nil {
		s.logger.Error("restore failed", "error", err)
		s.audit(ctx, auditEvent{
			Action: "backup.restore", Actor: u.Username, Target: filepath.Base(path),
			Outcome: "failed", Severity: "critical", Detail: map[string]any{"error": err.Error(), "applied": false},
		})
		// Each status is written as a literal so the drift test can check
		// it against the route's declaration.
		if errors.Is(err, errRestoreRefused) {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		// Whatever fails before the database is replaced leaves it as it was,
		// and whoever pressed Restore has to know that.
		if diskFull(err) {
			http.Error(w, "the restore failed and nothing was changed: the disk is full. "+err.Error(), http.StatusInsufficientStorage)
			return
		}
		http.Error(w, "the restore failed and nothing was changed: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	s.audit(ctx, auditEvent{
		Action: "backup.restore", Actor: u.Username, Target: result.Manifest.ID, Severity: "critical",
		// The request row was written to the database the restore just
		// replaced, so this row, written to the restored one, says when.
		Detail: map[string]any{
			"taken_at": result.Manifest.CreatedAt, "applied": true,
			"package_files": result.PackageFiles, "evidence_files": result.EvidenceFiles, "warnings": result.Warnings, "requested_at": requestedAt, "external": external,
		},
	})
	writeJSONResponse(w, result)

	// Answer first, then go. Every cached thing in this process -- the
	// connection pool, the settings snapshot, the live hub -- refers to a
	// database that no longer exists. The restart policy brings the server
	// back clean; coming back is not optional, so this is SIGTERM to
	// ourselves rather than an exit code somebody has to interpret.
	go func() {
		time.Sleep(time.Second)
		s.logger.Warn("restarting after a restore")
		restartAfterRestore()
	}()
}

// diskFull reports whether err is a disk without room, this server's or, as
// pg_dump and psql put it, the database's.
func diskFull(err error) bool {
	return err != nil && (errors.Is(err, syscall.ENOSPC) || strings.Contains(err.Error(), "No space left on device"))
}

// backupToRestore resolves either an archive already on the server or one
// being uploaded. An upload lands in a temp file so the same validation
// runs over both.
func (s *Server) backupToRestore(r *http.Request) (string, func(), error) {
	if id := r.URL.Query().Get("id"); id != "" {
		path, err := backupPath(id)
		return path, nil, err
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return "", nil, errUploadTooLarge
		}
		return "", nil, fmt.Errorf("send either ?id=<backup> or an archive as multipart form field \"file\": %w", err)
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		return "", nil, fmt.Errorf("no archive was uploaded")
	}
	defer file.Close()
	if !strings.HasSuffix(header.Filename, ".tar.gz") {
		return "", nil, fmt.Errorf("a mustra backup is a .tar.gz archive")
	}
	tmp, err := os.CreateTemp("", "mustra-upload-*.tar.gz")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.Remove(tmp.Name()) }
	// Refused, not cut: a cut archive was then reported as damaged.
	if header.Size > maxUploadedBackup {
		tmp.Close()
		return "", cleanup, errUploadTooLarge
	}
	if _, err := io.Copy(tmp, file); err != nil {
		tmp.Close()
		return "", cleanup, err
	}
	tmp.Close()
	return tmp.Name(), cleanup, nil
}

func boolText(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// restartAfterRestore is a variable so tests outlive a restore.
var restartAfterRestore = restartSelf
