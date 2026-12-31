package server

import (
	"bytes"
	"errors"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The list reads an archive once, not at every look, and again when the file
// has changed.
func TestListBackupsReadsAnArchiveOnce(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MUSTRA_BACKUP_DIR", dir)
	path := writeArchive(t, dir, "bk-1", BackupManifest{ID: "bk-1", Note: "one"}, map[string]string{backupDatabaseName: "x"})
	s := &Server{logger: slog.Default()}
	note := func() string {
		t.Helper()
		got, err := s.listBackups()
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			return ""
		}
		return got[0].Note
	}
	if n := note(); n != "one" {
		t.Fatalf("note %q", n)
	}
	// The same size and time with other contents: still what was read.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, fi.Size()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if n := note(); n != "one" {
		t.Errorf("the archive was read again: %q", n)
	}
	// A changed file is read again, an unreadable one left out.
	later := fi.ModTime().Add(time.Second)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatal(err)
	}
	if n := note(); n != "" {
		t.Errorf("a damaged archive is listed: %q", n)
	}
	writeArchive(t, dir, "bk-1", BackupManifest{ID: "bk-1", Note: "two"}, map[string]string{backupDatabaseName: "x"})
	if err := os.Chtimes(path, later.Add(time.Second), later.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n := note(); n != "two" {
		t.Errorf("note %q, want two", n)
	}
	if err := os.Remove(filepath.Join(dir, "bk-1.tar.gz")); err != nil {
		t.Fatal(err)
	}
	if n := note(); n != "" {
		t.Errorf("a deleted backup is listed: %q", n)
	}
}

// An upload past the limit is refused as too large, not read as damaged.
func TestRestoreUploadTooLargeSaysSo(t *testing.T) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "bk.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(make([]byte, 4096))
	_ = mw.Close()
	r := httptest.NewRequest(http.MethodPost, "/api/backups/restore", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, 1024)
	_, _, err = (&Server{logger: slog.Default()}).backupToRestore(r)
	if !errors.Is(err, errUploadTooLarge) || !strings.Contains(err.Error(), "8 GiB") {
		t.Fatalf("got %v", err)
	}
}
