package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// fakePGTools puts a pg_dump and a psql on PATH that dump nothing and accept
// anything: these tests are about the files around the dump.
func fakePGTools(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"pg_dump": "echo 'SELECT 1;'", "psql": "exit 0"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MUSTRA_BACKUP_DIR", t.TempDir())
	t.Setenv("MUSTRA_BACKUP_SIGNING_KEY", strings.Repeat("ab", 32))
	t.Setenv("MUSTRA_EVIDENCE_DIR", t.TempDir())
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", t.TempDir())
}

func TestReplaceTreeKeepsTheDirectoryItself(t *testing.T) {
	dest := t.TempDir()
	before, _ := os.Stat(dest)
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dest, "old"), "old")
	write(filepath.Join(dest, "both"), "before")
	staged := filepath.Join(dest, restoreStagePrefix+"1", backupPackageDir)
	write(filepath.Join(staged, "both"), "after")
	write(filepath.Join(staged, "sub", "new"), "new")
	if err := replaceTree(staged, dest); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(dest)
	// A volume's mount point: replacing it is what cannot be done.
	if !os.SameFile(before, after) {
		t.Error("the directory was replaced rather than filled")
	}
	if b, _ := os.ReadFile(filepath.Join(dest, "both")); string(b) != "after" {
		t.Errorf("both = %q", b)
	}
	if _, err := os.Stat(filepath.Join(dest, "sub", "new")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "old")); err == nil {
		t.Error("a file the backup does not hold survived")
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) != 3 { // both, sub and the stage its caller removes
		t.Errorf("left behind: %v", entries)
	}
}

func TestBackupCarriesEvidence(t *testing.T) {
	f := newReplacementFixture(t)
	fakePGTools(t)
	ctx := context.Background()
	add := func(body string) string {
		t.Helper()
		id := idgen.New("ev-") // the row outlives the test
		sum := sha256.Sum256([]byte(body))
		if err := f.st.CreateEvidence(ctx, store.Evidence{ID: id, AgentID: f.oldID, Kind: "files", Reason: "t", RequestedBy: "t", TokenHash: id}, ""); err != nil {
			t.Fatal(err)
		}
		if err := f.st.BeginEvidenceUpload(ctx, id, "f", int64(len(body)), hex.EncodeToString(sum[:]), []byte("{}")); err != nil {
			t.Fatal(err)
		}
		if err := f.st.FinishEvidenceUpload(ctx, id, hex.EncodeToString(sum[:]), int64(len(body))); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(evidencePath(id), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return id
	}
	good, rotten, gone := add("good"), add("rotten"), add("gone")
	if err := os.WriteFile(evidencePath(rotten), []byte("r0tten"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(evidencePath(gone)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packageFileDir(), "pkg"), []byte("installer"), 0o600); err != nil {
		t.Fatal(err)
	}

	plain, err := f.s.createBackup(ctx, "t", "", backupContents{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.EvidenceFiles != 0 || plain.EvidenceSHA256 != "" {
		t.Errorf("evidence in a backup that did not ask for it: %+v", plain)
	}
	rec, err := f.s.createBackup(ctx, "t", "", backupContents{PackageFiles: true, Evidence: true})
	if err != nil {
		t.Fatal(err)
	}
	if rec.EvidenceFiles != 2 || rec.EvidenceBytes != 10 {
		t.Errorf("record %+v, want the two files on disk", rec.BackupManifest)
	}
	path := filepath.Join(backupDir(), rec.Filename)

	// Permission and custody of a download.
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	limited, _ := f.person(nil, auth.PermSettingsManage)
	get := func(u *store.User, id string) int {
		return serveGated(f.s, "GET /api/backups/{id}/download", "GET", "/api/backups/"+id+"/download", "", u, map[string]string{"id": id}).Code
	}
	if c := get(limited, rec.ID); c != http.StatusForbidden {
		t.Errorf("download without threats.collect answered %d", c)
	}
	if c := get(limited, plain.ID); c != http.StatusOK {
		t.Errorf("download of a backup without evidence answered %d", c)
	}
	if c := get(admin, rec.ID); c != http.StatusOK {
		t.Errorf("download answered %d", c)
	}
	events, err := f.st.ListEvidenceEvents(ctx, good)
	if err != nil || len(events) == 0 || events[len(events)-1].Event != "downloaded" || !strings.Contains(events[len(events)-1].Detail, rec.ID) {
		t.Errorf("custody %+v %v", events, err)
	}
	if rec := serveGated(f.s, "PUT /api/backups/settings", "PUT", "/api/backups/settings", `{"keep":3,"include_evidence":true}`, limited, nil); rec.Code != http.StatusForbidden {
		t.Errorf("turning evidence on without threats.collect answered %d", rec.Code)
	}

	// Restore onto a server that lost both directories' contents.
	os.Remove(evidencePath(good))
	os.Remove(evidencePath(rotten))
	os.Remove(filepath.Join(packageFileDir(), "pkg"))
	later := filepath.Join(evidenceDir(), "ev-"+strings.Repeat("f", 32))
	if err := os.WriteFile(later, []byte("later"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MUSTRA_RESTORE_MAX_BYTES", "20000") // evidence does not count against it
	res, err := f.s.restoreBackup(ctx, path, "t", false)
	if err != nil {
		t.Fatal(err)
	}
	if res.EvidenceFiles != 1 || res.PackageFiles != 1 || len(res.Warnings) != 1 {
		t.Errorf("result %+v", res)
	}
	if b, _ := os.ReadFile(evidencePath(good)); string(b) != "good" {
		t.Errorf("evidence = %q", b)
	}
	if _, err := os.Stat(evidencePath(rotten)); err == nil {
		t.Error("damaged evidence was put back as if it were sound")
	}
	if b, _ := os.ReadFile(filepath.Join(packageFileDir(), "pkg")); string(b) != "installer" {
		t.Errorf("package file = %q", b)
	}
	if _, err := os.Stat(later); err != nil {
		t.Error("evidence collected after the backup was destroyed by the restore")
	}
	for _, dir := range []string{evidenceDir(), packageFileDir()} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if isRestoreLeftover(e.Name()) {
				t.Errorf("left %s in %s", e.Name(), dir)
			}
		}
	}
}

func TestEvidenceListIsHeldToTheManifest(t *testing.T) {
	list := []byte(`[{"id":"ev-` + strings.Repeat("a", 32) + `","sha256":"00","bytes":1}]`)
	sum := sha256.Sum256(list)
	m := &BackupManifest{EvidenceSHA256: hex.EncodeToString(sum[:])}
	var e evidenceRestore
	if err := e.readList(bytes.NewReader(append(list, ' ')), m); err == nil {
		t.Error("an edited list was accepted")
	}
	if err := e.readList(bytes.NewReader(list), m); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"evidence/ev-" + strings.Repeat("b", 32), "evidence/x/ev-" + strings.Repeat("a", 32), "evidence/../ev-" + strings.Repeat("a", 32)} {
		if err := e.stage(strings.NewReader("x"), name); err == nil {
			t.Errorf("%s was unpacked", name)
		}
	}
	bad := []byte(`[{"id":"../../etc/passwd","sha256":"00","bytes":1}]`)
	sum = sha256.Sum256(bad)
	if err := e.readList(bytes.NewReader(bad), &BackupManifest{EvidenceSHA256: hex.EncodeToString(sum[:])}); err == nil {
		t.Error("an unsafe name was accepted")
	}
}
