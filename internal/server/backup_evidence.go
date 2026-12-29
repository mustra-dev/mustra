package server

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Collected evidence in a backup, when the operator asks for it.
//
// The database holds the hash of every item, verified when it arrived, so
// the list of what the archive carries is known before the files are read.
// It goes in as evidence.json, covered by the signed manifest, and the files
// follow the manifest: listing backups reads each archive up to its manifest,
// and must not have to unpack gigabytes to get there. It also means one item
// deleted, or damaged on disk, costs that item and not the backup.

const (
	backupEvidenceList = "evidence.json"
	backupEvidenceDir  = "evidence"
	// maxEvidenceList bounds the list when an archive is read back.
	maxEvidenceList = 64 << 20

	settingBackupIncludeEvidence = "backup.include_evidence"
)

// backupEvidence prepares the list for the manifest.
func (s *Server) backupEvidence(ctx context.Context) (items []store.EvidenceFile, list []byte, bytes int64, err error) {
	all, err := s.store.UploadedEvidence(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	items = []store.EvidenceFile{}
	for _, it := range all {
		fi, err := os.Stat(evidencePath(it.ID))
		if err != nil || fi.Size() != it.Bytes {
			s.logger.Warn("evidence left out of the backup: its file is missing or damaged", "evidence", it.ID, "error", err)
			continue
		}
		items = append(items, it)
		bytes += it.Bytes
	}
	list, err = json.Marshal(items)
	return items, list, bytes, err
}

// addEvidenceToTar writes the listed files. One deleted since the list was
// made is left out; the restore reports it.
func (s *Server) addEvidenceToTar(ctx context.Context, tw *tar.Writer, items []store.EvidenceFile) error {
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.addEvidenceFile(tw, it); err != nil {
			return fmt.Errorf("adding evidence %s: %w", it.ID, err)
		}
	}
	return nil
}

func (s *Server) addEvidenceFile(tw *tar.Writer, it store.EvidenceFile) error {
	f, err := os.Open(evidencePath(it.ID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: backupEvidenceDir + "/" + it.ID, Mode: 0o600, Size: it.Bytes,
		ModTime: fi.ModTime(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(tw, h), f, it.Bytes); err != nil {
		return err
	}
	if sum := hex.EncodeToString(h.Sum(nil)); sum != it.SHA256 {
		s.logger.Error("evidence in the backup no longer matches the hash verified on arrival; a restore will leave it out",
			"evidence", it.ID, "sha256_now", sum, "sha256_verified", it.SHA256)
	}
	return nil
}

// evidenceRestore collects an archive's evidence beside where it belongs,
// and puts it in place once the database is back.
type evidenceRestore struct {
	want  map[string]store.EvidenceFile
	dir   string
	ready []string
}

// readList takes evidence.json, which must match the manifest.
func (e *evidenceRestore) readList(r io.Reader, m *BackupManifest) error {
	blob, err := io.ReadAll(io.LimitReader(r, maxEvidenceList+1))
	if err != nil {
		return archiveError("reading the evidence list", err)
	}
	sum := sha256.Sum256(blob)
	if hex.EncodeToString(sum[:]) != m.EvidenceSHA256 {
		return fmt.Errorf("%w: the evidence list does not match the manifest; this archive was edited", errRestoreRefused)
	}
	var items []store.EvidenceFile
	if err := json.Unmarshal(blob, &items); err != nil {
		return fmt.Errorf("%w: unreadable evidence list: %w", errRestoreRefused, err)
	}
	e.want = make(map[string]store.EvidenceFile, len(items))
	for _, it := range items {
		if !evidenceIDRe.MatchString(it.ID) {
			return fmt.Errorf("%w: the evidence list names an unsafe file", errRestoreRefused)
		}
		e.want[it.ID] = it
	}
	return nil
}

// stage unpacks one file. Its content is checked against the list; one that
// does not match is left out, because the database matters more than it.
func (e *evidenceRestore) stage(r io.Reader, name string) error {
	id := filepath.Base(name)
	it, ok := e.want[id]
	if !ok || name != backupEvidenceDir+"/"+id {
		return fmt.Errorf("%w: the archive holds evidence that its list does not name", errRestoreRefused)
	}
	if e.dir == "" {
		if err := os.MkdirAll(evidenceDir(), 0o750); err != nil {
			return err
		}
		dir, err := os.MkdirTemp(evidenceDir(), restoreStagePrefix+"*")
		if err != nil {
			return err
		}
		e.dir = dir
	}
	f, err := os.OpenFile(filepath.Join(e.dir, id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: the archive holds evidence %s twice", errRestoreRefused, id)
		}
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return archiveError("extracting evidence", err)
	}
	if n != it.Bytes || hex.EncodeToString(h.Sum(nil)) != it.SHA256 {
		return os.Remove(filepath.Join(e.dir, id))
	}
	e.ready = append(e.ready, id)
	return nil
}

// place moves the files in and reports how many, and what is missing. What
// the server already holds and the archive does not is left alone.
func (e *evidenceRestore) place() (int, []string) {
	n := 0
	var warnings []string
	for _, id := range e.ready {
		if err := os.Rename(filepath.Join(e.dir, id), evidencePath(id)); err != nil {
			warnings = append(warnings, fmt.Sprintf("evidence %s was not put back: %v", id, err))
			continue
		}
		n++
	}
	if missing := len(e.want) - len(e.ready); missing > 0 {
		warnings = append(warnings, fmt.Sprintf("%d evidence file(s) were damaged or missing in the archive and were not restored", missing))
	}
	return n, warnings
}

func (e *evidenceRestore) cleanup() {
	if e.dir != "" {
		os.RemoveAll(e.dir)
	}
}

// recordEvidenceExport writes into the chain of custody that everything a
// downloaded backup carries left the server with it.
func (s *Server) recordEvidenceExport(ctx context.Context, path, backupID, clientIP string) error {
	ids, err := backupEvidenceIDs(path)
	if err != nil {
		return err
	}
	return s.store.AddEvidenceEvents(ctx, ids, auth.CurrentUser(ctx).Username, "downloaded", "inside server backup "+backupID, clientIP)
}

func backupEvidenceIDs(path string) ([]string, error) {
	var items []store.EvidenceFile
	err := readArchiveMember(path, backupEvidenceList, func(r io.Reader) error {
		return json.NewDecoder(io.LimitReader(r, maxEvidenceList)).Decode(&items)
	})
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = it.ID
	}
	return ids, nil
}
