package server

// Backup and restore.
//
// What is worth protecting here is the database: every endpoint's identity
// and history, saved queries, policies, playbooks, roles and audit. Package
// files -- the installers staged to endpoints -- are deliberately optional,
// because they are large, they are re-uploadable, and including them by
// default turns a thirty-second nightly job into a multi-gigabyte one.
// Collected evidence is optional for the same reason (backup_evidence.go).
//
// The dump is produced by pg_dump rather than by walking tables in Go. The
// schema is handwritten SQL with JSONB, arrays, partial indexes and
// generated columns; a hand-rolled exporter would be a second, worse
// definition of the schema that drifts from schema.sql the first time
// somebody adds a column.
//
// Two things are NOT in a backup unless the operator sets an age key for
// them (backup_config.go, internal/configsnap), and the console says so where
// an operator will read it:
//
//   - MUSTRA_CREDENTIAL_ENCRYPTION_KEY, which lives in .env. Stored
//     credentials are encrypted with it, so restoring a database onto a
//     deployment with a different key leaves those rows undecryptable. The
//     key is excluded on purpose: a backup that carries the key it protects
//     protects nothing.
//   - The NATS certificates, also on the host. Losing them takes the bus
//     down, and they are regenerated rather than restored.

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
	"github.com/mustra-dev/mustra/internal/version"
)

const (
	backupManifestName = "manifest.json"
	backupDatabaseName = "database.sql"
	backupPackageDir   = "package-files"

	// pg_dump on a large fleet is minutes, not seconds, and a backup that is
	// killed halfway is worse than one that took a while.
	backupTimeout = 30 * time.Minute

	// backupPartialPrefix names an archive that is still being written.
	backupPartialPrefix = ".partial-"

	// What the copies in the temporary directory are called.
	dumpPrefix    = "mustra-dump-"
	restorePrefix = "mustra-restore-"
	uploadPrefix  = "mustra-upload-"
)

// BackupManifest describes an archive well enough to refuse a bad one
// before any of it is applied.
type BackupManifest struct {
	ID            string    `json:"id"`
	CreatedAt     time.Time `json:"created_at"`
	CreatedBy     string    `json:"created_by"`
	ServerVersion string    `json:"server_version"`
	// IncludesPackageFiles records what the operator chose, so a restore can
	// say what it is about to put back rather than guessing from the tar.
	IncludesPackageFiles bool   `json:"includes_package_files"`
	DatabaseSHA256       string `json:"database_sha256"`
	DatabaseBytes        int64  `json:"database_bytes"`
	// Note carries the operator's own reason for taking it.
	Note string `json:"note,omitempty"`
	// PackageFilesSHA256 covers every package-file member, in archive
	// order, so they are as tamper-evident as the dump.
	PackageFilesSHA256 string `json:"package_files_sha256,omitempty"`
	// ConfigSHA256 covers config.tar.age, the deployment's configuration
	// encrypted to the operator's age keys (internal/configsnap), when the
	// backup carries one; ConfigTakenAt is when that snapshot was made.
	ConfigSHA256  string     `json:"config_sha256,omitempty"`
	ConfigTakenAt *time.Time `json:"config_taken_at,omitempty"`
	// EvidenceFiles and EvidenceBytes are the forensic evidence the backup
	// carries, when it was asked to; EvidenceSHA256 covers its list,
	// evidence.json, which holds each file's own hash.
	EvidenceFiles  int    `json:"evidence_files,omitempty"`
	EvidenceBytes  int64  `json:"evidence_bytes,omitempty"`
	EvidenceSHA256 string `json:"evidence_sha256,omitempty"`
	// Signature is HMAC-SHA256 over the rest of the manifest under this
	// server's backup signing key; see backup_sign.go.
	Signature string `json:"signature,omitempty"`
}

// maxRestoreBytes caps what a restore will decompress, across all members.
// A few hundred kilobytes of gzip can otherwise expand to fill the disk.
func maxRestoreBytes() int64 {
	if v := os.Getenv("MUSTRA_RESTORE_MAX_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 32 << 30
}

// errRestoreRefused marks an archive refused before anything was applied
// (not a backup, unsigned, edited, or screened out), as opposed to a
// restore that failed. The handler answers it 422: the archive is the
// caller's to fix.
var errRestoreRefused = errors.New("restore refused")

// errRestoreTooLarge is returned when an archive expands past the cap.
var errRestoreTooLarge = fmt.Errorf("%w: the archive expands past the restore size limit (MUSTRA_RESTORE_MAX_BYTES)", errRestoreRefused)

// archiveError explains a failure to read an archive. A file that is
// malformed is refused, as the caller's to fix; one the server could not
// read at all (missing, unreadable, a disk error) is the server's fault.
func archiveError(what string, err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return fmt.Errorf("%s: %w", what, err)
	}
	return fmt.Errorf("%w: %s: %w", errRestoreRefused, what, err)
}

// budgetReader fails once more than the remaining budget has been read.
type budgetReader struct {
	r      io.Reader
	budget *int64
}

func (b budgetReader) Read(p []byte) (int, error) {
	if *b.budget <= 0 {
		return 0, errRestoreTooLarge
	}
	if int64(len(p)) > *b.budget {
		p = p[:*b.budget]
	}
	n, err := b.r.Read(p)
	*b.budget -= int64(n)
	return n, err
}

// BackupRecord is a manifest plus what is true of the file on disk.
type BackupRecord struct {
	BackupManifest
	Filename string `json:"filename"`
	Bytes    int64  `json:"bytes"`
}

func backupDir() string {
	if d := os.Getenv("MUSTRA_BACKUP_DIR"); d != "" {
		return d
	}
	return "/var/lib/mustra/output/backups"
}

// pgToolEnv hands the database password to pg_dump/psql through the
// environment rather than the command line, so it cannot be read out of the
// process table by anything else on the host.
// pgToolDSN is the rest of it.
func pgToolEnv(dsn string) []string {
	env := append(os.Environ(), "PGCONNECT_TIMEOUT=10")
	if cfg, err := pgconn.ParseConfig(dsn); err == nil && cfg.Password != "" {
		env = append(env, "PGPASSWORD="+cfg.Password)
	}
	return env
}

var (
	dsnQueryPassword = regexp.MustCompile(`([?&])password=[^&#]*&?`)
	dsnPair          = regexp.MustCompile(`(\w+)\s*=\s*('(?:[^'\\]|\\.)*'|(?:[^\s\\]|\\.)*)`)
)

// pgToolDSN is the connection string without its password, for the command
// line. Both forms are cut rather than parsed and written again, so that
// every other option reaches the tools as the operator wrote it.
func pgToolDSN(dsn string) string {
	scheme, rest, isURL := strings.Cut(dsn, "://")
	if !isURL || (scheme != "postgres" && scheme != "postgresql") {
		return strings.TrimSpace(dsnPair.ReplaceAllStringFunc(dsn, func(pair string) string {
			if key := dsnPair.FindStringSubmatch(pair)[1]; key == "password" {
				return ""
			}
			return pair
		}))
	}
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		user, _, _ := strings.Cut(authority[:at], ":")
		authority = user + authority[at:]
	}
	tail = strings.TrimRight(dsnQueryPassword.ReplaceAllString(tail, "$1"), "?&")
	return scheme + "://" + authority + tail
}

// backupContents is what goes into a backup besides the database.
type backupContents struct{ PackageFiles, Evidence bool }

// createBackup writes one archive and returns what it wrote. It never
// touches an existing archive, so a failure leaves every previous backup
// exactly as it was.
func (s *Server) createBackup(ctx context.Context, by, note string, include backupContents) (*BackupRecord, error) {
	if err := os.MkdirAll(backupDir(), 0o700); err != nil {
		return nil, fmt.Errorf("creating the backup directory: %w", err)
	}
	// Resolved before any work: an archive that cannot be signed cannot be
	// restored either.
	signingKey, err := s.backupSigningKey()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()

	id := idgen.New("bk-")
	created := time.Now().UTC()
	final := filepath.Join(backupDir(), id+".tar.gz")

	// Written under a temporary name and renamed at the end: a half-written
	// archive that is listed as a backup is the kind of thing somebody finds
	// out about on the day they need it.
	tmp, err := os.CreateTemp(backupDir(), backupPartialPrefix+"*")
	if err != nil {
		return nil, fmt.Errorf("creating the archive: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		tmp.Close()
		os.Remove(tmpName) // no-op once renamed
	}()

	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)

	dumpSHA, dumpBytes, err := s.writeDatabaseDump(ctx, tw)
	if err != nil {
		return nil, err
	}

	pkgDigest := newTreeDigest()
	if include.PackageFiles {
		if err := addTreeToTar(tw, packageFileDir(), backupPackageDir, pkgDigest); err != nil {
			return nil, fmt.Errorf("adding package files: %w", err)
		}
	}

	configSHA, configTaken, err := addConfigSnapshot(tw)
	if err != nil {
		return nil, fmt.Errorf("adding the configuration snapshot: %w", err)
	}

	manifest := BackupManifest{
		ID: id, CreatedAt: created, CreatedBy: by,
		ConfigSHA256: configSHA, ConfigTakenAt: configTaken,
		ServerVersion:        version.Version,
		IncludesPackageFiles: include.PackageFiles,
		DatabaseSHA256:       dumpSHA,
		DatabaseBytes:        dumpBytes,
		Note:                 strings.TrimSpace(note),
	}
	var evidence []store.EvidenceFile
	if include.Evidence {
		items, list, size, err := s.backupEvidence(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing evidence: %w", err)
		}
		sum := sha256.Sum256(list)
		manifest.EvidenceFiles, manifest.EvidenceBytes, manifest.EvidenceSHA256 = len(items), size, hex.EncodeToString(sum[:])
		if err := writeTarFile(tw, backupEvidenceList, list); err != nil {
			return nil, err
		}
		evidence = items
	}
	if include.PackageFiles {
		manifest.PackageFilesSHA256 = pkgDigest.sum()
	}
	manifest.Signature = manifestMAC(signingKey, manifest)
	blob, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeTarFile(tw, backupManifestName, blob); err != nil {
		return nil, err
	}
	if err := s.addEvidenceToTar(ctx, tw, evidence); err != nil {
		return nil, err
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("closing the archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("closing the archive: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return nil, fmt.Errorf("flushing the archive: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("closing the archive: %w", err)
	}
	if err := os.Rename(tmpName, final); err != nil {
		return nil, fmt.Errorf("publishing the archive: %w", err)
	}
	if err := os.Chmod(final, 0o600); err != nil {
		s.logger.Warn("could not tighten permissions on a backup", "file", final, "error", err)
	}

	fi, err := os.Stat(final)
	if err != nil {
		return nil, err
	}
	return &BackupRecord{BackupManifest: manifest, Filename: filepath.Base(final), Bytes: fi.Size()}, nil
}

// writeDatabaseDump streams pg_dump straight into the tar, hashing as it
// goes. tar needs a size up front, so the dump lands in a temporary file
// first -- streaming it twice would mean dumping twice, and two dumps taken
// a minute apart are not the same database.
func (s *Server) writeDatabaseDump(ctx context.Context, tw *tar.Writer) (string, int64, error) {
	dump, err := os.CreateTemp("", dumpPrefix+"*.sql")
	if err != nil {
		return "", 0, fmt.Errorf("staging the dump: %w", err)
	}
	defer func() { dump.Close(); os.Remove(dump.Name()) }()

	// --clean --if-exists so the dump can be applied to a database that
	// already has these objects, which is every restore that is not onto an
	// empty deployment. --no-owner/--no-privileges so it restores under
	// whatever role the target uses rather than demanding the source's.
	cmd := exec.CommandContext(ctx, "pg_dump",
		"--clean", "--if-exists", "--no-owner", "--no-privileges", "--format=plain",
		"--dbname", pgToolDSN(s.cfg.PostgresDSN))
	cmd.Env = pgToolEnv(s.cfg.PostgresDSN)
	cmd.Stdout = dump
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", 0, fmt.Errorf("pg_dump failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	if _, err := dump.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	h := sha256.New()
	size, err := io.Copy(h, dump)
	if err != nil {
		return "", 0, err
	}
	if size == 0 {
		return "", 0, fmt.Errorf("pg_dump produced an empty dump")
	}
	if _, err := dump.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name: backupDatabaseName, Mode: 0o600, Size: size, ModTime: time.Now(), Typeflag: tar.TypeReg,
	}); err != nil {
		return "", 0, err
	}
	if _, err := io.Copy(tw, dump); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

func writeTarFile(tw *tar.Writer, name string, body []byte) error {
	if err := tw.WriteHeader(&tar.Header{
		Name: name, Mode: 0o600, Size: int64(len(body)), ModTime: time.Now(), Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	_, err := tw.Write(body)
	return err
}

// addTreeToTar copies a directory in under prefix. A missing directory is
// not an error: a deployment that has never staged a package file has none.
func addTreeToTar(tw *tar.Writer, root, prefix string, digest *treeDigest) error {
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return nil
	}
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		// Packages are deleted and uploaded while a backup runs. A file that
		// is gone is left out, and one still arriving is taken as long as it
		// was: neither is a reason to have no backup.
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.IsDir() && filepath.Dir(path) == filepath.Clean(root) && isRestoreLeftover(info.Name()) {
			return filepath.SkipDir
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		name := filepath.ToSlash(filepath.Join(prefix, rel))
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: 0o600, Size: info.Size(), ModTime: info.ModTime(), Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		h := sha256.New()
		if _, err = io.CopyN(io.MultiWriter(tw, h), f, info.Size()); err != nil {
			return err
		}
		if digest != nil {
			digest.add(name, h.Sum(nil))
		}
		return nil
	})
}

// listBackups reads the directory rather than a table. The archives are the
// record; a table listing a file that is not there, or missing one that is,
// is a second source of truth for no benefit.
func (s *Server) listBackups() ([]BackupRecord, error) {
	entries, err := os.ReadDir(backupDir())
	if os.IsNotExist(err) {
		return []BackupRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []BackupRecord{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		rec, err := listedBackup(filepath.Join(backupDir(), e.Name()))
		if err != nil {
			s.logger.Warn("skipping an unreadable backup", "file", e.Name(), "error", err)
			continue
		}
		out = append(out, *rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// listedBackups remembers what listBackups read of each archive. The manifest
// is behind the database dump, so reading it unpacks the archive that far,
// and the list is asked for by the page, the schedule and the pruning.
var listedBackups sync.Map // path -> listedArchive

type listedArchive struct {
	size    int64
	written time.Time
	rec     *BackupRecord
	err     error
}

// listedBackup is readBackupRecord, reading an archive again only when its
// size or time has changed. A restore never uses it: it checks the file.
func listedBackup(path string) (*BackupRecord, error) {
	fi, err := os.Stat(path)
	if err != nil {
		listedBackups.Delete(path)
		return nil, err
	}
	if v, ok := listedBackups.Load(path); ok {
		if a := v.(listedArchive); a.size == fi.Size() && a.written.Equal(fi.ModTime()) {
			return a.rec, a.err
		}
	}
	rec, err := readBackupRecord(path)
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return nil, err // the disk, not the archive: it may read next time
	}
	listedBackups.Store(path, listedArchive{size: fi.Size(), written: fi.ModTime(), rec: rec, err: err})
	return rec, err
}

func readBackupRecord(path string) (*BackupRecord, error) {
	m, err := readManifest(path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return &BackupRecord{BackupManifest: *m, Filename: filepath.Base(path), Bytes: fi.Size()}, nil
}

func readManifest(path string) (*BackupManifest, error) {
	var m BackupManifest
	err := readArchiveMember(path, backupManifestName, func(r io.Reader) error {
		if err := json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(&m); err != nil {
			return fmt.Errorf("unreadable manifest: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// readArchiveMember hands read the first member of that name, and reads no
// further.
func readArchiveMember(path, name string, read func(io.Reader) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("no %s in the archive", name)
		}
		if err != nil {
			return err
		}
		if h.Name == name {
			return read(tr)
		}
	}
}

// backupPath resolves an id to a file inside the backup directory. The id
// comes from a URL, so it is checked rather than trusted.
func backupPath(id string) (string, error) {
	if id == "" || strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
		return "", fmt.Errorf("invalid backup id")
	}
	path := filepath.Join(backupDir(), id+".tar.gz")
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("no such backup")
	}
	return path, nil
}

// --- restore ---------------------------------------------------------
//
// A restore replaces the database this server is running against. It is
// deliberately not a live operation: the dump drops and recreates every
// object, so the pool this process is holding is talking to tables that
// stop existing halfway through. The sequence is therefore validate, apply,
// then exit -- the container's restart policy brings the server back onto
// the restored database with nothing cached from the old one.

// RestoreResult is what the operator is told happened.
type RestoreResult struct {
	Manifest      BackupManifest `json:"manifest"`
	PackageFiles  int            `json:"package_files_restored"`
	EvidenceFiles int            `json:"evidence_files_restored"`
	RestartingNow bool           `json:"restarting_now"`
	// Warnings are files that could not be put back. The database is
	// restored all the same.
	Warnings []string `json:"warnings,omitempty"`
}

// restoreBackup applies an archive. Everything that can be checked is
// checked before the first statement runs, because the failure that matters
// is the one that leaves a half-applied database.
//
// external is the administrator's explicit "import an external backup":
// the archive need not carry this server's signature, and the dump is
// screened strictly instead (see sqlscan.go). Without it, an unsigned or
// foreign archive is refused.
func (s *Server) restoreBackup(ctx context.Context, path, by string, external bool) (*RestoreResult, error) {
	manifest, err := readManifest(path)
	if err != nil {
		return nil, archiveError("this file is not a mustra backup", err)
	}
	key, kerr := s.backupSigningKey()
	signed := kerr == nil && verifyManifest(key, *manifest)
	if !signed && !external {
		return nil, fmt.Errorf("%w: this archive was not signed by this server (it is unsigned, from another deployment, "+
			"or was edited); an administrator can restore it with \"Import external backup\", which screens it first", errRestoreRefused)
	}
	budget := maxRestoreBytes()
	if signed {
		// This server wrote it, so its evidence, which has a quota of its
		// own, does not count against the cap.
		budget += manifest.EvidenceBytes
	}
	pkgDigest := newTreeDigest()

	dump, err := os.CreateTemp("", restorePrefix+"*.sql")
	if err != nil {
		return nil, err
	}
	defer func() { dump.Close(); os.Remove(dump.Name()) }()

	h := sha256.New()
	var dumpSize int64
	packageFiles := 0
	stagedPackages := ""
	defer func() {
		if stagedPackages != "" {
			os.RemoveAll(stagedPackages)
		}
	}()
	var evidence evidenceRestore
	defer evidence.cleanup()

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(budgetReader{r: gz, budget: &budget})
	seenDump := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, archiveError("reading the archive", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		switch {
		case hdr.Name == backupDatabaseName:
			if seenDump {
				return nil, fmt.Errorf("%w: the archive holds more than one database dump", errRestoreRefused)
			}
			seenDump = true
			dumpSize, err = io.Copy(io.MultiWriter(dump, h), tr)
			if err != nil {
				return nil, archiveError("extracting the dump", err)
			}
		case strings.HasPrefix(hdr.Name, backupPackageDir+"/"):
			if stagedPackages == "" {
				// Beside where they go: the directory is a volume of its own
				// in the standard deployment, and nothing can be renamed
				// into it from elsewhere.
				if err := os.MkdirAll(packageFileDir(), 0o750); err != nil {
					return nil, err
				}
				if stagedPackages, err = os.MkdirTemp(packageFileDir(), restoreStagePrefix+"*"); err != nil {
					return nil, err
				}
			}
			fh := sha256.New()
			n, err := extractInto(io.TeeReader(tr, fh), hdr, stagedPackages, backupPackageDir+"/")
			if err != nil {
				return nil, err
			}
			pkgDigest.add(hdr.Name, fh.Sum(nil))
			packageFiles += n
		case hdr.Name == backupEvidenceList && manifest.EvidenceSHA256 != "":
			if err := evidence.readList(tr, manifest); err != nil {
				return nil, err
			}
		case strings.HasPrefix(hdr.Name, backupEvidenceDir+"/"):
			if err := evidence.stage(tr, hdr.Name); err != nil {
				return nil, err
			}
		}
	}

	if dumpSize == 0 {
		return nil, fmt.Errorf("%w: the archive has no database dump in it", errRestoreRefused)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != manifest.DatabaseSHA256 {
		return nil, fmt.Errorf("%w: the dump does not match its checksum; this archive is damaged or was edited", errRestoreRefused)
	}
	if signed && packageFiles > 0 && pkgDigest.sum() != manifest.PackageFilesSHA256 {
		return nil, fmt.Errorf("%w: the package files do not match the signed manifest; this archive was edited", errRestoreRefused)
	}
	// psql is a shell as much as a SQL client: refuse meta-commands and
	// COPY … PROGRAM before it sees a byte. An external archive is held to
	// the stricter screen.
	if _, err := dump.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := scanDump(dump, !signed); err != nil {
		s.logger.Error("restore refused by the dump screen", "backup", manifest.ID, "external", !signed, "error", err)
		return nil, fmt.Errorf("%w: the dump was refused: %w", errRestoreRefused, err)
	}

	// Nothing has been changed yet. From here on it has.
	s.logger.Warn("restoring the database from a backup", "backup", manifest.ID,
		"taken", manifest.CreatedAt, "by", by)

	if err := s.applyDump(ctx, dump.Name()); err != nil {
		return nil, err
	}
	// The database is already back, so what goes wrong from here is a
	// warning: a failure would read as "nothing was restored" and leave the
	// server running on connections to the database it replaced.
	res := &RestoreResult{Manifest: *manifest, PackageFiles: packageFiles, RestartingNow: true}
	if stagedPackages != "" {
		if err := replaceTree(filepath.Join(stagedPackages, backupPackageDir), packageFileDir()); err != nil {
			res.PackageFiles = 0
			res.Warnings = append(res.Warnings, fmt.Sprintf("package files were not restored, and the ones here before were kept: %v", err))
		}
	}
	placed, warnings := evidence.place()
	res.EvidenceFiles, res.Warnings = placed, append(res.Warnings, warnings...)
	for _, w := range res.Warnings {
		s.logger.Error("the database was restored, with a problem", "problem", w)
	}
	return res, nil
}

// applyDump runs the dump through psql with ON_ERROR_STOP, so a restore
// that goes wrong stops at the first bad statement instead of continuing
// and leaving a database that is neither the old one nor the new one.
func (s *Server) applyDump(ctx context.Context, file string) error {
	ctx, cancel := context.WithTimeout(ctx, backupTimeout)
	defer cancel()

	// The server's own pool is holding the objects the dump is about to
	// drop. Those connections are going away when this process exits in a
	// moment anyway, so close them now rather than deadlocking against
	// ourselves.
	term := exec.CommandContext(ctx, "psql", "--dbname", pgToolDSN(s.cfg.PostgresDSN), "-v", "ON_ERROR_STOP=1", "-c",
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity "+
			"WHERE datname = current_database() AND pid <> pg_backend_pid()")
	term.Env = pgToolEnv(s.cfg.PostgresDSN)
	if out, err := term.CombinedOutput(); err != nil {
		s.logger.Warn("could not close existing database connections before restoring",
			"error", err, "output", strings.TrimSpace(string(out)))
	}

	// Tables a newer release added survive the dump's --clean; their
	// foreign keys into dumped tables are lifted around it (see
	// backup_restore_fk.go), or an older backup could never be restored.
	pre, post, cleanup, err := restoreWrapperFiles()
	if err != nil {
		return err
	}
	defer cleanup()
	cmd := exec.CommandContext(ctx, "psql", restorePsqlArgs(s.cfg.PostgresDSN, pre, file, post)...)
	cmd.Env = pgToolEnv(s.cfg.PostgresDSN)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("restoring the dump failed, and nothing was committed: %w: %s",
			err, lastLines(string(out), 5))
	}
	// Until the restart settles it, the restored database still lists work
	// that was outstanding when the backup was taken.
	if s.stopLoops != nil {
		s.stopLoops()
	}
	return nil
}

func extractInto(tr io.Reader, hdr *tar.Header, root, prefix string) (int, error) {
	rel := strings.TrimPrefix(hdr.Name, prefix)
	// Archives are operator-supplied, so a member that climbs out of the
	// destination is refused rather than written.
	if rel == "" || strings.Contains(rel, "..") || filepath.IsAbs(rel) {
		return 0, fmt.Errorf("%w: the archive contains an unsafe path: %s", errRestoreRefused, hdr.Name)
	}
	dest := filepath.Join(root, prefix, filepath.FromSlash(rel))
	if !strings.HasPrefix(dest, filepath.Clean(root)+string(os.PathSeparator)) {
		return 0, fmt.Errorf("%w: the archive contains an unsafe path: %s", errRestoreRefused, hdr.Name)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := io.Copy(f, tr); err != nil {
		return 0, err
	}
	return 1, nil
}

// Directories a restore makes inside the one it fills. One left behind by a
// crash holds nothing a backup should carry; one of the second kind holds
// the files from before that restore.
const (
	restoreStagePrefix    = ".restore-"
	restorePreviousPrefix = ".previous-"
)

func isRestoreLeftover(name string) bool {
	return strings.HasPrefix(name, restoreStagePrefix) || strings.HasPrefix(name, restorePreviousPrefix)
}

// replaceTree swaps staged content, which is inside dest, in for what dest
// holds, keeping the previous content until the new is in place. It moves
// entries rather than dest itself, which in the standard deployment is a
// volume's mount point and cannot be renamed.
func replaceTree(staged, dest string) error {
	if _, err := os.Stat(staged); err != nil {
		return nil
	}
	previous, err := os.MkdirTemp(dest, restorePreviousPrefix+"*")
	if err != nil {
		return err
	}
	out, err := moveEntries(dest, previous)
	if err == nil {
		var in []string
		if in, err = moveEntries(staged, dest); err != nil {
			moveBack(in, dest, staged)
		}
	}
	if err != nil {
		moveBack(out, previous, dest)
		_ = os.Remove(previous) // only when everything went back
		return err
	}
	return os.RemoveAll(previous)
}

// moveEntries moves everything in one directory to another, except a
// restore's own directories, and returns what it moved.
func moveEntries(from, to string) ([]string, error) {
	entries, err := os.ReadDir(from)
	if err != nil {
		return nil, err
	}
	var moved []string
	for _, e := range entries {
		if isRestoreLeftover(e.Name()) {
			continue
		}
		if err := os.Rename(filepath.Join(from, e.Name()), filepath.Join(to, e.Name())); err != nil {
			return moved, err
		}
		moved = append(moved, e.Name())
	}
	return moved, nil
}

func moveBack(names []string, from, to string) {
	for _, n := range names {
		_ = os.Rename(filepath.Join(from, n), filepath.Join(to, n))
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "; ")
}

// --- retention and the nightly job -----------------------------------

const (
	settingBackupScheduleEnabled = "backup.schedule_enabled"
	settingBackupHourUTC         = "backup.hour_utc"
	settingBackupKeep            = "backup.keep"
	settingBackupIncludePackages = "backup.include_package_files"

	backupKeepDefault = 7
	backupHourDefault = 3
)

// BackupSettings is the schedule as the console edits it. PUT
// /api/backups/settings keeps what the body leaves out.
type BackupSettings struct {
	Enabled             bool `json:"enabled"`
	HourUTC             int  `json:"hour_utc"`
	Keep                int  `json:"keep" api:"required"`
	IncludePackageFiles bool `json:"include_package_files"`
	// IncludeEvidence adds collected forensic evidence. Turning it on needs
	// threats.collect too.
	IncludeEvidence bool `json:"include_evidence"`
}

func (s *Server) backupSettings(ctx context.Context) (BackupSettings, error) {
	all, err := s.store.GetAllSettings(ctx)
	if err != nil {
		// Never the defaults: pruning by them deletes backups of an operator
		// who keeps more.
		return BackupSettings{}, fmt.Errorf("read the backup settings: %w", err)
	}
	cfg := BackupSettings{
		Enabled:             all[settingBackupScheduleEnabled] == "true",
		HourUTC:             atoiOr(all[settingBackupHourUTC], backupHourDefault),
		Keep:                atoiOr(all[settingBackupKeep], backupKeepDefault),
		IncludePackageFiles: all[settingBackupIncludePackages] == "true",
		IncludeEvidence:     all[settingBackupIncludeEvidence] == "true",
	}
	if cfg.HourUTC < 0 || cfg.HourUTC > 23 {
		cfg.HourUTC = backupHourDefault
	}
	if cfg.Keep < 1 {
		cfg.Keep = backupKeepDefault
	}
	return cfg, nil
}

// pruneBackups keeps the newest `keep` nightly archives, and as many taken by
// hand: counted together, a few taken by hand in one day would push out the
// nightly ones, and the nightly ones a backup taken before an upgrade. It runs after a successful
// backup only: pruning on a failed run would delete a good archive to make
// room for one that was never written.
func (s *Server) pruneBackups(keep int) {
	if keep < 1 {
		return
	}
	all, err := s.listBackups()
	if err != nil {
		s.logger.Warn("could not list backups to prune", "error", err)
		return
	}
	kept := map[bool]int{}
	for _, old := range all {
		nightly := old.CreatedBy == "scheduled"
		if kept[nightly]++; kept[nightly] <= keep {
			continue
		}
		path := filepath.Join(backupDir(), old.Filename)
		if err := os.Remove(path); err != nil {
			s.logger.Warn("could not remove an old backup", "file", old.Filename, "error", err)
			continue
		}
		s.logger.Info("pruned an old backup", "backup", old.ID, "taken", old.CreatedAt)
	}
}

// removePartialBackups deletes archives a server stopped in the middle of
// writing. Each can be as large as a backup, is listed nowhere and is not
// counted by pruneBackups. One being written now was touched more recently.
func (s *Server) removePartialBackups(now time.Time) {
	left, _ := filepath.Glob(filepath.Join(backupDir(), backupPartialPrefix+"*"))
	for _, path := range left {
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || now.Sub(fi.ModTime()) < 2*backupTimeout {
			continue
		}
		if err := os.Remove(path); err != nil {
			s.logger.Warn("could not remove an unfinished backup", "file", filepath.Base(path), "error", err)
			continue
		}
		s.logger.Info("removed an unfinished backup", "file", filepath.Base(path), "bytes", fi.Size())
	}
	// What a backup or restore works with besides, and removes itself unless
	// the server is stopped first: copies of the database, and unpacked files.
	// A large restore can leave one untouched for hours while it goes on.
	for _, pattern := range []string{
		filepath.Join(os.TempDir(), dumpPrefix+"*.sql"), filepath.Join(os.TempDir(), restorePrefix+"*.sql"),
		filepath.Join(os.TempDir(), uploadPrefix+"*.tar.gz"),
		filepath.Join(packageFileDir(), restoreStagePrefix+"*"), filepath.Join(evidenceDir(), restoreStagePrefix+"*"),
	} {
		found, _ := filepath.Glob(pattern)
		for _, path := range found {
			fi, err := os.Lstat(path)
			if err != nil || now.Sub(fi.ModTime()) < 24*time.Hour {
				continue
			}
			if err := os.RemoveAll(path); err != nil {
				s.logger.Warn("could not remove what an interrupted backup or restore left", "path", path, "error", err)
				continue
			}
			s.logger.Info("removed what an interrupted backup or restore left", "path", path)
		}
	}
}

// backupSchedulerLoop takes the nightly backup. It checks every fifteen
// minutes rather than sleeping until the hour, so enabling the schedule or
// moving it takes effect without a restart, and a server that was down at
// the appointed hour still takes one when it comes back.
func (s *Server) backupSchedulerLoop(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	var night nightlyRun
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		s.removePartialBackups(time.Now())
		cfg, err := s.backupSettings(ctx)
		if err != nil {
			s.logger.Error("the backup schedule could not be read; trying again in 15 minutes", "error", err)
			continue
		}
		if !cfg.Enabled {
			continue
		}
		now := time.Now().UTC()
		due := nightlyDue(now, cfg.HourUTC)
		if !night.start(now, due, s.nightlyTakenSince) {
			continue
		}
		rec, err := s.createBackup(ctx, "scheduled", "nightly", backupContents{PackageFiles: cfg.IncludePackageFiles, Evidence: cfg.IncludeEvidence})
		if err != nil {
			// A backup that silently stops happening is the failure mode
			// this whole feature exists to prevent, so it is a notification,
			// not just a log line.
			s.logger.Error("the scheduled backup failed", "error", err)
			if night.announced.Equal(due) {
				continue
			}
			night.announced = due
			s.notify(ctx, "critical", "backup", "The nightly backup failed",
				err.Error(), "/backup")
			s.emitCompleted("backup", "The nightly backup failed", "failed", "warning", err.Error(), "nightly", "/backup", nil)
			continue
		}
		night.done = due
		s.logger.Info("scheduled backup written", "backup", rec.ID, "bytes", rec.Bytes)
		s.emitCompleted("backup", "The nightly backup finished", "succeeded", "info",
			fmt.Sprintf("%d MB written.", rec.Bytes>>20), "nightly", "/backup", map[string]any{"bytes": rec.Bytes, "id": rec.ID})
		s.pruneBackups(cfg.Keep)
	}
}

// nightlyRun is what the scheduler remembers between two looks: when it last
// tried, and which due backup it took and which failure it announced.
type nightlyRun struct{ tried, done, announced time.Time }

// start says whether to take the backup due at `due` now. A failed one is
// tried again, but hourly: a dump every fifteen minutes would load a server
// that is already in trouble. done is kept besides the archives, so that
// deleting last night's does not make another at noon.
func (n *nightlyRun) start(now, due time.Time, taken func(time.Time) bool) bool {
	if n.done.Equal(due) || now.Sub(n.tried) < time.Hour || taken(due) {
		return false
	}
	n.tried = now
	return true
}

// nightlyDue is when the latest nightly backup was due.
func nightlyDue(now time.Time, hourUTC int) time.Time {
	now = now.UTC()
	due := time.Date(now.Year(), now.Month(), now.Day(), hourUTC, 0, 0, 0, time.UTC)
	if due.After(now) {
		due = due.AddDate(0, 0, -1)
	}
	return due
}

// nightlyTakenSince reports whether the nightly backup due then was taken.
// One somebody took by hand does not count: it may lack the package files or
// the evidence the nightly one is set to include.
func (s *Server) nightlyTakenSince(due time.Time) bool {
	all, err := s.listBackups()
	if err != nil {
		// Erring towards "already taken" would skip the day's backup on a
		// transient read error, which is the wrong way to be wrong.
		return false
	}
	// One written while this server's clock was ahead would otherwise count
	// for every night until its date. A little ahead is a clock set back.
	latest := time.Now().Add(time.Hour)
	for _, b := range all {
		if b.CreatedBy == "scheduled" && !b.CreatedAt.Before(due) && !b.CreatedAt.After(latest) {
			return true
		}
	}
	return false
}

func atoiOr(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return fallback
		}
		n = n*10 + int(r-'0')
	}
	return n
}
