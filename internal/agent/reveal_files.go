package agent

// Acting on a file a Reveal finding names: quarantine, delete, and putting a
// quarantined file back.
//
// These run as root or SYSTEM on a path inside folders an ordinary user
// controls, so a path is never acted on by name after it was checked. The file
// is opened without following links, must be a regular file with one name and
// the content the finding was about, and is then removed in a way that cannot
// hit another file put in its place (reveal_files_unix.go,
// reveal_files_windows.go). Anything unexpected leaves the file where it is
// and is reported as a failure.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/shirou/gopsutil/v4/disk"

	"github.com/mustra-dev/mustra/internal/proto"
)

// revealQuarantineDir is inside the agent's data directory. Files in it have
// no extension of their own, so a later scan does not find them again.
const revealQuarantineDir = "reveal-quarantine"

// revealFileCap is the largest file acted on: the largest any search reports.
// A quarantine leaves revealDiskSpare free on the disk of the agent's data.
const (
	revealFileCap   = proto.RevealHashMaxMB << 20
	revealDiskSpare = 256 << 20
)

var (
	errRevealChanged  = errors.New("the file is not the one the finding was about: its content has changed since the scan, or another file has taken its place. Nothing was done; scan again")
	errRevealNotPlain = errors.New("the path is not a regular file (it is a link, a folder or a device). Nothing was done")
	errRevealLinked   = errors.New("the file has more than one name (hard links), so moving or deleting this one would leave its content behind. Nothing was done")
	errRevealPath     = errors.New("a folder on the way to the file is a link that an ordinary user could have made. Nothing was done")
	errRevealGone     = errors.New("the file is no longer there")
	errRevealTaken    = errors.New("there is a file at the original path now, and it was left alone; the quarantined file is still in quarantine")

	errRevealKeptOther = errors.New("the file in quarantine is not the one asked for; nothing was done")

	revealIDRe  = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)
	revealSumRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// revealKept is what is needed to put a quarantined file back, kept beside it.
type revealKept struct {
	Path     string    `json:"path"`
	SHA256   string    `json:"sha256"`
	Mode     uint32    `json:"mode"`
	UID      uint32    `json:"uid"`
	GID      uint32    `json:"gid"`
	Modified time.Time `json:"modified"`
	// Attrs are its extended attributes; on Windows the streams beside its
	// content. Security is its Windows owner and access list (keptSDDL).
	Attrs    map[string][]byte `json:"attrs,omitempty"`
	Security string            `json:"security,omitempty"`
	// Left says that there were attributes which are not kept here.
	Left bool      `json:"left,omitempty"`
	At   time.Time `json:"at"`
}

// revealBeforeTake runs between the check of a file and its removal, so a test
// can do there what an attacker would.
var revealBeforeTake = func() {}

func (a *Agent) startRevealFile(ctx context.Context, cmd proto.AgentCommand) proto.AgentCommandResult {
	if cmd.RevealFile == nil {
		return proto.AgentCommandResult{Error: "reveal_file needs a file"}
	}
	job := *cmd.RevealFile
	if err := checkRevealFileJob(job); err != nil {
		return proto.AgentCommandResult{Error: err.Error()}
	}
	go func() {
		// One at a time: two operations on one file would only see each
		// other's half-done work.
		a.revealFileMu.Lock()
		defer a.revealFileMu.Unlock()
		// Once accepted it is finished and reported, whatever happens to
		// the connection it came in on.
		ctx := context.WithoutCancel(ctx)
		detail, err := revealFile(filepath.Join(a.dataDir(), revealQuarantineDir), job)
		if err != nil {
			detail = err.Error()
		}
		a.logger.Info("reveal file action finished", "op", job.Op, "path", job.Path, "id", job.ID, "ok", err == nil, "detail", detail)
		a.reportActionResult(ctx, proto.AgentActionResult{RunID: cmd.RunID, ActionID: cmd.ActionID,
			Kind: proto.KindRevealFile, OK: err == nil, Detail: detail})
	}()
	return proto.AgentCommandResult{OK: true, Output: "started; the outcome is reported when it is done"}
}

func checkRevealFileJob(job proto.RevealFileJob) error {
	if !revealSumRe.MatchString(job.SHA256) {
		return errors.New("reveal_file needs the file's SHA-256")
	}
	switch job.Op {
	case proto.RevealFileQuarantine, proto.RevealFileDelete:
		if !filepath.IsAbs(job.Path) || filepath.Clean(job.Path) != job.Path {
			return errors.New("reveal_file needs a full, plain path")
		}
	case proto.RevealFileRestore, proto.RevealFileDiscard:
	default:
		return fmt.Errorf("unknown reveal_file operation: %.40q", job.Op)
	}
	if job.Op != proto.RevealFileDelete && !revealIDRe.MatchString(job.ID) {
		return errors.New("reveal_file needs the id of the quarantined file")
	}
	return nil
}

// revealFile does one operation. The text it returns is for the operator.
func revealFile(dir string, job proto.RevealFileJob) (string, error) {
	kept := filepath.Join(dir, job.ID)
	switch job.Op {
	case proto.RevealFileDelete:
		f, err := openRevealFinding(job.Path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		if err := f.unchanged(job.SHA256); err != nil {
			return "", err
		}
		revealBeforeTake()
		if err := f.Remove(job.SHA256); err != nil {
			return "", err
		}
		return "deleted", nil

	case proto.RevealFileQuarantine:
		if err := makeAdminDir(dir); err != nil {
			return "", fmt.Errorf("the quarantine folder could not be prepared: %w", err)
		}
		if _, err := os.Lstat(kept); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("there is already a quarantined file with this id")
		}
		sweepRevealParts(dir)
		f, err := openRevealFinding(job.Path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		if err := roomForReveal(dir, f.File); err != nil {
			return "", err
		}
		// The copy is complete before the original is touched, so there is
		// no moment at which a crash loses the file.
		if err := writeSecretFrom(kept, newSummed(f.File, job.SHA256)); err != nil {
			if errors.Is(err, errRevealChanged) {
				return "", errRevealChanged
			}
			return "", fmt.Errorf("the file could not be copied into quarantine: %w", err)
		}
		revealBeforeTake()
		meta := f.Meta()
		meta.Path, meta.SHA256, meta.At = job.Path, job.SHA256, time.Now().UTC()
		raw, err := json.Marshal(meta)
		if err == nil {
			err = writeSecretFile(kept+".meta", raw)
		}
		if err != nil {
			err = fmt.Errorf("the file could not be copied into quarantine: %w", err)
		} else {
			err = f.Remove(job.SHA256)
		}
		if err != nil {
			_ = os.Remove(kept)
			_ = os.Remove(kept + ".meta")
			return "", err
		}
		return "moved to " + kept, nil

	case proto.RevealFileRestore:
		meta, content, err := openRevealKept(kept, job.SHA256)
		if err != nil {
			return "", err
		}
		whole, err := placeRevealFile(meta, newSummed(content, job.SHA256))
		content.Close() // before it is removed, which Windows needs
		if err != nil {
			return "", err
		}
		detail := "restored to " + meta.Path
		if !whole || meta.Left {
			detail += "; its access list or some of its extended attributes could not be put back"
		}
		if err := removeRevealKept(kept); err != nil {
			detail += "; the copy in quarantine could not be removed: " + err.Error()
		}
		return detail, nil

	case proto.RevealFileDiscard:
		_, content, err := openRevealKept(kept, job.SHA256)
		if err != nil {
			return "", err
		}
		content.Close()
		if err := removeRevealKept(kept); err != nil {
			return "", err
		}
		return "deleted from quarantine", nil
	}
	return "", fmt.Errorf("unknown operation %q", job.Op)
}

// openRevealFinding opens the file a finding names. Whether it is still the one
// that was found is for the caller to check, on the open file.
func openRevealFinding(path string) (*findingFile, error) {
	f, err := openFinding(path)
	if errors.Is(err, os.ErrNotExist) {
		err = errRevealGone
	}
	return f, err
}

// summed passes a file's content on, and fails at its end with errRevealChanged
// if that was not the content with this hash, or was larger than any search
// reports. So a copy made from it is either right or not finished.
type summed struct {
	from io.Reader
	left int64
	h    hash.Hash
	want string
}

func newSummed(from io.Reader, want string) *summed {
	return &summed{from: from, left: revealFileCap, h: sha256.New(), want: want}
}

func (s *summed) Read(p []byte) (int, error) {
	n, err := s.from.Read(p)
	s.h.Write(p[:n])
	if s.left -= int64(n); s.left < 0 {
		return 0, errRevealChanged
	}
	if err == io.EOF && hex.EncodeToString(s.h.Sum(nil)) != s.want {
		err = errRevealChanged
	}
	return n, err
}

// unchanged reads the open file from its start and checks it is the content
// with this hash.
func (f *findingFile) unchanged(sum string) error {
	return checkRevealSum(f.File, sum)
}

func checkRevealSum(f *os.File, sum string) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err := io.Copy(io.Discard, newSummed(f, sum))
	if err != nil && !errors.Is(err, errRevealChanged) {
		err = fmt.Errorf("the file could not be read: %w", err)
	}
	return err
}

func revealSum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// revealDiskFree is a variable so a test can fill the disk.
var revealDiskFree = func(dir string) (uint64, error) {
	u, err := disk.Usage(dir)
	if err != nil {
		return 0, err
	}
	return u.Free, nil
}

// roomForReveal refuses a file whose copy would fill the disk the agent and
// often the whole system run from. An unknown amount of space is no reason to
// refuse: the copy itself then fails, and the original stays.
func roomForReveal(dir string, f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	free, err := revealDiskFree(dir)
	if err != nil || free >= uint64(fi.Size())+revealDiskSpare {
		return nil
	}
	return fmt.Errorf("there is not enough room for the file in quarantine: it has %d MB, and %d MB are free on the disk of the agent's data. Nothing was done",
		fi.Size()>>20, free>>20)
}

// sweepRevealParts removes copies that a stopped agent left unfinished. Only
// one operation runs at a time, so none of them is still being written.
func sweepRevealParts(dir string) {
	parts, _ := filepath.Glob(filepath.Join(dir, ".rq-*"))
	for _, p := range parts {
		_ = os.Remove(p)
	}
}

// openRevealKept opens a quarantined file at its start, after checking it is
// the one with this hash.
func openRevealKept(kept, sum string) (meta revealKept, content *os.File, err error) {
	raw, err := os.ReadFile(kept + ".meta")
	if err == nil {
		content, err = os.Open(kept)
	}
	if errors.Is(err, os.ErrNotExist) {
		return meta, nil, errors.New("the file is not in this endpoint's quarantine")
	}
	if err != nil {
		return meta, nil, err
	}
	if err = json.Unmarshal(raw, &meta); err != nil {
		err = fmt.Errorf("the quarantine record is damaged: %w", err)
	} else if meta.SHA256 != sum {
		err = errRevealKeptOther
	} else if err = checkRevealSum(content, sum); errors.Is(err, errRevealChanged) {
		err = errRevealKeptOther
	} else if err == nil {
		_, err = content.Seek(0, io.SeekStart)
	}
	if err != nil {
		content.Close()
		return meta, nil, err
	}
	return meta, content, nil
}

// removeRevealKept removes the content first: a record without content says
// there is nothing left, content without a record would be forgotten.
func removeRevealKept(kept string) error {
	if err := os.Remove(kept); err != nil {
		return err
	}
	return os.Remove(kept + ".meta")
}
