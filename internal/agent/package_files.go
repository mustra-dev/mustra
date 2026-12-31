package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Staging a package's payload before its command runs.
//
// The command runs with the staging directory as its working directory, so a
// package can say `msiexec /i setup.msi /qn` and mean the file that was just
// put next to it. The directory is also exported as MUSTRA_PACKAGE_DIR for
// commands that need an absolute path.
//
// Everything here is deliberately strict, because the failure modes are
// quiet ones: a truncated download that still runs, or a filename that
// escapes the directory and lands somewhere on the system.

// stageDownloadTimeout bounds each file of a command package, whose server waits
// for the answer (packageFileWait there). A deployment has no such limit.
const stageDownloadTimeout = 30 * time.Minute

// A download may take as long as it needs on a slow link, as long as it gets on:
// what ends it is a connection that sends nothing, several times in a row.
// downloadMaxTime only keeps a trickle from holding other software work for ever.
const (
	downloadMaxTime = 24 * time.Hour
	downloadRetries = 5
)

// Variables so that a test does not wait for them.
var (
	downloadStall = 2 * time.Minute
	downloadPause = 5 * time.Second
)

// stagePackageFiles downloads each file into a fresh directory and verifies
// it. It returns the directory and a cleanup function; on any failure the
// directory is removed and an error returned, because running a package
// command against a payload that did not arrive intact is worse than not
// running it at all.
func stagePackageFiles(ctx context.Context, files []proto.PackageFileRef) (string, func(), error) {
	if len(files) == 0 {
		return "", func() {}, nil
	}
	dir, err := os.MkdirTemp("", "mustra-pkg-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("could not create a staging directory: %w", err)
	}
	cleanup := func() { os.RemoveAll(dir) }

	for _, f := range files {
		// The server checks this too, but the endpoint is where a bad name
		// would actually do harm, and a check on only one side of a network
		// boundary is a check that can be skipped.
		name := filepath.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if name == "" || name == "." || name == ".." || strings.ContainsAny(f.Name, `/\`) {
			cleanup()
			return "", func() {}, fmt.Errorf("refusing to stage a file named %q", f.Name)
		}
		fctx, cancel := context.WithTimeout(ctx, stageDownloadTimeout)
		err := downloadAndVerify(fctx, f, filepath.Join(dir, name))
		cancel()
		if err != nil {
			cleanup()
			return "", func() {}, err
		}
	}
	return dir, cleanup, nil
}

// downloadAndVerify fetches a file into dst and checks it. What dst already
// holds is taken for the beginning of the file, and a connection that breaks is
// taken up where it ended. After a failure that a later call could go on from,
// dst is left as it is; otherwise it is removed.
func downloadAndVerify(ctx context.Context, f proto.PackageFileRef, dst string) error {
	ctx, cancel := context.WithTimeout(ctx, downloadMaxTime)
	defer cancel()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_RDWR, 0o700)
	if err != nil {
		return fmt.Errorf("staging %s: %w", f.Name, err)
	}
	// Hashed while writing rather than by re-reading: these are large by
	// assumption, and reading a 400 MB file twice to check it is a waste of
	// the endpoint's disk.
	d := &download{file: f, out: out, hasher: sha256.New(), limit: 2 << 30}
	if f.Size > 0 && f.Size < d.limit {
		d.limit = f.Size
	}
	if d.have, err = io.Copy(d.hasher, out); err == nil && d.have > d.limit {
		err = d.restart()
	}
	resumable, earlier := false, d.have > 0
	if err == nil {
		resumable, err = d.fetch(ctx)
	}
	// What an earlier call left may be damaged, by a power cut for one. That is
	// no reason to give the file up.
	if earlier && !resumable && ctx.Err() == nil && (errors.Is(err, errPayloadSize) || err == nil && !d.matches()) {
		if err = d.restart(); err == nil {
			resumable, err = d.fetch(ctx)
		}
	}
	// The whole point of carrying the hash. A file that silently truncated
	// is worse than one that failed to arrive, because the command runs
	// against it regardless and reports whatever nonsense follows.
	if err == nil && !d.matches() {
		err = fmt.Errorf("content does not match its expected hash "+
			"(got %s, expected %s) — the download was corrupted or the file changed", d.sum(), f.SHA256)
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		if !resumable {
			os.Remove(dst)
		}
		return fmt.Errorf("staging %s: %w", f.Name, err)
	}
	return nil
}

type download struct {
	file   proto.PackageFileRef
	out    *os.File
	hasher hash.Hash
	have   int64 // written to out and hashed
	limit  int64
}

func (d *download) sum() string   { return hex.EncodeToString(d.hasher.Sum(nil)) }
func (d *download) matches() bool { return strings.EqualFold(d.sum(), d.file.SHA256) }

func (d *download) restart() error {
	d.have = 0
	d.hasher.Reset()
	if err := d.out.Truncate(0); err != nil {
		return err
	}
	_, err := d.out.Seek(0, io.SeekStart)
	return err
}

// errBroken is a connection that ended, or never came about: worth another try.
type errBroken struct{ error }

func (e errBroken) Unwrap() error { return e.error }

// fetch reads what is missing, over as many connections as it takes.
// resumable says, with an error, that what is there can be gone on from.
func (d *download) fetch(ctx context.Context) (resumable bool, err error) {
	for idle := 0; ; {
		if d.file.Size > 0 && d.have == d.file.Size {
			return false, nil // all of it was there already
		}
		before := d.have
		err = d.connection(ctx)
		var broken errBroken
		if err == nil || !errors.As(err, &broken) {
			return false, err
		}
		if d.have > before {
			idle = 0
		} else {
			idle++
		}
		if ctx.Err() != nil {
			return true, err
		}
		// Nothing yet: say so at once, instead of trying a server that is not
		// there for as long as one that went away in the middle.
		if d.have == 0 || idle >= downloadRetries {
			return true, err
		}
		select {
		case <-ctx.Done():
			return true, err
		case <-time.After(downloadPause):
		}
	}
}

// connection reads until the end of the file or of the connection.
func (d *download) connection(ctx context.Context) error {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stall := time.AfterFunc(downloadStall, cancel)
	defer stall.Stop()
	broken := func(err error) error {
		if ctx.Err() == nil && cctx.Err() != nil {
			err = fmt.Errorf("the server sent nothing for %s", downloadStall)
		}
		return errBroken{err}
	}

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, d.file.URL, nil)
	if err != nil {
		return err
	}
	if d.have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", d.have))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return broken(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent && d.have > 0 &&
		strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", d.have)):
	case resp.StatusCode == http.StatusOK:
		// Also the answer of a proxy that does not do ranges.
		if err := d.restart(); err != nil {
			return err
		}
	case resp.StatusCode == http.StatusPartialContent || resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
		if err := d.restart(); err != nil {
			return err
		}
		return errBroken{fmt.Errorf("server said %s", resp.Status)}
	default:
		err := fmt.Errorf("server said %s", resp.Status)
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return errBroken{err}
		}
		return err
	}

	buf := make([]byte, 64<<10)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			stall.Reset(downloadStall)
			if d.have+int64(n) > d.limit {
				return errPayloadSize
			}
			if _, err := d.out.Write(buf[:n]); err != nil {
				return err
			}
			d.hasher.Write(buf[:n])
			d.have += int64(n)
		}
		if readErr == io.EOF {
			if d.file.Size > 0 && d.have != d.file.Size {
				return errPayloadSize
			}
			return nil
		}
		if readErr != nil {
			return broken(readErr)
		}
	}
}

var errPayloadSize = errors.New("payload size does not match the expected size limit")
