//go:build !windows

package agent

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	reportDirEntries = 5000
	reportHeaderSize = 64 << 10
	reportsPerRead   = 500
)

// newReports counts the crash reports in dirs not counted before, and marks
// them in seen. A report can be written minutes after its crash, so the
// file's name is what tells a new one, not the time.
func newReports(dirs []string, to time.Time, seen map[string]int64) (events []stabilityEvent, capped bool) {
	oldest, read := to.Add(-stabilityWindow), 0
	for _, dir := range dirs {
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, _ := d.Readdirnames(reportDirEntries)
		d.Close()
		capped = capped || len(names) == reportDirEntries
		for _, name := range names {
			if _, known := seen[name]; known || !strings.HasSuffix(name, ".ips") {
				continue
			}
			path := filepath.Join(dir, name)
			if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.ModTime().Before(oldest) {
				continue
			}
			if read++; read > reportsPerRead {
				return events, true
			}
			header, err := reportHeader(path)
			if err != nil {
				continue // still being written, or gone
			}
			seen[name] = to.Unix()
			if e, ok := diagnosticReport(header); ok && e.At.After(oldest) && !e.At.After(to.Add(time.Minute)) {
				events = append(events, e)
			}
		}
	}
	return events, capped
}

// reportHeader reads the header of a report. Users can write to some of these
// folders and the agent is root: no link is followed, and a pipe put there
// does not block.
func reportHeader(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, os.ErrInvalid
	}
	return bufio.NewReader(io.LimitReader(f, reportHeaderSize)).ReadBytes('\n')
}
